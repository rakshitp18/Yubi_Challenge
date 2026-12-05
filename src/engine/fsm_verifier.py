"""Stateful conversation-flow invariant checker.

State is a bitmask over milestone events declared in policy (e.g.
RECORDING_DISCLOSURE, IDENTITY_VERIFIED, RISK_DISCLOSURE, CONSENT_OBTAINED).
Per utterance we detect events, order them by their position in the text, and
for each event:

1. check *precedence* invariants  (event E requires milestones R ⊆ state),
2. apply *resets*                  (e.g. a third party on the line clears
                                    IDENTITY_VERIFIED and CONSENT_OBTAINED),
3. set E's bit.

*Deadline* invariants ("recording disclosure within the first 2 agent turns")
fire exactly once: either on the turn where the deadline lapses (streaming) or
at finalisation. Because the same `step()`/`finalize()` code serves both batch
and streaming audits, the two modes produce identical verdicts (property-tested).

Memory per live session: one int bitmask + two small counters -> O(1).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from src.engine.normalize import NormalizedText, redact
from src.engine.policy import CompiledPolicy
from src.engine.tier1_rules import RateQuote
from src.models.schemas import Severity, Tier, Utterance, Violation, Speaker


@dataclass(slots=True)
class FsmState:
    milestones: int = 0
    agent_turns: int = 0
    deadlines_fired: int = 0  # bitmask over deadline rule index
    trace: list[tuple[int, str]] = field(default_factory=list)  # (utterance idx, event) for the trace inspector


class FlowVerifier:
    def __init__(self, policy: CompiledPolicy) -> None:
        self.p = policy
        fsm = policy.doc.fsm
        self._precedence_by_event: dict[str, list[tuple[str, str, Severity, int, list[str]]]] = {}
        for rule in fsm.precedence:
            req_mask = 0
            for r in rule.requires:
                req_mask |= policy.event_bits[r]
            self._precedence_by_event.setdefault(rule.event, []).append(
                (rule.id, rule.category, Severity[rule.severity], req_mask, list(rule.requires))
            )
        self._resets: dict[str, int] = {}
        for rs in fsm.resets:
            mask = 0
            for c in rs.clears:
                mask |= policy.event_bits[c]
            self._resets[rs.event] = self._resets.get(rs.event, 0) | mask
        self._deadlines = list(fsm.deadlines)

    def new_state(self) -> FsmState:
        return FsmState()

    def detect_events(self, utt: Utterance, norm: NormalizedText, quotes: tuple[RateQuote, ...]) -> list[tuple[int, str]]:
        found: list[tuple[int, str]] = []
        for name, ev in self.p.events.items():
            if ev.speaker is not utt.speaker:
                continue
            best = -1
            for pat in ev.patterns:
                m = pat.search(norm.lex)
                if m and (best < 0 or m.start() < best):
                    best = m.start()
            if best >= 0:
                found.append((best, name))
        if quotes and utt.speaker is Speaker.AGENT and "RATE_QUOTED" in self.p.events:
            found.append((min(q.start for q in quotes), "RATE_QUOTED"))
        found.sort()
        return found

    def step(self, state: FsmState, utt: Utterance, norm: NormalizedText, quotes: tuple[RateQuote, ...]) -> list[Violation]:
        out: list[Violation] = []
        for _, event in self.detect_events(utt, norm, quotes):
            state.trace.append((utt.idx, event))
            for rule_id, category, sev, req_mask, req_names in self._precedence_by_event.get(event, ()):
                missing_mask = req_mask & ~state.milestones
                if missing_mask:
                    missing = [r for r in req_names if self.p.event_bits[r] & missing_mask]
                    out.append(Violation(
                        rule_id=rule_id, category=category, severity=sev, tier=Tier.FSM,
                        utterance_idx=utt.idx, speaker=utt.speaker, evidence=redact(norm.lex[:120]),
                        detail=f"{event} before {'+'.join(missing)}",
                    ))
            clear = self._resets.get(event, 0)
            if clear:
                state.milestones &= ~clear
            state.milestones |= self.p.event_bits[event]

        if utt.speaker is Speaker.AGENT:
            state.agent_turns += 1
            for i, d in enumerate(self._deadlines):
                bit = 1 << i
                if state.deadlines_fired & bit:
                    continue
                if state.milestones & self.p.event_bits[d.event]:
                    state.deadlines_fired |= bit  # satisfied: never fire
                elif state.agent_turns >= d.within_agent_turns:
                    state.deadlines_fired |= bit
                    out.append(self._deadline_violation(d.id, d.category, d.severity, d.event, d.within_agent_turns, utt.idx))
        return out

    def finalize(self, state: FsmState, last_idx: int) -> list[Violation]:
        """Fire deadlines that never lapsed because the call ended early."""
        out: list[Violation] = []
        if state.agent_turns == 0:
            return out  # nothing was said by the agent: nothing to disclose
        for i, d in enumerate(self._deadlines):
            bit = 1 << i
            if state.deadlines_fired & bit or state.milestones & self.p.event_bits[d.event]:
                continue
            state.deadlines_fired |= bit
            out.append(self._deadline_violation(d.id, d.category, d.severity, d.event, d.within_agent_turns, last_idx))
        return out

    @staticmethod
    def _deadline_violation(rule_id: str, category: str, sev: str, event: str, turns: int, idx: int) -> Violation:
        return Violation(
            rule_id=rule_id, category=category, severity=Severity[sev], tier=Tier.FSM,
            utterance_idx=idx, speaker=None, evidence="",
            detail=f"{event} not observed within first {turns} agent turns",
        )
