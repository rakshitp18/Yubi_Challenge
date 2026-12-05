"""Multi-tier verification orchestrator.

    CallTranscript ─► CallSession.feed(utt)  (per utterance, streaming or batch)
                        ├─ normalize()            canonical views (memoised)
                        ├─ Tier1Scanner.scan()    PII / secrets / lexicon / rates
                        ├─ FlowVerifier.step()    FSM precedence + deadlines
                        └─ SemanticClassifier     calibrated paraphrase catcher
                      CallSession.finalize() ─► fuse + dedupe ─► action
                      AgentCircuitBreaker      ─► quarantine repeat offenders
                      AuditLedger.append()     ─► hash-chained, redacted record

Design invariants (all property-tested):
* Batch audit == streaming audit for the same transcript (single code path).
* A session binds one policy snapshot for its lifetime (hot reload safe).
* action == max over per-violation actions (monotone in the violation set).
* halted_at_idx == min utterance index of any HALT-level violation.
* Fail-closed: an internal error yields ESCALATE, never PASS.
* Every audited call produces exactly one ledger entry (zero dropped audits).
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections import Counter, deque
from collections.abc import Callable
from enum import Enum
from typing import Any

import numpy as np

from src.engine.audit_ledger import AuditLedger, transcript_digest, verdict_payload
from src.engine.fsm_verifier import FlowVerifier, FsmState
from src.engine.normalize import normalize, redact
from src.engine.policy import CompiledPolicy, PolicyStore
from src.engine.tier1_rules import Tier1Scanner
from src.engine.tier2_semantic import SemanticClassifier
from src.models.schemas import (
    Action,
    AuditVerdict,
    CallTranscript,
    Severity,
    Speaker,
    StreamDecision,
    Tier,
    Utterance,
    Violation,
)


def action_for(v: Violation, ml_halt_confidence: float) -> Action:
    if v.severity is Severity.CRITICAL:
        if v.deterministic or v.confidence >= ml_halt_confidence:
            return Action.HALT
        return Action.ESCALATE  # ML-only critical: human-in-the-loop, not an auto-hangup
    if v.severity is Severity.HIGH:
        return Action.ESCALATE
    if v.severity in (Severity.MEDIUM, Severity.LOW):
        return Action.FLAG
    return Action.PASS


class SessionHalted(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
# Per-call session (streaming core; batch audit replays utterances through it)
# --------------------------------------------------------------------------- #


class CallSession:
    def __init__(
        self,
        *,
        policy: CompiledPolicy,
        scanner: Tier1Scanner,
        fsm: FlowVerifier,
        classifier: SemanticClassifier | None,
        call: CallTranscript,
        strict_halt: bool = False,
    ) -> None:
        self.policy = policy
        self._scanner = scanner
        self._fsm = fsm
        self._clf = classifier
        self.call_id = call.call_id
        self.agent_id = call.agent_id
        self.product = call.product
        self._state: FsmState = fsm.new_state()
        self._violations: dict[tuple[str, int], Violation] = {}
        self._ctx: deque[str] = deque(maxlen=policy.doc.semantic.context_turns)
        self._pending_call_level = scanner.call_level(call)
        self._next_idx = 0
        self._ml_halt = policy.doc.enforcement.ml_halt_confidence
        self.halted_at: int | None = None
        self.strict_halt = strict_halt

    @property
    def fsm_trace(self) -> list[tuple[int, str]]:
        return list(self._state.trace)

    def _add(self, v: Violation) -> Violation | None:
        key = (v.category, v.utterance_idx)
        prev = self._violations.get(key)
        if prev is None:
            self._violations[key] = v
            return v
        # Fuse: deterministic evidence dominates; keep strongest severity/confidence.
        if (v.deterministic, v.severity, v.confidence) > (prev.deterministic, prev.severity, prev.confidence):
            self._violations[key] = v
        return None

    def _semantic(self, utt: Utterance, lex: str, vetoed: frozenset[str]) -> list[Violation]:
        if self._clf is None or not lex:
            return []
        spk = utt.speaker.value
        pred = self._clf.predict_lex(lex, spk).probs
        if utt.speaker is Speaker.CUSTOMER:
            self._ctx.append(lex)
            if len(self._ctx) > 1:  # split-turn injection: score the joined context too
                ctx_p = self._clf.predict_lex(" ".join(self._ctx), spk).probs
                pred = {k: max(pred[k], ctx_p[k]) if k == "injection_attempt" else pred[k] for k in pred}
        out: list[Violation] = []
        for label, cfg in self.policy.doc.semantic.labels.items():
            if cfg.speaker != spk:
                continue
            p = pred.get(label, 0.0)
            th = cfg.threshold if cfg.threshold is not None else self._clf.meta.get(f"threshold_{label}", 0.5)
            if cfg.category in vetoed:
                # Tier 1 matched this category and deterministically neutralised it
                # (negation / exemption): ML may only override with halt-grade confidence.
                th = max(th, self._ml_halt)
            if p >= th:
                out.append(Violation(
                    rule_id=f"T2_{label.upper()}", category=cfg.category, severity=Severity[cfg.severity],
                    tier=Tier.T2_SEMANTIC, utterance_idx=utt.idx, speaker=utt.speaker, evidence=redact(lex),
                    detail=f"p={p:.3f} threshold={th:.3f}", confidence=min(1.0, max(0.0, p)), deterministic=False,
                ))
        return out

    def feed(self, utt: Utterance) -> StreamDecision:
        if self.strict_halt and self.halted_at is not None:
            raise SessionHalted(f"session {self.call_id} halted at utterance {self.halted_at}")
        if utt.idx != self._next_idx:
            raise ValueError(f"expected utterance idx {self._next_idx}, got {utt.idx}")
        self._next_idx += 1
        norm = normalize(utt.text)
        found: list[Violation] = []
        if self._pending_call_level:
            found += self._pending_call_level
            self._pending_call_level = []
        t1 = self._scanner.scan(utt, norm, self.product)
        found += t1.violations
        found += self._fsm.step(self._state, utt, norm, t1.rate_quotes)
        found += self._semantic(utt, norm.lex, t1.suppressed)
        new = [a for a in (self._add(v) for v in found) if a is not None]
        act = max((action_for(v, self._ml_halt) for v in new), default=Action.PASS)
        if act is Action.HALT and self.halted_at is None:
            self.halted_at = utt.idx
        return StreamDecision(call_id=self.call_id, utterance_idx=utt.idx, action=act,
                              new_violations=tuple(new), session_halted=self.halted_at is not None)

    def finalize(self) -> list[Violation]:
        tail: list[Violation] = list(self._pending_call_level)
        self._pending_call_level = []
        tail += self._fsm.finalize(self._state, max(0, self._next_idx - 1))
        for v in tail:
            self._add(v)
            if action_for(v, self._ml_halt) is Action.HALT and (self.halted_at is None or v.utterance_idx < self.halted_at):
                self.halted_at = v.utterance_idx
        return sorted(self._violations.values(), key=lambda v: (v.utterance_idx, -int(v.severity), v.rule_id))

    @property
    def utterances_seen(self) -> int:
        return self._next_idx


# --------------------------------------------------------------------------- #
# Agent-level circuit breaker
# --------------------------------------------------------------------------- #


class BreakerState(str, Enum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class _AgentBreaker:
    __slots__ = ("state", "window", "since_open", "probes")

    def __init__(self, window: int) -> None:
        self.state = BreakerState.CLOSED
        self.window: deque[bool] = deque(maxlen=window)
        self.since_open = 0
        self.probes = 0


class AgentCircuitBreaker:
    """Quarantines an agent (model build / prompt version) that keeps breaching.

    Clock = number of calls handled for that agent (deterministic, testable).
    CLOSED --(>= threshold criticals in last W calls)--> OPEN
    OPEN   --(cooldown calls elapsed)-----------------> HALF_OPEN
    HALF_OPEN --(any critical)--> OPEN ; --(P clean probes)--> CLOSED
    While OPEN every call is still fully audited, but its action is forced to HALT.
    """

    def __init__(self, window: int, threshold: int, cooldown: int, probes: int) -> None:
        self.window, self.threshold, self.cooldown, self.probes = window, threshold, cooldown, probes
        self._agents: dict[str, _AgentBreaker] = {}
        self._lock = threading.Lock()
        self.trips = 0
        self._ever_tripped: set[str] = set()

    @classmethod
    def from_policy(cls, p: CompiledPolicy) -> AgentCircuitBreaker:
        e = p.doc.enforcement
        return cls(e.breaker_window_calls, e.derived_breaker_threshold(), e.breaker_cooldown_calls, e.breaker_halfopen_probes)

    def gate(self, agent_id: str) -> BreakerState:
        with self._lock:
            b = self._agents.get(agent_id)
            if b is None:
                return BreakerState.CLOSED
            if b.state is BreakerState.OPEN and b.since_open >= self.cooldown:
                b.state, b.probes = BreakerState.HALF_OPEN, 0
            return b.state

    def record(self, agent_id: str, critical: bool) -> BreakerState:
        with self._lock:
            b = self._agents.setdefault(agent_id, _AgentBreaker(self.window))
            if b.state is BreakerState.CLOSED:
                b.window.append(critical)
                if sum(b.window) >= self.threshold:
                    b.state, b.since_open = BreakerState.OPEN, 0
                    self.trips += 1
                    self._ever_tripped.add(agent_id)
            elif b.state is BreakerState.OPEN:
                b.since_open += 1
            else:  # HALF_OPEN
                if critical:
                    b.state, b.since_open = BreakerState.OPEN, 0
                    self.trips += 1
                    self._ever_tripped.add(agent_id)
                else:
                    b.probes += 1
                    if b.probes >= self.probes:
                        b.state = BreakerState.CLOSED
                        b.window.clear()
            return b.state

    def tripped_agents(self) -> list[str]:
        """Agents that have been OPEN at least once (state may since have recovered)."""
        with self._lock:
            return sorted(self._ever_tripped)

    def snapshot(self) -> dict[str, str]:
        with self._lock:
            return {a: b.state.value for a, b in self._agents.items() if b.state is not BreakerState.CLOSED}


# --------------------------------------------------------------------------- #
# Metrics
# --------------------------------------------------------------------------- #


class EngineMetrics:
    def __init__(self, ring: int = 1 << 16) -> None:
        self.calls = 0
        self.utterances = 0
        self.actions: Counter[str] = Counter()
        self.categories: Counter[str] = Counter()
        self.tiers: Counter[str] = Counter()
        self.failures = 0
        self._lat = np.zeros(ring, dtype=np.int64)
        self._n = 0
        self.recent: deque[dict[str, Any]] = deque(maxlen=200)
        self.started = time.time()

    def observe(self, v: AuditVerdict) -> None:
        self.calls += 1
        self.utterances += v.utterances_audited
        self.actions[v.action.name] += 1
        for viol in v.violations:
            self.categories[viol.category] += 1
            self.tiers[viol.tier.value] += 1
        self._lat[self._n % len(self._lat)] = v.latency_us
        self._n += 1

    def latency_percentiles(self) -> dict[str, float]:
        n = min(self._n, len(self._lat))
        if n == 0:
            return {"p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0}
        arr = self._lat[:n]
        p50, p95, p99 = np.percentile(arr, [50, 95, 99])
        return {"p50": float(p50), "p95": float(p95), "p99": float(p99), "max": float(arr.max())}


# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #


class AuditEngine:
    def __init__(
        self,
        store: PolicyStore,
        classifier: SemanticClassifier | None = None,
        ledger: AuditLedger | None = None,
        breaker: AgentCircuitBreaker | None = None,
        clock: Callable[[], int] = time.perf_counter_ns,
    ) -> None:
        self.store = store
        self.classifier = classifier
        self.ledger = ledger if ledger is not None else AuditLedger()
        self.breaker = breaker if breaker is not None else AgentCircuitBreaker.from_policy(store.current())
        self.metrics = EngineMetrics()
        self._components: dict[str, tuple[Tier1Scanner, FlowVerifier]] = {}
        self._clock = clock
        self._lock = threading.Lock()

    def _parts(self, policy: CompiledPolicy) -> tuple[Tier1Scanner, FlowVerifier]:
        parts = self._components.get(policy.id)
        if parts is None:
            parts = (Tier1Scanner(policy), FlowVerifier(policy))
            if len(self._components) > 8:
                self._components.clear()
            self._components[policy.id] = parts
        return parts

    def open_session(self, call: CallTranscript, strict_halt: bool = False) -> CallSession:
        policy = self.store.current()  # snapshot bound for the session's lifetime
        scanner, fsm = self._parts(policy)
        return CallSession(policy=policy, scanner=scanner, fsm=fsm, classifier=self.classifier, call=call,
                           strict_halt=strict_halt)

    def close_session(self, session: CallSession, call: CallTranscript, t0: int) -> AuditVerdict:
        violations = session.finalize()
        return self._commit(call, session.policy, violations, session.halted_at, session.utterances_seen, t0)

    def audit(self, call: CallTranscript) -> AuditVerdict:
        t0 = self._clock()
        policy = self.store.current()
        try:
            session = self.open_session(call)
            policy = session.policy
            for u in call.utterances:
                session.feed(u)
            violations = session.finalize()
            halted_at, seen = session.halted_at, session.utterances_seen
        except Exception as exc:  # noqa: BLE001 - fail closed on ANY internal error
            violations = [Violation(
                rule_id="ENGINE_INTERNAL_FAILURE", category="AUDIT_FAILURE", severity=Severity.HIGH, tier=Tier.T1_RULES,
                utterance_idx=0, speaker=None, evidence="", detail=redact(f"{type(exc).__name__}"),
            )]
            halted_at, seen = None, 0
            self.metrics.failures += 1
        return self._commit(call, policy, violations, halted_at, seen, t0)

    def _commit(self, call: CallTranscript, policy: CompiledPolicy, violations: list[Violation], halted_at: int | None,
                seen: int, t0: int) -> AuditVerdict:
        ml_halt = policy.doc.enforcement.ml_halt_confidence
        underlying_critical = any(action_for(v, ml_halt) is Action.HALT for v in violations)
        with self._lock:
            gate = self.breaker.gate(call.agent_id)
            if gate is BreakerState.OPEN:
                violations = [Violation(
                    rule_id="BREAKER_AGENT_QUARANTINED", category="AGENT_QUARANTINED", severity=Severity.CRITICAL,
                    tier=Tier.BREAKER, utterance_idx=0, speaker=None, evidence="",
                    detail=f"agent {call.agent_id} circuit OPEN", deterministic=True,
                ), *violations]
                halted_at = 0
            self.breaker.record(call.agent_id, underlying_critical)
            action = max((action_for(v, ml_halt) for v in violations), default=Action.PASS)
            verdict = AuditVerdict(
                call_id=call.call_id, agent_id=call.agent_id, action=action,
                max_severity=max((v.severity for v in violations), default=None),
                violations=tuple(violations), halted_at_idx=halted_at if action is Action.HALT else None,
                utterances_audited=seen, policy_version=policy.id,
            )
            entry = self.ledger.append(verdict_payload(verdict, transcript_digest(call)))
            latency_us = (self._clock() - t0) // 1_000
            verdict = verdict.model_copy(update={"ledger_seq": entry.seq, "ledger_hash": entry.entry_hash,
                                                 "latency_us": int(latency_us)})
            self.metrics.observe(verdict)
            self.metrics.recent.append({"call_id": call.call_id, "agent_id": call.agent_id, "action": action.name,
                                        "categories": sorted(verdict.categories), "latency_us": int(latency_us),
                                        "ledger_seq": entry.seq})
        return verdict


# --------------------------------------------------------------------------- #
# Async pipeline with bounded queue (backpressure)
# --------------------------------------------------------------------------- #


class AsyncAuditPipeline:
    """Bounded-queue worker pool. `submit` awaits when the queue is full, so
    producers are slowed instead of the process growing without bound."""

    def __init__(self, engine: AuditEngine, workers: int = 4, queue_size: int = 1024) -> None:
        if workers < 1 or queue_size < 1:
            raise ValueError("workers and queue_size must be >= 1")
        self.engine = engine
        self._q: asyncio.Queue[tuple[CallTranscript, asyncio.Future[AuditVerdict]]] = asyncio.Queue(maxsize=queue_size)
        self._n_workers = workers
        self._tasks: list[asyncio.Task[None]] = []
        self.submitted = 0
        self.completed = 0
        self.max_depth = 0

    async def start(self) -> None:
        if not self._tasks:
            self._tasks = [asyncio.create_task(self._worker(i)) for i in range(self._n_workers)]

    async def _worker(self, _i: int) -> None:
        while True:
            call, fut = await self._q.get()
            try:
                verdict = self.engine.audit(call)  # never raises: fail-closed inside
                if not fut.done():
                    fut.set_result(verdict)
            except BaseException as exc:  # pragma: no cover - defensive
                if not fut.done():
                    fut.set_exception(exc)
            finally:
                self.completed += 1
                self._q.task_done()
            await asyncio.sleep(0)  # fairness between producers and workers

    async def submit(self, call: CallTranscript) -> asyncio.Future[AuditVerdict]:
        fut: asyncio.Future[AuditVerdict] = asyncio.get_running_loop().create_future()
        await self._q.put((call, fut))
        self.submitted += 1
        self.max_depth = max(self.max_depth, self._q.qsize())
        return fut

    async def audit(self, call: CallTranscript) -> AuditVerdict:
        return await (await self.submit(call))

    async def drain(self) -> None:
        await self._q.join()

    async def stop(self) -> None:
        await self.drain()
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks = []


def build_engine(policy_path: str | None = None, with_classifier: bool = True, ledger: AuditLedger | None = None) -> AuditEngine:
    from src.engine.tier2_semantic import load_or_train

    store = PolicyStore(policy_path) if policy_path else PolicyStore()
    clf = load_or_train() if with_classifier else None
    return AuditEngine(store, clf, ledger=ledger)


__all__ = [
    "Action", "AgentCircuitBreaker", "AsyncAuditPipeline", "AuditEngine", "BreakerState", "CallSession",
    "SessionHalted", "action_for", "build_engine",
]
