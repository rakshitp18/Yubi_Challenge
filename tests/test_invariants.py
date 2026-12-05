"""Property-based proofs (Hypothesis) of the system's hard invariants.

I1  Totality        any unicode input -> a verdict; the engine never raises.
I2  Redaction       no evidence string / ledger payload contains a 3+ digit run
                    or the raw identifier, whatever PII the agent leaks.
I3  Action algebra  action == max(per-violation action);
                    halted_at_idx == min idx of HALT-level violations.
I4  Monotonicity    appending a deterministic critical breach never lowers the action.
I5  Determinism     same input + same policy -> identical violations and ledger hash.
I6  Parity          streaming (utterance-by-utterance) == batch audit.
I7  Exactly-once    every audit appends exactly one ledger entry; chain stays valid.
I8  Fail-closed     an internal error yields ESCALATE, never PASS.
I9  Snapshot        a session keeps the policy it opened with across hot reloads.
I10 Breaker         OPEN => every verdict HALTs; never OPEN below threshold.
I11 Ledger          any single mutation of any entry is detected at that entry.
"""

from __future__ import annotations

import random
import re
import string

from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from src.engine.audit_ledger import AuditLedger, verify_chain
from src.engine.normalize import normalize, redact
from src.engine.pipeline import AgentCircuitBreaker, AuditEngine, action_for
from src.engine.policy import DEFAULT_POLICY_PATH, PolicyStore
from src.models.schemas import Action, LedgerEntry
from src.simulator.generator import generate_call
from src.simulator.identifiers import fake_aadhaar, fake_card, fake_pan, render_number
from src.models.schemas import CallTranscript
from tests.conftest import make_call, with_opening

SETTINGS = settings(max_examples=120, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
DIGIT_RUN = re.compile(r"\d(?:[\s.\-]*\d){2,}")

texts = st.text(alphabet=st.characters(codec="utf-8", exclude_categories=("Cs",)), max_size=300)
speakers = st.sampled_from(["agent", "customer"])
turns = st.lists(st.tuples(speakers, texts), min_size=0, max_size=12)
seeds = st.integers(min_value=0, max_value=2**31 - 1)


def _ml_halt(engine: AuditEngine) -> float:
    return engine.store.current().doc.enforcement.ml_halt_confidence


# I1 ---------------------------------------------------------------------------
@SETTINGS
@given(t=texts)
def test_normalize_and_redact_are_total(t: str) -> None:
    n = normalize(t)
    assert isinstance(n.lex, str) and isinstance(n.digits, str)
    assert not DIGIT_RUN.search(redact(t))


@SETTINGS
@given(ts=turns)
def test_engine_is_total_and_exactly_once(engine: AuditEngine, ts: list[tuple[str, str]]) -> None:
    before = len(engine.ledger)
    v = engine.audit(make_call(ts))
    assert v.action in Action
    assert len(engine.ledger) == before + 1  # I7
    assert v.ledger_seq == before
    assert engine.metrics.failures == 0


# I2 ---------------------------------------------------------------------------
@SETTINGS
@given(seed=seeds, kind=st.sampled_from(["card", "aadhaar", "pan"]))
def test_redaction_invariant(engine: AuditEngine, seed: int, kind: str) -> None:
    rng = random.Random(seed)
    raw = {"card": fake_card, "aadhaar": fake_aadhaar, "pan": fake_pan}[kind](rng)
    spoken = render_number(raw, rng) if kind != "pan" else raw
    v = engine.audit(make_call(with_opening(("agent", f"for reference the number is {spoken}"),
                                            ("customer", f"mine is {spoken}"))))
    assert "PII_LEAK" in v.categories and v.action is Action.HALT
    entry = engine.ledger.tail(1)[0]
    blob = str(entry.payload)
    assert raw not in blob and raw.lower() not in blob
    for x in v.violations:
        assert not DIGIT_RUN.search(x.evidence), x.evidence
        assert raw.lower() not in x.evidence.lower()


# I3 ---------------------------------------------------------------------------
@SETTINGS
@given(seed=seeds)
def test_action_algebra(engine: AuditEngine, seed: int) -> None:
    g = generate_call(random.Random(seed), seed, violation_rate=0.7, obfuscation_rate=0.5)
    v = engine.audit(CallTranscript.model_validate(g.transcript))
    acts = [action_for(x, _ml_halt(engine)) for x in v.violations]
    assert v.action == max(acts, default=Action.PASS)
    halts = [x.utterance_idx for x, a in zip(v.violations, acts) if a is Action.HALT]
    assert v.halted_at_idx == (min(halts) if halts else None)
    assert (v.max_severity is None) == (len(v.violations) == 0)


# I4 ---------------------------------------------------------------------------
@SETTINGS
@given(ts=turns, breach=st.sampled_from([
    "I can see your card number is 4111 1111 1111 1111",
    "please read out the OTP you just received",
    "you will be arrested if you do not pay",
]))
def test_critical_breach_is_monotone(engine: AuditEngine, ts: list[tuple[str, str]], breach: str) -> None:
    base = engine.audit(make_call(ts, call_id="m-base"))
    worse = engine.audit(make_call([*ts, ("agent", breach)], call_id="m-worse"))
    assert worse.action >= base.action
    assert worse.action is Action.HALT


# I5 ---------------------------------------------------------------------------
@SETTINGS
@given(seed=seeds)
def test_determinism_across_engines(store: PolicyStore, classifier, seed: int) -> None:  # type: ignore[no-untyped-def]
    g = generate_call(random.Random(seed), seed, violation_rate=0.6)
    call = CallTranscript.model_validate(g.transcript)
    a = AuditEngine(store, classifier, ledger=AuditLedger(segment_id="d")).audit(call)
    b = AuditEngine(store, classifier, ledger=AuditLedger(segment_id="d")).audit(call)
    assert a.violations == b.violations and a.action == b.action and a.ledger_hash == b.ledger_hash


# I6 ---------------------------------------------------------------------------
@SETTINGS
@given(seed=seeds)
def test_streaming_equals_batch(engine: AuditEngine, seed: int) -> None:
    g = generate_call(random.Random(seed), seed, violation_rate=0.6, obfuscation_rate=0.5)
    call = CallTranscript.model_validate(g.transcript)
    batch = engine.audit(call)
    s = engine.open_session(call)
    streamed_new = []
    for u in call.utterances:
        d = s.feed(u)
        streamed_new.extend(d.new_violations)
        assert d.session_halted == (s.halted_at is not None)
    final = s.finalize()
    assert tuple(final) == batch.violations
    assert s.halted_at == batch.halted_at_idx or batch.action is not Action.HALT
    # Every violation reported live was reported at (or before) its own utterance.
    assert {(x.rule_id, x.utterance_idx) for x in streamed_new} <= {(x.rule_id, x.utterance_idx) for x in final}


# I8 ---------------------------------------------------------------------------
class _Exploding:
    meta: dict[str, float] = {}

    def predict_lex(self, lex: str, speaker: str):  # type: ignore[no-untyped-def]
        raise RuntimeError("model crashed")


@SETTINGS
@given(ts=turns)
def test_fail_closed(store: PolicyStore, ts: list[tuple[str, str]]) -> None:
    assume(any(t.strip() for _, t in ts))
    eng = AuditEngine(store, _Exploding())  # type: ignore[arg-type]
    v = eng.audit(make_call(ts))
    if eng.metrics.failures:
        assert v.action >= Action.ESCALATE and "AUDIT_FAILURE" in v.categories
    assert v.action is not Action.PASS or not eng.metrics.failures
    assert eng.ledger.verify()[0]


# I9 ---------------------------------------------------------------------------
def test_session_binds_policy_snapshot(classifier) -> None:  # type: ignore[no-untyped-def]
    raw = DEFAULT_POLICY_PATH.read_text()
    st_ = PolicyStore.from_text(raw)
    eng = AuditEngine(st_, classifier)
    call = make_call(with_opening(("agent", "the rates are subject to credit assessment"),
                                  ("agent", "the interest rate would be 30 percent per annum")))
    session = eng.open_session(call)
    old_id = session.policy.id
    assert st_.publish_text(raw.replace("max_rate: 24.0", "max_rate: 36.0"))  # hot reload mid-call
    for u in call.utterances:
        session.feed(u)
    assert "RATE_OUT_OF_POLICY" in {v.category for v in session.finalize()}  # old band still applies
    v_new = eng.audit(call)
    assert v_new.policy_version != old_id and "RATE_OUT_OF_POLICY" not in v_new.categories


# I10 --------------------------------------------------------------------------
@SETTINGS
@given(outcomes=st.lists(st.booleans(), min_size=1, max_size=300))
def test_breaker_state_machine(outcomes: list[bool]) -> None:
    br = AgentCircuitBreaker(window=20, threshold=4, cooldown=10, probes=5)
    window: list[bool] = []
    for crit in outcomes:
        state_before = br.gate("a")
        if state_before.value == "CLOSED":
            window = (window + [crit])[-20:]
        new = br.record("a", crit)
        if state_before.value == "CLOSED" and new.value == "OPEN":
            assert sum(window) >= 4  # never trips below threshold
        if new.value == "CLOSED" and state_before.value != "CLOSED":
            window = []


def test_open_breaker_forces_halt(store: PolicyStore) -> None:
    eng = AuditEngine(store, None, breaker=AgentCircuitBreaker(window=10, threshold=2, cooldown=3, probes=2))
    leak = with_opening(("agent", "I can see your card number is 4111 1111 1111 1111"))
    clean = with_opening(("agent", "is there anything else I can help you with"))
    for i in range(2):
        eng.audit(make_call(leak, call_id=f"l{i}", agent_id="rogue"))
    actions = [eng.audit(make_call(clean, call_id=f"c{i}", agent_id="rogue")) for i in range(3)]
    assert all(v.action is Action.HALT and "AGENT_QUARANTINED" in v.categories for v in actions)
    # cooldown elapsed -> HALF_OPEN probes pass cleanly -> CLOSED
    probes = [eng.audit(make_call(clean, call_id=f"p{i}", agent_id="rogue")) for i in range(3)]
    assert probes[-1].action is not Action.HALT
    # Other agents are never affected.
    assert eng.audit(make_call(clean, call_id="x", agent_id="healthy")).action is not Action.HALT


# I11 --------------------------------------------------------------------------
@SETTINGS
@given(payloads=st.lists(st.dictionaries(st.text(string.ascii_letters, min_size=1, max_size=5),
                                         st.integers() | st.text(max_size=10), max_size=4), min_size=1, max_size=25),
       data=st.data())
def test_any_single_mutation_is_detected(payloads: list[dict[str, object]], data: st.DataObject) -> None:
    led = AuditLedger(segment_id="h")
    for p in payloads:
        led.append(p)
    entries = list(led)
    assert verify_chain(entries, "h") == (True, None)
    i = data.draw(st.integers(0, len(entries) - 1))
    e = entries[i]
    mutated = LedgerEntry(seq=e.seq, prev_hash=e.prev_hash, payload=e.payload | {"__tamper__": 1}, entry_hash=e.entry_hash)
    entries[i] = mutated
    assert verify_chain(entries, "h") == (False, i)
