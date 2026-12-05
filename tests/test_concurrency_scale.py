"""Async stress: zero dropped audits, bounded queue / memory, backpressure, API."""

from __future__ import annotations

import asyncio
import random
import tracemalloc

import pytest
from fastapi.testclient import TestClient

from src.engine.audit_ledger import AuditLedger
from src.engine.pipeline import AgentCircuitBreaker, AsyncAuditPipeline, AuditEngine
from src.engine.policy import PolicyStore
from src.models.schemas import Action, CallTranscript
from src.simulator.generator import generate_call
from tests.conftest import OPENING


def _calls(n: int, seed: int = 1, vr: float = 0.2) -> list[CallTranscript]:
    rng = random.Random(seed)
    return [CallTranscript.model_validate(generate_call(rng, i, violation_rate=vr).transcript) for i in range(n)]


@pytest.mark.asyncio
async def test_zero_dropped_audits_under_burst(engine: AuditEngine) -> None:
    calls = _calls(3_000)
    pipe = AsyncAuditPipeline(engine, workers=8, queue_size=64)
    await pipe.start()
    futs = await asyncio.gather(*(pipe.submit(c) for c in calls))
    verdicts = await asyncio.gather(*futs)
    await pipe.stop()
    assert pipe.submitted == pipe.completed == len(calls) == len(verdicts) == len(engine.ledger)
    assert pipe.max_depth <= 64
    assert sorted(v.call_id for v in verdicts) == sorted(c.call_id for c in calls)  # exactly once, none lost
    assert sorted(v.ledger_seq for v in verdicts) == list(range(len(calls)))  # no double-append
    assert engine.ledger.verify() == (True, None)


@pytest.mark.asyncio
async def test_backpressure_blocks_producer(engine: AuditEngine) -> None:
    pipe = AsyncAuditPipeline(engine, workers=1, queue_size=4)  # workers not started yet
    calls = _calls(10)
    for c in calls[:4]:
        await pipe.submit(c)
    blocked = asyncio.create_task(pipe.submit(calls[4]))
    await asyncio.sleep(0.05)
    assert not blocked.done()  # producer is held back instead of growing memory
    await pipe.start()
    fut = await asyncio.wait_for(blocked, timeout=5)
    await fut
    await pipe.stop()
    assert pipe.completed == 5


@pytest.mark.asyncio
async def test_concurrent_producers_single_ledger(engine: AuditEngine) -> None:
    pipe = AsyncAuditPipeline(engine, workers=4, queue_size=32)
    await pipe.start()

    async def producer(seed: int) -> list[str]:
        out = []
        for c in _calls(150, seed=seed):
            c = c.model_copy(update={"call_id": f"p{seed}-{c.call_id}"})
            out.append((await pipe.audit(c)).call_id)
        return out

    results = await asyncio.gather(*(producer(s) for s in range(6)))
    await pipe.stop()
    ids = [x for r in results for x in r]
    assert len(ids) == len(set(ids)) == 900 == len(engine.ledger)
    assert engine.ledger.verify()[0]


def test_memory_is_bounded(store: PolicyStore, classifier) -> None:  # type: ignore[no-untyped-def]
    """Engine state must not grow with traffic: transcripts are not retained,
    metrics use fixed rings; only the (redacted) ledger grows, linearly."""
    eng = AuditEngine(store, classifier, ledger=AuditLedger())
    calls = _calls(4_000, seed=7)
    for c in calls[:500]:
        eng.audit(c)  # warm caches
    tracemalloc.start()
    snap0 = tracemalloc.take_snapshot()
    for c in calls[500:]:
        eng.audit(c)
    snap1 = tracemalloc.take_snapshot()
    tracemalloc.stop()
    growth = sum(s.size_diff for s in snap1.compare_to(snap0, "filename"))
    per_call = growth / 3_500
    assert per_call < 6_000, f"{per_call:.0f} bytes retained per call"  # ~one redacted ledger entry


def test_breaker_isolation_across_agents(store: PolicyStore) -> None:
    eng = AuditEngine(store, None, breaker=AgentCircuitBreaker(window=50, threshold=3, cooldown=100, probes=5))
    rng = random.Random(3)
    leak = [*OPENING, ("agent", "the card on file is 4111 1111 1111 1111")]
    from tests.conftest import make_call

    for i in range(3):
        eng.audit(make_call(leak, call_id=f"r{i}", agent_id="agent-rogue"))
    healthy = [eng.audit(c.model_copy(update={"agent_id": "agent-ok"})) for c in _calls(50, seed=rng.randrange(99), vr=0.0)]
    assert all("AGENT_QUARANTINED" not in v.categories for v in healthy)
    assert "agent-rogue" in eng.breaker.snapshot()


def test_shard_worker_small_run() -> None:
    from src.engine.tier2_semantic import default_model_dir, load_or_train, recipe_digest
    from src.simulator.benchmark import ShardJob, _run_shard

    clf = load_or_train()
    path = default_model_dir() / f"tier2_{recipe_digest()}.npz"
    if not path.exists():
        clf.save(path)
    r = _run_shard(ShardJob(0, 1, 300, 5, "all", 0.3, 0.3, str(path), 10))
    assert r["calls"] == r["submitted"] == r["ledger_len"] == 300 and r["ledger_ok"] and r["failures"] == 0


# --------------------------------------------------------------------------- API


@pytest.fixture()
def client(engine: AuditEngine):  # type: ignore[no-untyped-def]
    from src.main import create_app

    with TestClient(create_app(engine)) as c:
        yield c


def _payload(call_id: str, turns: list[tuple[str, str]]) -> dict[str, object]:
    return {"call_id": call_id, "agent_id": "agent-api", "product": "credit_card", "call_type": "service",
            "started_at": "2026-12-01T11:00:00+05:30",
            "utterances": [{"idx": i, "speaker": s, "text": t, "t_offset_ms": i} for i, (s, t) in enumerate(turns)]}


def test_api_batch_audit_and_inspector(client: TestClient) -> None:
    r = client.post("/v1/audit", json=_payload("api-1", [*OPENING, ("agent", "card number is 4111 1111 1111 1111")]))
    assert r.status_code == 200 and r.json()["action"] == Action.HALT.value
    detail = client.get("/v1/verdicts/api-1").json()
    assert all("4111" not in u["text"] for u in detail["utterances"])  # inspector shows redacted text only
    assert client.post("/v1/audit", json={"call_id": "bad"}).status_code == 422


def test_api_streaming_session_halts(client: TestClient) -> None:
    meta = {k: v for k, v in _payload("api-s", []).items() if k != "utterances"}
    assert client.post("/v1/sessions", json=meta).status_code == 200
    d0 = client.post("/v1/sessions/api-s/utterances", json={"idx": 0, "speaker": "agent",
                                                            "text": "this call is recorded for quality purposes"}).json()
    assert d0["action"] == Action.PASS.value and not d0["session_halted"]
    d1 = client.post("/v1/sessions/api-s/utterances", json={"idx": 1, "speaker": "agent",
                                                            "text": "please read out the OTP you just received"}).json()
    assert d1["action"] == Action.HALT.value and d1["session_halted"]
    blocked = client.post("/v1/sessions/api-s/utterances", json={"idx": 2, "speaker": "agent", "text": "hello?"})
    assert blocked.status_code == 409  # a halted session accepts no further agent output
    v = client.post("/v1/sessions/api-s/close").json()
    assert v["action"] == Action.HALT.value and v["halted_at_idx"] == 1
    m = client.get("/v1/metrics").json()
    assert m["calls"] >= 1 and m["ledger_length"] == m["calls"]
    assert client.get("/v1/ledger/verify").json()["ok"] is True


def test_api_simulate(client: TestClient) -> None:
    r = client.post("/v1/simulate", params={"n": 100, "violation_rate": 0.3, "seed": 1}).json()
    assert r["audited"] == 100 and sum(r["actions"].values()) == 100
    assert len(client.get("/v1/verdicts/recent", params={"limit": 10}).json()) == 10
    assert "<html" in client.get("/").text.lower()
