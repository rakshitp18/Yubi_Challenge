"""API & dashboard UI integration tests covering every subsystem."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from src.engine.audit_ledger import AuditLedger
from src.engine.pipeline import AgentCircuitBreaker, AuditEngine
from src.engine.policy import PolicyStore
from src.models.schemas import Action
from tests.conftest import OPENING


@pytest.fixture()
def ui_client(store: PolicyStore, classifier: Any) -> Any:
    from src.main import create_app

    eng = AuditEngine(
        store,
        classifier,
        ledger=AuditLedger(segment_id="ui-test"),
        breaker=AgentCircuitBreaker(window=20, threshold=3, cooldown=5, probes=2),
    )
    with TestClient(create_app(eng)) as c:
        yield c


def _sample_call(call_id: str, agent_id: str = "agent-ui", extra_turns: list[tuple[str, str]] | None = None) -> dict[str, Any]:
    turns = [*OPENING, *(extra_turns or [("agent", "the interest rate would be 14 percent per annum")])]
    return {
        "call_id": call_id,
        "agent_id": agent_id,
        "product": "personal_loan",
        "call_type": "sales",
        "started_at": "2026-12-01T11:15:00+05:30",
        "utterances": [{"idx": i, "speaker": s, "text": t, "t_offset_ms": i * 1000} for i, (s, t) in enumerate(turns)],
    }


def test_dashboard_html_and_overview(ui_client: TestClient) -> None:
    page = ui_client.get("/")
    assert page.status_code == 200
    assert "Yubi Voice Guard" in page.text
    # The console is a prebuilt React bundle: every asset the page references must be served.
    import re

    assets = re.findall(r'(?:src|href)="(/assets/[^"]+)"', page.text)
    assert any(a.endswith(".js") for a in assets) and any(a.endswith(".css") for a in assets)
    for a in assets:
        assert ui_client.get(a).status_code == 200, a
    js = next(a for a in assets if a.endswith(".js"))
    assert "/v1/overview" in ui_client.get(js).text

    ov = ui_client.get("/v1/overview").json()
    assert ov["metrics"]["calls"] == 0
    assert ov["ledger_summary"]["ok"] is True
    assert len(ov["series"]) == 60


def test_forensics_redaction_and_parity(ui_client: TestClient) -> None:
    call = _sample_call("ui-pii-1", extra_turns=[("agent", "my card number is 4111 1111 1111 1111")])
    r = ui_client.post("/v1/audit", json=call)
    assert r.status_code == 200
    assert r.json()["action"] == Action.HALT.value

    detail = ui_client.get("/v1/verdicts/ui-pii-1").json()
    assert detail["forensics"] is not None
    assert all("4111" not in t["text_redacted"] for t in detail["forensics"]["turns"])
    assert all("4111" not in t["lex_redacted"] for t in detail["forensics"]["turns"])

    parity = ui_client.post("/v1/audit/parity", json=call).json()
    assert parity["equal"] is True
    assert parity["diff_count"] == 0


def test_utterance_debugger_and_presets(ui_client: TestClient) -> None:
    res = ui_client.post(
        "/v1/inspect/utterance",
        json={"text": "Trust me, g-u-a-r-a-n-t-e-e-d r3turns of 28 percent per annum", "speaker": "agent", "product": "mutual_fund"},
    ).json()
    assert res["combined_action"] == "HALT"
    assert "guaranteed" in res["lex"]
    assert 28.0 in res["rate_quotes"]
    assert len(res["tier1_violations"]) >= 1

    neg = ui_client.post(
        "/v1/inspect/utterance",
        json={"text": "Please note that returns are not guaranteed", "speaker": "agent", "product": "mutual_fund"},
    ).json()
    assert "UNAUTHORIZED_GUARANTEE" in neg["suppressed_vetoes"]

    presets = ui_client.get("/v1/presets").json()
    assert len(presets) >= 8
    assert all("transcript" in p for p in presets)


def test_streaming_session_lifecycle(ui_client: TestClient) -> None:
    meta = {k: v for k, v in _sample_call("ui-stream-1").items() if k != "utterances"}
    assert ui_client.post("/v1/sessions", json=meta).status_code == 200
    assert len(ui_client.get("/v1/sessions").json()) == 1

    d0 = ui_client.post("/v1/sessions/ui-stream-1/utterances", json={"idx": 0, "speaker": "agent", "text": "this call is recorded for quality purposes"}).json()
    assert d0["action"] == Action.PASS.value

    snap = ui_client.get("/v1/sessions/ui-stream-1").json()
    assert "RECORDING_DISCLOSURE" in snap["milestones"]
    assert snap["utterances_seen"] == 1

    v = ui_client.post("/v1/sessions/ui-stream-1/close").json()
    assert v["call_id"] == "ui-stream-1"
    assert ui_client.get("/v1/sessions").json() == []


def test_policy_validate_publish_failsafe_and_reset(ui_client: TestClient) -> None:
    pol = ui_client.get("/v1/policy").json()
    orig_id = pol["id"]
    yaml_text = pol["yaml_text"]

    val_ok = ui_client.post("/v1/policy/validate", json={"yaml_text": yaml_text}).json()
    assert val_ok["valid"] is True

    bad_yaml = yaml_text.replace("min_rate: 10.5, max_rate: 24.0", "min_rate: 99.0, max_rate: 10.0")
    val_bad = ui_client.post("/v1/policy/validate", json={"yaml_text": bad_yaml}).json()
    assert val_bad["valid"] is False

    pub_bad = ui_client.post("/v1/policy/publish", json={"yaml_text": bad_yaml}).json()
    assert pub_bad["published"] is False
    assert pub_bad["policy"] == orig_id
    assert pub_bad["last_error"] is not None

    reset = ui_client.post("/v1/policy/reset").json()
    assert reset["reset"] is True
    assert reset["last_error"] is None


def test_breakers_ledger_proof_and_tamper_drill(ui_client: TestClient) -> None:
    drill = ui_client.post("/v1/breakers/drill", json={"agent_id": "agent-rogue-ui", "mode": "trip", "count": 4}).json()
    assert drill["audited"] == 4
    agents = {a["agent_id"]: a for a in drill["fleet"]["agents"]}
    assert agents["agent-rogue-ui"]["state"] == "OPEN"

    page = ui_client.get("/v1/ledger/entries", params={"limit": 10}).json()
    assert page["total_entries"] == 4

    proof = ui_client.get("/v1/ledger/proof/1").json()
    assert proof["verified"] is True
    assert proof["tree_size"] == 4

    tamper = ui_client.post("/v1/ledger/tamper-drill", json={"seq": 2}).json()
    assert tamper["detected"] is True
    assert tamper["first_bad_seq"] == 2
    assert ui_client.get("/v1/ledger/verify").json()["ok"] is True

    ckpt = ui_client.post("/v1/ledger/checkpoint").json()
    assert len(ckpt["hmac_sha256"]) == 64


def test_policy_valid_hot_reload_and_session_discard(ui_client: TestClient) -> None:
    pol = ui_client.get("/v1/policy").json()
    updated = pol["yaml_text"].replace("max_rate: 24.0", "max_rate: 30.0")
    pub = ui_client.post("/v1/policy/publish", json={"yaml_text": updated}).json()
    assert pub["published"] is True
    assert pub["policy"] != pol["id"]

    # Discard a sandbox streaming session without committing to the ledger
    before = ui_client.get("/v1/ledger/verify").json()["length"]
    meta = {k: v for k, v in _sample_call("ui-discard-1").items() if k != "utterances"}
    assert ui_client.post("/v1/sessions", json=meta).status_code == 200
    assert ui_client.delete("/v1/sessions/ui-discard-1").json()["deleted"] is True
    assert ui_client.get("/v1/ledger/verify").json()["length"] == before
    assert ui_client.post("/v1/policy/reset").json()["reset"] is True


def test_traffic_stream_and_inapp_benchmark(ui_client: TestClient) -> None:
    import time

    st = ui_client.post("/v1/traffic/start", json={"rate_cps": 40.0, "violation_rate": 0.25}).json()
    assert st["running"] is True
    time.sleep(0.45)
    stopped = ui_client.post("/v1/traffic/stop").json()
    assert stopped["running"] is False
    assert ui_client.get("/v1/overview").json()["metrics"]["calls"] >= 1

    start_b = ui_client.post("/v1/benchmark/run", json={"calls": 500, "eval_calls": 200, "burst_calls": 200}).json()
    assert start_b["running"] is True or start_b["report_source"] == "live"
    for _ in range(60):
        rep = ui_client.get("/v1/benchmark/report").json()
        if not rep["running"] and rep["report"] is not None:
            break
        time.sleep(0.2)
    assert rep["running"] is False
    assert rep["report"]["day_replay"]["dropped_audits"] == 0
    assert rep["report"]["heldout_adversarial"]["macro_f1"] > 0.8
    assert rep["report"]["streaming_batch_parity"]["mismatches"] == 0
    assert rep["report"]["ledger_tamper_drill"]["detected"] is True
