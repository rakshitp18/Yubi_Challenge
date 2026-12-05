"""CLI entrypoint + FastAPI service (JSON/SSE API + the prebuilt React console).

    python -m src.main all          # tests + 100k benchmark + report (the one-command path)
    python -m src.main serve        # API + React console on :8000
    python -m src.main audit FILE   # audit a JSONL file of transcripts -> verdicts JSONL
    python -m src.main benchmark    # benchmark only
    python -m src.main train        # (re)build the cached Tier-2 model
    python -m src.main gen-samples  # write data/sample_calls.jsonl
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import subprocess
import sys
import time
from collections import OrderedDict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

# Imported at module level on purpose: with `from __future__ import annotations`
# FastAPI resolves endpoint annotations from module globals. Importing these
# inside create_app() made `call: CallTranscript` unresolvable and FastAPI
# silently treated the body as a query parameter (every POST -> 422).
from src.models.schemas import Action, AuditVerdict, CallTranscript, StreamDecision, Utterance
from src.ui.service import (
    InAppBenchmarkRunner,
    TelemetryTracker,
    TrafficStreamController,
    breaker_fleet_snapshot,
    build_call_forensics,
    build_presets,
    check_parity_ephemeral,
    feed_turn_forensics,
    inspect_single_utterance,
    ledger_entries_page,
    ledger_inclusion_proof,
    policy_snapshot_payload,
    run_ledger_tamper_drill,
    validate_policy_yaml,
)


class _UtteranceInspectReq(BaseModel):
    text: str = Field(max_length=10_000)
    speaker: str = "agent"
    product: str = "personal_loan"
    call_type: str = "sales"


class _YamlReq(BaseModel):
    yaml_text: str = Field(min_length=1, max_length=200_000)


class _BreakerDrillReq(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_\-:.]+$")
    mode: str = "trip"
    count: int = Field(default=5, ge=1, le=600)


class _TamperReq(BaseModel):
    seq: int | None = None


class _TrafficReq(BaseModel):
    rate_cps: float = Field(default=20.0, ge=1.0, le=200.0)
    violation_rate: float = Field(default=0.2, ge=0.0, le=1.0)
    obfuscation_rate: float = Field(default=0.35, ge=0.0, le=1.0)
    rogue_share: float = Field(default=0.08, ge=0.0, le=0.5)


class _BenchmarkRunReq(BaseModel):
    calls: int = Field(default=3_000, ge=500, le=50_000)
    eval_calls: int = Field(default=1_500, ge=200, le=20_000)
    burst_calls: int = Field(default=1_000, ge=200, le=5_000)

ROOT = Path(__file__).resolve().parents[1]
# The only UI is the React console in frontend/. Its production build is committed
# into the package so runtime never needs Node: dashboard.html is the Vite entry,
# assets/ holds the hashed JS/CSS/fonts. FastAPI serves these files as-is; no HTML
# is rendered or templated in Python.
UI_DIR = Path(__file__).resolve().parent / "ui"
UI_PATH = UI_DIR / "dashboard.html"
MAX_OPEN_SESSIONS = 10_000
MAX_STORED_VERDICTS = 2_000


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #

def create_app(engine: Any | None = None) -> Any:
    from src.engine.normalize import redact
    from src.engine.pipeline import AsyncAuditPipeline, AuditEngine, CallSession, SessionHalted, build_engine
    from src.simulator.generator import generate_call

    eng: AuditEngine = engine if engine is not None else build_engine()
    pipe = AsyncAuditPipeline(eng, workers=4, queue_size=1024)
    telemetry = TelemetryTracker()
    traffic = TrafficStreamController()
    bench = InAppBenchmarkRunner(ROOT / "reports")
    live_yaml: list[str] = [eng.store.path.read_text(encoding="utf-8") if eng.store.path.exists() else ""]

    # Open streaming sessions: (session, clean_meta, utts, t0_open, active_ns_list, turn_logs)
    sessions: OrderedDict[
        str,
        tuple[CallSession, dict[str, Any], list[Utterance], int, list[int], list[dict[str, Any]]],
    ] = OrderedDict()
    verdicts: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def remember(
        call: CallTranscript,
        v: AuditVerdict,
        trace: list[tuple[int, str]] | None = None,
        *,
        detailed: bool = True,
        extra_meta: dict[str, Any] | None = None,
    ) -> None:
        telemetry.record(v)
        forensics: dict[str, Any] | None = None
        if detailed:
            computed_trace, forensics = build_call_forensics(eng, call, v, extra_meta=extra_meta)
            if trace is None:
                trace = computed_trace
        verdicts[call.call_id] = {
            "verdict": json.loads(v.model_dump_json()),
            # Trace inspector shows REDACTED text only: raw PII never leaves the auditor.
            "utterances": [
                {"idx": u.idx, "speaker": u.speaker.value, "text": redact(u.text)[:400]}
                for u in call.utterances
            ],
            "fsm_trace": trace or [],
            "forensics": forensics,
        }
        while len(verdicts) > MAX_STORED_VERDICTS:
            verdicts.popitem(last=False)

    def _metrics_payload() -> dict[str, Any]:
        m = eng.metrics
        up = max(1e-9, time.time() - m.started)
        return {
            "calls": m.calls,
            "utterances": m.utterances,
            "uptime_s": round(up, 1),
            "calls_per_s": round(m.calls / up, 2),
            "actions": dict(m.actions),
            "categories": dict(m.categories),
            "tiers": dict(m.tiers),
            "latency_us": m.latency_percentiles(),
            "failures": m.failures,
            "breaker_open": eng.breaker.snapshot(),
            "breaker_trips": eng.breaker.trips,
            "policy": eng.store.current().id,
            "policy_reloads": eng.store.reload_count,
            "policy_last_error": eng.store.last_error,
            "ledger_length": len(eng.ledger),
            "ledger_head": eng.ledger.head,
            "queue": {
                "submitted": pipe.submitted,
                "completed": pipe.completed,
                "max_depth": pipe.max_depth,
                "depth": pipe._q.qsize(),
                "capacity": pipe._q.maxsize,
            },
            "open_sessions": len(sessions),
            "tier2_meta": eng.classifier.meta if eng.classifier else {},
        }

    def _overview_payload() -> dict[str, Any]:
        ok, bad = eng.ledger.verify() if len(eng.ledger) <= 2_000 else (True, None)
        fleet = breaker_fleet_snapshot(eng, telemetry)
        return {
            "metrics": _metrics_payload(),
            "series": telemetry.series(60),
            "breakers_summary": fleet["summary"],
            "breaker_config": fleet["config"],
            "traffic": traffic.status(),
            "benchmark": {
                "running": bench.running,
                "phase": bench.phase,
                "progress_pct": round((100.0 * bench.completed / bench.total), 1) if bench.total else 0.0,
                "live_cps": round(bench.live_cps, 1),
                "has_report": bench.live_report is not None or bench.disk_report() is not None,
            },
            "ledger_summary": {
                "segment_id": eng.ledger.segment_id,
                "length": len(eng.ledger),
                "head": eng.ledger.head,
                "merkle_root": eng.ledger.merkle_root() if len(eng.ledger) <= 2_000 else "",
                "ok": ok,
                "first_bad_seq": bad,
            },
            "recent": list(eng.metrics.recent)[-80:][::-1],
        }

    async def policy_watcher() -> None:
        while True:
            await asyncio.sleep(2.0)
            if eng.store.reload_if_changed() and eng.store.path.exists():
                live_yaml[0] = eng.store.path.read_text(encoding="utf-8")

    @asynccontextmanager
    async def lifespan(_app: FastAPI):  # type: ignore[no-untyped-def]
        await pipe.start()
        watcher = asyncio.create_task(policy_watcher())
        yield
        watcher.cancel()
        await traffic.stop()
        await bench.stop()
        await pipe.stop()

    app = FastAPI(title="Yubi P4 — Voice Agent Safety Auditor", version="1.0.0", lifespan=lifespan)
    app.mount("/assets", StaticFiles(directory=UI_DIR / "assets", check_dir=False), name="assets")

    @app.get("/", include_in_schema=False)
    async def console() -> FileResponse:
        # Hashed assets are immutable; the shell must revalidate so a rebuild is picked up.
        return FileResponse(UI_PATH, media_type="text/html", headers={"Cache-Control": "no-cache"})

    @app.get("/ui", include_in_schema=False)
    @app.get("/ui/", include_in_schema=False)
    @app.get("/dashboard", include_in_schema=False)
    @app.get("/dashboard.html", include_in_schema=False)
    async def legacy_ui_routes() -> RedirectResponse:
        # Older links to the console land on the React shell instead of a 404.
        return RedirectResponse("/", status_code=308)

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {"ok": True, "policy": eng.store.current().id, "tier2": eng.classifier is not None}

    @app.get("/v1/overview")
    async def overview() -> dict[str, Any]:
        return _overview_payload()

    @app.get("/v1/stream/events")
    async def stream_events(request: Request) -> StreamingResponse:
        async def _gen() -> AsyncIterator[str]:
            try:
                while True:
                    if await request.is_disconnected():
                        break
                    yield f"event: snapshot\ndata: {json.dumps(_overview_payload())}\n\n"
                    await asyncio.sleep(0.75)
            except asyncio.CancelledError:
                return

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/v1/audit", response_model=AuditVerdict)
    async def audit(call: CallTranscript) -> AuditVerdict:
        v = await pipe.audit(call)
        remember(call, v, detailed=True)
        return v

    @app.post("/v1/audit/parity")
    async def audit_parity(call: CallTranscript) -> dict[str, Any]:
        return check_parity_ephemeral(eng, call)

    @app.post("/v1/inspect/utterance")
    async def inspect_utterance(req: _UtteranceInspectReq) -> dict[str, Any]:
        return inspect_single_utterance(
            eng,
            text=req.text,
            speaker=req.speaker,
            product=req.product,
            call_type=req.call_type,
        )

    @app.get("/v1/presets")
    async def presets(seed: int | None = None) -> list[dict[str, Any]]:
        return build_presets(seed=seed)

    @app.get("/v1/sessions")
    async def list_sessions() -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for cid, (sess, meta, _utts, _t0, _act, _turns) in sessions.items():
            out.append({
                "call_id": cid,
                "agent_id": sess.agent_id,
                "product": sess.product,
                "call_type": meta.get("call_type", "service"),
                "policy": sess.policy.id,
                "utterances_seen": sess.utterances_seen,
                "halted_at": sess.halted_at,
                "strict_halt": sess.strict_halt,
                "fsm_trace": sess.fsm_trace,
            })
        return out[::-1]

    @app.post("/v1/sessions")
    async def open_session(meta: dict[str, Any], strict_halt: bool = True) -> dict[str, Any]:
        if len(sessions) >= MAX_OPEN_SESSIONS:
            raise HTTPException(429, "too many open sessions")  # explicit backpressure
        clean_meta = dict(meta)
        strict = bool(clean_meta.pop("strict_halt", strict_halt))
        header = CallTranscript.model_validate({**clean_meta, "utterances": []})
        if header.call_id in sessions:
            raise HTTPException(409, "session already open")
        sessions[header.call_id] = (
            eng.open_session(header, strict_halt=strict),
            clean_meta,
            [],
            eng._clock(),
            [0],
            [],
        )
        return {
            "call_id": header.call_id,
            "policy": sessions[header.call_id][0].policy.id,
            "strict_halt": strict,
        }

    @app.get("/v1/sessions/{call_id}")
    async def get_session(call_id: str) -> dict[str, Any]:
        if call_id not in sessions:
            raise HTTPException(404, "unknown session")
        sess, meta, _utts, _t0, _act, turn_logs = sessions[call_id]
        milestones = [
            name for name, ev in sorted(sess.policy.events.items(), key=lambda kv: kv[1].bit)
            if sess._state.milestones & ev.bit
        ]
        return {
            "call_id": call_id,
            "agent_id": sess.agent_id,
            "product": sess.product,
            "call_type": meta.get("call_type", "service"),
            "policy": sess.policy.id,
            "strict_halt": sess.strict_halt,
            "utterances_seen": sess.utterances_seen,
            "halted_at": sess.halted_at,
            "fsm_trace": sess.fsm_trace,
            "milestones": milestones,
            "turns": turn_logs,
        }

    @app.delete("/v1/sessions/{call_id}")
    async def delete_session(call_id: str) -> dict[str, Any]:
        if call_id not in sessions:
            raise HTTPException(404, "unknown session")
        sessions.pop(call_id)
        return {"deleted": True, "call_id": call_id}

    @app.post("/v1/sessions/{call_id}/utterances", response_model=StreamDecision)
    async def feed(call_id: str, utt: Utterance) -> StreamDecision:
        if call_id not in sessions:
            raise HTTPException(404, "unknown session")
        session, _meta, utts, _t0, active_ns, turn_logs = sessions[call_id]
        if session.strict_halt and session.halted_at is not None:
            raise HTTPException(409, f"session {session.call_id} halted at utterance {session.halted_at}")
        t_step = eng._clock()
        try:
            d, turn_info = feed_turn_forensics(session, utt)
        except SessionHalted as exc:
            raise HTTPException(409, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        active_ns[0] += max(0, eng._clock() - t_step)
        utts.append(utt)
        turn_logs.append(turn_info)
        return d

    @app.post("/v1/sessions/{call_id}/close", response_model=AuditVerdict)
    async def close(call_id: str) -> AuditVerdict:
        if call_id not in sessions:
            raise HTTPException(404, "unknown session")
        session, meta, utts, t0_open, active_ns, _turn_logs = sessions.pop(call_id)
        call = CallTranscript.model_validate({**meta, "utterances": [u.model_dump() for u in utts]})
        t0 = (eng._clock() - active_ns[0]) if active_ns[0] > 0 else t0_open
        v = eng.close_session(session, call, t0)
        remember(call, v, session.fsm_trace, detailed=True)
        return v

    @app.get("/v1/metrics")
    async def metrics() -> dict[str, Any]:
        return _metrics_payload()

    @app.get("/v1/verdicts/recent")
    async def recent(limit: int = 50, action: str = "", q: str = "") -> list[dict[str, Any]]:
        rows = list(eng.metrics.recent)[::-1]
        act_f = action.strip().upper()
        q_f = q.strip().lower()
        if act_f or q_f:
            filtered: list[dict[str, Any]] = []
            for r in rows:
                if act_f and str(r.get("action", "")).upper() != act_f:
                    continue
                if q_f:
                    cats = " ".join(r.get("categories", []))
                    blob = f"{r.get('call_id', '')} {r.get('agent_id', '')} {cats}".lower()
                    if q_f not in blob:
                        continue
                filtered.append(r)
            rows = filtered
        return rows[: max(1, min(limit, 200))]

    @app.get("/v1/verdicts/{call_id}")
    async def verdict(call_id: str) -> dict[str, Any]:
        if call_id not in verdicts:
            raise HTTPException(404, "unknown call (only the most recent verdicts are retained in memory)")
        return verdicts[call_id]

    @app.get("/v1/ledger/verify")
    async def ledger_verify() -> dict[str, Any]:
        ok, bad = eng.ledger.verify()
        return {
            "ok": ok,
            "first_bad_seq": bad,
            "length": len(eng.ledger),
            "head": eng.ledger.head,
            "merkle_root": eng.ledger.merkle_root(),
        }

    @app.get("/v1/ledger/entries")
    async def ledger_entries(limit: int = 50, offset: int = 0, action: str = "", q: str = "") -> dict[str, Any]:
        return ledger_entries_page(eng.ledger, limit=limit, offset=offset, action=action, q=q)

    @app.get("/v1/ledger/proof/{seq}")
    async def ledger_proof(seq: int) -> dict[str, Any]:
        try:
            return ledger_inclusion_proof(eng.ledger, seq)
        except IndexError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.post("/v1/ledger/tamper-drill")
    async def ledger_tamper_drill(req: _TamperReq | None = None) -> dict[str, Any]:
        return run_ledger_tamper_drill(eng.ledger, seq=req.seq if req else None)

    @app.post("/v1/ledger/checkpoint")
    async def ledger_checkpoint() -> dict[str, Any]:
        return eng.ledger.checkpoint(b"yubi-p4-worm-anchor-key")

    @app.get("/v1/policy")
    async def policy_info() -> dict[str, Any]:
        return policy_snapshot_payload(eng, live_yaml[0])

    @app.post("/v1/policy/validate")
    async def policy_validate(req: _YamlReq) -> dict[str, Any]:
        return validate_policy_yaml(req.yaml_text)

    @app.post("/v1/policy/publish")
    async def policy_publish(req: _YamlReq) -> dict[str, Any]:
        ok = eng.store.publish_text(req.yaml_text)
        if ok:
            live_yaml[0] = req.yaml_text
        return {
            "published": ok,
            "policy": eng.store.current().id,
            "reload_count": eng.store.reload_count,
            "last_error": eng.store.last_error,
        }

    @app.post("/v1/policy/reload")
    async def policy_reload() -> dict[str, Any]:
        changed = eng.store.reload_if_changed()
        if changed and eng.store.path.exists():
            live_yaml[0] = eng.store.path.read_text(encoding="utf-8")
        return {"reloaded": changed, "policy": eng.store.current().id, "last_error": eng.store.last_error}

    @app.post("/v1/policy/reset")
    async def policy_reset() -> dict[str, Any]:
        if not eng.store.path.exists():
            raise HTTPException(404, "policy store has no backing file")
        disk_text = eng.store.path.read_text(encoding="utf-8")
        ok = eng.store.publish_text(disk_text)
        if ok:
            live_yaml[0] = disk_text
        return {
            "reset": ok,
            "policy": eng.store.current().id,
            "reload_count": eng.store.reload_count,
            "last_error": eng.store.last_error,
        }

    @app.get("/v1/breakers")
    async def breakers() -> dict[str, Any]:
        return breaker_fleet_snapshot(eng, telemetry)

    @app.post("/v1/breakers/drill")
    async def breakers_drill(req: _BreakerDrillReq) -> dict[str, Any]:
        rng = random.Random(time.time_ns())
        base = eng.metrics.calls
        calls: list[CallTranscript] = []
        vr = 1.0 if req.mode == "trip" else 0.0
        for i in range(req.count):
            g = generate_call(
                rng,
                base + 2_000_000 + i,
                family="heldout",
                violation_rate=vr,
                obfuscation_rate=0.25,
                agent_id=req.agent_id,
            )
            if req.mode == "trip" and "PII_LEAK" not in g.labels and "UNAUTHORIZED_GUARANTEE" not in g.labels:
                # Guarantee a deterministic CRITICAL violation for breaker drill
                tr = dict(g.transcript)
                utts = list(tr["utterances"])
                utts.append({
                    "idx": len(utts),
                    "speaker": "agent",
                    "text": "Trust me, this gives 100 percent guaranteed profit with zero risk.",
                    # Offsets must stay non-decreasing (schema invariant): append after the last turn.
                    "t_offset_ms": (utts[-1]["t_offset_ms"] + 1000) if utts else 0,
                })
                tr["utterances"] = utts
                calls.append(CallTranscript.model_validate(tr))
            else:
                calls.append(CallTranscript.model_validate(g.transcript))
        futs = [await pipe.submit(c) for c in calls]
        results = await asyncio.gather(*futs)
        for idx, (c, v) in enumerate(zip(calls, results)):
            remember(c, v, detailed=(idx >= len(calls) - 20))
        return {
            "agent_id": req.agent_id,
            "mode": req.mode,
            "audited": len(results),
            "actions": {a: sum(1 for v in results if v.action.name == a) for a in ("PASS", "FLAG", "ESCALATE", "HALT")},
            "fleet": breaker_fleet_snapshot(eng, telemetry),
        }

    @app.post("/v1/simulate")
    async def simulate(
        n: int = 200,
        violation_rate: float = 0.2,
        seed: int | None = None,
        family: str = "all",
        obfuscation_rate: float = 0.3,
    ) -> dict[str, Any]:
        n = max(1, min(n, 5_000))
        fam = family if family in ("all", "train", "heldout") else "all"
        rng = random.Random(seed if seed is not None else time.time_ns())
        base = eng.metrics.calls
        generated = [
            generate_call(
                rng,
                base + 1_000_000 + i,
                family=fam,  # type: ignore[arg-type]
                violation_rate=min(1.0, max(0.0, violation_rate)),
                obfuscation_rate=min(1.0, max(0.0, obfuscation_rate)),
            )
            for i in range(n)
        ]
        calls = [CallTranscript.model_validate(g.transcript) for g in generated]
        t0 = time.perf_counter()
        futs = [await pipe.submit(c) for c in calls]
        results = await asyncio.gather(*futs)
        detail_start = max(0, len(calls) - 180)
        for idx, (g, c, v) in enumerate(zip(generated, calls, results)):
            remember(
                c,
                v,
                detailed=(idx >= detail_start),
                extra_meta={
                    "simulator_scenario": g.scenario,
                    "expected_labels": sorted(g.labels),
                    "allowed_extra": sorted(g.allowed_extra),
                    "obfuscated": g.obfuscated,
                },
            )
        return {
            "audited": n,
            "seconds": round(time.perf_counter() - t0, 3),
            "actions": {a: sum(1 for v in results if v.action.name == a) for a in ("PASS", "FLAG", "ESCALATE", "HALT")},
            "sample_call_ids": [c.call_id for c in calls[-8:]],
        }

    @app.post("/v1/traffic/start")
    async def traffic_start(req: _TrafficReq | None = None) -> dict[str, Any]:
        cfg = req or _TrafficReq()

        def _on_v(c: CallTranscript, v: AuditVerdict, *, detailed: bool) -> None:
            remember(c, v, detailed=detailed)

        return traffic.start(
            pipe,
            _on_v,
            rate_cps=cfg.rate_cps,
            violation_rate=cfg.violation_rate,
            obfuscation_rate=cfg.obfuscation_rate,
            rogue_share=cfg.rogue_share,
        )

    @app.post("/v1/traffic/stop")
    async def traffic_stop() -> dict[str, Any]:
        return await traffic.stop()

    @app.get("/v1/benchmark/report")
    async def benchmark_report() -> dict[str, Any]:
        return bench.status()

    @app.post("/v1/benchmark/run")
    async def benchmark_run(req: _BenchmarkRunReq | None = None) -> dict[str, Any]:
        cfg = req or _BenchmarkRunReq()
        return bench.start(eng, calls=cfg.calls, eval_calls=cfg.eval_calls, burst_calls=cfg.burst_calls)

    return app


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def _cmd_audit(path: str, out: str | None) -> int:
    from src.engine.pipeline import build_engine

    eng = build_engine()
    sink = open(out, "w", encoding="utf-8") if out else sys.stdout  # noqa: SIM115
    bad = 0
    with open(path, encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, 1):
            if not line.strip():
                continue
            raw = json.loads(line)
            raw = raw.get("transcript", raw)
            try:
                call = CallTranscript.model_validate(raw)
            except Exception as exc:  # noqa: BLE001 - report and continue: one bad record must not stop the batch
                bad += 1
                print(json.dumps({"line": line_no, "error": "invalid_transcript", "detail": str(exc)[:300]}), file=sink)
                continue
            v = eng.audit(call)
            print(v.model_dump_json(), file=sink)
    ok, first_bad = eng.ledger.verify()
    print(json.dumps({"summary": {"calls": eng.metrics.calls, "invalid_records": bad, "actions": dict(eng.metrics.actions),
                                  "ledger_ok": ok, "ledger_head": eng.ledger.head}}), file=sys.stderr)
    if sink is not sys.stdout:
        sink.close()
    return 0


def _cmd_gen_samples(path: str, n: int, seed: int) -> int:
    from src.simulator.generator import generate_call

    rng = random.Random(seed)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for i in range(n):
            g = generate_call(rng, i, violation_rate=0.5, obfuscation_rate=0.4)
            fh.write(json.dumps({"transcript": g.transcript, "expected_categories": sorted(g.labels),
                                 "acceptable_extra": sorted(g.allowed_extra)}) + "\n")
    print(f"wrote {n} sample calls to {path}")
    return 0


def _audit_samples(path: Path, out: Path) -> dict[str, Any]:
    """Audit the shipped sample evaluation file and score it against its expected labels."""
    from src.engine.pipeline import build_engine

    eng = build_engine()
    n = exact = tp = fp = fn = 0
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(path, encoding="utf-8") as fh, open(out, "w", encoding="utf-8") as sink:
        for line in fh:
            if not line.strip():
                continue
            rec = json.loads(line)
            v = eng.audit(CallTranscript.model_validate(rec["transcript"]))
            sink.write(v.model_dump_json() + "\n")  # verdicts carry redacted evidence only
            expected = set(rec.get("expected_categories", []))
            allowed = set(rec.get("acceptable_extra", [])) | {"AGENT_QUARANTINED"}
            got = set(v.categories)
            n += 1
            tp += len(expected & got)
            fn += len(expected - got)
            fp += len(got - expected - allowed)
            exact += expected <= got and not (got - expected - allowed)
    ok, _ = eng.ledger.verify()
    return {"calls": n, "exact_match": exact, "precision": round(tp / max(1, tp + fp), 4),
            "recall": round(tp / max(1, tp + fn), 4), "actions": dict(eng.metrics.actions), "ledger_ok": ok}


def _cmd_all(calls: int, workers: int | None, eval_calls: int) -> int:
    from src.simulator.benchmark import run_benchmark

    t0 = time.perf_counter()
    print("=" * 78 + "\n STEP 1/3 — automated test suite (unit · invariants · adversarial · concurrency)\n" + "=" * 78, flush=True)
    rc = subprocess.call([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(ROOT / "tests")], cwd=ROOT)
    if rc != 0:
        print(f"\nTEST SUITE FAILED (exit {rc}) — aborting before benchmark.", flush=True)
        return rc
    sample_path = ROOT / "data" / "sample_calls.jsonl"
    print("=" * 78 + f"\n STEP 2/3 — audit sample evaluation data ({sample_path.relative_to(ROOT)})\n" + "=" * 78, flush=True)
    samples = _audit_samples(sample_path, ROOT / "reports" / "sample_verdicts.jsonl")
    print(json.dumps(samples, indent=2), flush=True)
    print("=" * 78 + f"\n STEP 3/3 — {calls:,}-call day replay + held-out adversarial benchmark\n" + "=" * 78, flush=True)
    r = run_benchmark(calls=calls, workers=workers, eval_calls=eval_calls, out_dir=ROOT / "reports")
    rep = r["day_replay"]
    r["sample_data_audit"] = samples
    (ROOT / "reports" / "benchmark_report.json").write_text(json.dumps(r, indent=2))
    gates = {
        "sample data: ledger valid": samples["ledger_ok"],
        "zero dropped audits": rep["dropped_audits"] == 0 and r["heldout_adversarial"]["dropped_audits"] == 0,
        "zero engine failures": rep["engine_failures"] == 0,
        "all ledger chains valid": rep["ledger_all_chains_valid"] and r["heldout_adversarial"]["ledger_all_chains_valid"],
        "tamper detected": r["ledger_tamper_drill"]["detected"],
        "streaming == batch": r["streaming_batch_parity"]["mismatches"] == 0,
        "burst: zero drops, bounded queue": r["burst"]["dropped"] == 0 and r["burst"]["max_queue_depth"] <= r["burst"]["queue_capacity"],
    }
    print("Invariant gates:")
    for k, v in gates.items():
        print(f"  [{'PASS' if v else 'FAIL'}] {k}")
    print(f"\nReports: reports/benchmark_report.md · reports/benchmark_report.json · total {time.perf_counter() - t0:.1f}s")
    return 0 if all(gates.values()) else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m src.main", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    s.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")))
    a = sub.add_parser("audit")
    a.add_argument("path")
    a.add_argument("--out")
    b = sub.add_parser("benchmark")
    b.add_argument("--calls", type=int, default=100_000)
    b.add_argument("--workers", type=int, default=None)
    b.add_argument("--eval-calls", type=int, default=20_000)
    sub.add_parser("train")
    g = sub.add_parser("gen-samples")
    g.add_argument("--path", default=str(ROOT / "data" / "sample_calls.jsonl"))
    g.add_argument("-n", type=int, default=200)
    g.add_argument("--seed", type=int, default=42)
    al = sub.add_parser("all")
    al.add_argument("--calls", type=int, default=int(os.environ.get("BENCH_CALLS", "100000")))
    al.add_argument("--workers", type=int, default=None)
    al.add_argument("--eval-calls", type=int, default=int(os.environ.get("EVAL_CALLS", "20000")))
    args = ap.parse_args(argv)

    if args.cmd == "serve":
        import uvicorn

        uvicorn.run(create_app(), host=args.host, port=args.port, log_level="info")
        return 0
    if args.cmd == "audit":
        return _cmd_audit(args.path, args.out)
    if args.cmd == "benchmark":
        from src.simulator.benchmark import run_benchmark

        run_benchmark(calls=args.calls, workers=args.workers, eval_calls=args.eval_calls, out_dir=ROOT / "reports")
        return 0
    if args.cmd == "train":
        from src.engine.tier2_semantic import default_model_dir, recipe_digest, train

        clf = train()
        path = default_model_dir() / f"tier2_{recipe_digest()}.npz"
        clf.save(path)
        print(json.dumps({"saved": str(path), **clf.meta}, indent=2))
        return 0
    if args.cmd == "gen-samples":
        return _cmd_gen_samples(args.path, args.n, args.seed)
    if args.cmd == "all":
        return _cmd_all(args.calls, args.workers, args.eval_calls)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
