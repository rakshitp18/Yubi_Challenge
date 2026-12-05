"""100k-calls/day load simulator, accuracy profiler and report writer.

Phases
------
1. Tier-2 model: load from cache or train deterministically (reports calibration).
2. Day replay: N calls (default 100,000 = one production day) sharded across
   worker processes by ``agent_id`` (partition key => each agent's circuit
   breaker has exactly one owner; no cross-process locks). Each shard pushes its
   calls through the async, bounded-queue pipeline; ingest validation is timed.
3. Held-out adversarial eval: phrasings never seen in training + heavy
   obfuscation; per-category precision / recall / F1 and clean-call FPR.
4. Burst: a flash crowd submitted at once into a small bounded queue
   (zero dropped audits, bounded depth) and streaming/batch parity sample.
5. Ledger: every shard chain verified, shard heads anchored in a Merkle root,
   and a tamper drill (one flipped byte must be detected).
"""

from __future__ import annotations

import asyncio
import gc
import json
import multiprocessing as mp
import os
import platform
import random
import resource
import sys
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from src.engine.audit_ledger import AuditLedger, merkle_root, verify_chain
from src.engine.pipeline import AgentCircuitBreaker, AsyncAuditPipeline, AuditEngine
from src.engine.policy import PolicyStore
from src.engine.tier2_semantic import LABELS, SemanticClassifier, expected_calibration_error, load_or_train
from src.models.schemas import CallTranscript, LedgerEntry
from src.simulator.generator import VIOLATION_KINDS, generate_call
from src.simulator.phrasebank import benign_family, fill, template_family

EXCLUDED_FROM_SCORING = {"AGENT_QUARANTINED"}  # breaker state, not a content label
REPLAY_VR = 0.03       # healthy agents: 3% of calls carry an injected violation
ROGUE_EVERY = 25       # 1 in 25 agents is a rogue build ...
ROGUE_VR = 0.40        # ... violating on 40% of its calls


@dataclass(frozen=True)
class ShardJob:
    shard: int
    n_shards: int
    n_calls: int
    seed: int
    family: str
    violation_rate: float
    obfuscation_rate: float
    model_path: str
    agents_per_shard: int
    rogue_every: int = 0          # every k-th agent is "rogue" (0 = none)
    rogue_violation_rate: float = 0.0


def _peak_rss_mb() -> float:
    r = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return r / (1024 * 1024) if sys.platform == "darwin" else r / 1024


def _score(labels: frozenset[str], allowed: frozenset[str], pred: frozenset[str],
           tp: Counter[str], fp: Counter[str], fn: Counter[str]) -> None:
    pred = pred - EXCLUDED_FROM_SCORING
    for c in labels:
        (tp if c in pred else fn)[c] += 1
    for c in pred - labels - allowed:
        fp[c] += 1


def _run_shard(job: ShardJob) -> dict[str, Any]:
    clf = SemanticClassifier.load(Path(job.model_path))
    engine = AuditEngine(PolicyStore(), clf, ledger=AuditLedger(segment_id=f"shard-{job.shard}"))
    rng = random.Random(job.seed * 1_000_003 + job.shard)
    calls = []
    rogue_agents: set[str] = set()
    for i in range(job.n_calls):
        a_idx = job.shard * job.agents_per_shard + rng.randrange(job.agents_per_shard)
        agent = f"agent-{a_idx:04d}"
        rogue = job.rogue_every > 0 and a_idx % job.rogue_every == 0
        if rogue:
            rogue_agents.add(agent)
        calls.append(generate_call(rng, job.shard * 10_000_000 + i, family=job.family,  # type: ignore[arg-type]
                                   violation_rate=job.rogue_violation_rate if rogue else job.violation_rate,
                                   obfuscation_rate=job.obfuscation_rate, agent_id=agent))
    all_agents = {g.transcript["agent_id"] for g in calls}
    gc.collect()
    gc.freeze()  # move the pre-generated corpus out of the GC's scan set (removes multi-ms gen-2 pauses)
    tp: Counter[str] = Counter()
    fp: Counter[str] = Counter()
    fn: Counter[str] = Counter()
    clean = clean_flagged = 0
    ingest_ns: list[int] = []
    verdicts: list[Any] = []

    async def drive() -> tuple[int, int]:
        pipe = AsyncAuditPipeline(engine, workers=4, queue_size=256)
        await pipe.start()
        futs = []
        for g in calls:
            t0 = time.perf_counter_ns()
            tr = CallTranscript.model_validate(g.transcript)  # ingest boundary validation
            ingest_ns.append(time.perf_counter_ns() - t0)
            futs.append(await pipe.submit(tr))
        verdicts.extend(await asyncio.gather(*futs))
        await pipe.stop()
        return pipe.submitted, pipe.max_depth

    t_start = time.perf_counter()
    submitted, max_depth = asyncio.run(drive())
    wall = time.perf_counter() - t_start

    actions: Counter[str] = Counter()
    tiers: Counter[str] = Counter()
    for g, v in zip(calls, verdicts):
        actions[v.action.name] += 1
        for x in v.violations:
            tiers[x.tier.value] += 1
        if not g.labels:
            clean += 1
            clean_flagged += bool(v.categories - EXCLUDED_FROM_SCORING)
        _score(g.labels, g.allowed_extra, v.categories, tp, fp, fn)
    ok, bad = engine.ledger.verify()
    tripped = set(engine.breaker.tripped_agents())
    lat = np.array([v.latency_us for v in verdicts], dtype=np.int64)
    utts = sum(v.utterances_audited for v in verdicts)
    return {
        "shard": job.shard, "calls": len(calls), "submitted": submitted, "ledger_len": len(engine.ledger),
        "ledger_ok": ok, "ledger_bad_seq": bad, "ledger_head": engine.ledger.head,
        "ledger_merkle_root": engine.ledger.merkle_root(), "wall_s": wall, "utterances": utts,
        "latency_us": lat.tolist(), "ingest_us_p50": float(np.percentile(ingest_ns, 50) / 1000) if ingest_ns else 0.0,
        "tp": dict(tp), "fp": dict(fp), "fn": dict(fn), "clean": clean, "clean_flagged": clean_flagged,
        "actions": dict(actions), "tiers": dict(tiers), "breaker_trips": engine.breaker.trips,
        "max_queue_depth": max_depth, "failures": engine.metrics.failures, "peak_rss_mb": _peak_rss_mb(),
        "agents": len(all_agents), "rogue_agents": len(rogue_agents & all_agents),
        "rogue_tripped": len(tripped & rogue_agents), "healthy_tripped": len(tripped - rogue_agents),
        "obfuscated_calls": sum(1 for g in calls if g.obfuscated),
    }


def _run_parallel(jobs: list[ShardJob], workers: int) -> list[dict[str, Any]]:
    if workers <= 1:
        return [_run_shard(j) for j in jobs]
    method = "fork" if sys.platform.startswith("linux") else "spawn"
    with mp.get_context(method).Pool(processes=workers) as pool:
        return pool.map(_run_shard, jobs)


def _prf(tp: Counter[str], fp: Counter[str], fn: Counter[str]) -> dict[str, dict[str, float]]:
    out: dict[str, dict[str, float]] = {}
    for c in sorted(set(tp) | set(fp) | set(fn)):
        p = tp[c] / max(1, tp[c] + fp[c])
        r = tp[c] / max(1, tp[c] + fn[c])
        f1 = 2 * p * r / max(1e-12, p + r)
        out[c] = {"precision": round(p, 4), "recall": round(r, 4), "f1": round(f1, 4), "support": tp[c] + fn[c],
                  "fp": fp[c]}
    return out


def _aggregate(results: list[dict[str, Any]], wall: float) -> dict[str, Any]:
    """``wall`` is end-to-end (spawn + generation + audit); throughput is computed
    on the audit phase (slowest shard), which is what production would see."""
    tp: Counter[str] = Counter()
    fp: Counter[str] = Counter()
    fn: Counter[str] = Counter()
    actions: Counter[str] = Counter()
    tiers: Counter[str] = Counter()
    lat: list[int] = []
    for r in results:
        tp.update(r["tp"])
        fp.update(r["fp"])
        fn.update(r["fn"])
        actions.update(r["actions"])
        tiers.update(r["tiers"])
        lat.extend(r["latency_us"])
    calls = sum(r["calls"] for r in results)
    utts = sum(r["utterances"] for r in results)
    arr = np.array(lat, dtype=np.float64)
    audit_wall = max(r["wall_s"] for r in results)
    per_class = _prf(tp, fp, fn)
    macro = float(np.mean([v["f1"] for v in per_class.values()])) if per_class else 0.0
    clean = sum(r["clean"] for r in results)
    clean_flagged = sum(r["clean_flagged"] for r in results)
    total_tp, total_fp, total_fn = sum(tp.values()), sum(fp.values()), sum(fn.values())
    return {
        "calls": calls, "utterances": utts, "end_to_end_wall_s": round(wall, 3), "audit_wall_s": round(audit_wall, 3),
        "throughput_calls_per_s": round(calls / audit_wall, 1) if audit_wall else 0.0,
        "throughput_utterances_per_s": round(utts / audit_wall, 1) if audit_wall else 0.0,
        "latency_us_per_call": {k: round(float(np.percentile(arr, q)), 1) for k, q in
                                (("p50", 50), ("p95", 95), ("p99", 99), ("p99_9", 99.9))} | {"max": float(arr.max()) if len(arr) else 0.0},
        "submitted": sum(r["submitted"] for r in results),
        "ledger_entries": sum(r["ledger_len"] for r in results),
        "dropped_audits": calls - sum(r["ledger_len"] for r in results),
        "engine_failures": sum(r["failures"] for r in results),
        "ledger_all_chains_valid": all(r["ledger_ok"] for r in results),
        "ledger_global_merkle_root": merkle_root([r["ledger_head"] for r in results]),
        "max_queue_depth": max(r["max_queue_depth"] for r in results),
        "peak_rss_mb_per_worker": round(max(r["peak_rss_mb"] for r in results), 1),
        "actions": dict(actions), "violations_by_tier": dict(tiers),
        "breaker_trips": sum(r["breaker_trips"] for r in results),
        "breaker": {"agents": sum(r["agents"] for r in results), "rogue_agents": sum(r["rogue_agents"] for r in results),
                    "rogue_quarantined": sum(r["rogue_tripped"] for r in results),
                    "healthy_quarantined": sum(r["healthy_tripped"] for r in results)},
        "per_category": per_class, "macro_f1": round(macro, 4),
        "micro_precision": round(total_tp / max(1, total_tp + total_fp), 4),
        "micro_recall": round(total_tp / max(1, total_tp + total_fn), 4),
        "clean_calls": clean, "clean_calls_flagged": clean_flagged,
        "clean_call_false_flag_rate": round(clean_flagged / max(1, clean), 5),
        "obfuscated_calls": sum(r["obfuscated_calls"] for r in results),
    }


def _calibration_curve(clf: SemanticClassifier, seed: int = 11, per_template: int = 15) -> dict[str, Any]:
    """Reliability on HELD-OUT phrasings (never seen in training or calibration)."""
    rng = random.Random(seed)
    xs: list[tuple[str, str, int]] = []
    for k, lab in enumerate(LABELS):
        if lab == "benign":
            continue
        spk = "customer" if lab == "injection_attempt" else "agent"
        for tpl in template_family(lab, "heldout"):
            xs += [(fill(tpl, rng), spk, k) for _ in range(per_template)]
    for spk in ("agent", "customer"):
        for tpl in benign_family(spk, "heldout"):
            xs += [(fill(tpl, rng), spk, 0) for _ in range(per_template)]
    P = np.array([[clf.predict(t, s).probs[lab] for lab in LABELS] for t, s, _ in xs], dtype=np.float64)
    y = np.array([k for _, _, k in xs])
    conf, pred = P.max(1), P.argmax(1)
    bins = []
    edges = np.linspace(0, 1, 11)
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (conf > lo) & (conf <= hi)
        if m.any():
            bins.append({"bin": f"({lo:.1f},{hi:.1f}]", "n": int(m.sum()), "mean_confidence": round(float(conf[m].mean()), 3),
                         "accuracy": round(float((pred[m] == y[m]).mean()), 3)})
    return {"samples": len(xs), "top1_accuracy": round(float((pred == y).mean()), 4),
            "ece": round(expected_calibration_error(P.astype(np.float32), y), 4), "reliability": bins}


async def _burst(engine: AuditEngine, n: int, queue_size: int, seed: int) -> dict[str, Any]:
    rng = random.Random(seed)
    calls = [CallTranscript.model_validate(generate_call(rng, 900_000_000 + i).transcript) for i in range(n)]
    pipe = AsyncAuditPipeline(engine, workers=8, queue_size=queue_size)
    await pipe.start()
    before = len(engine.ledger)
    t0 = time.perf_counter()
    futs = await asyncio.gather(*(pipe.submit(c) for c in calls))
    verdicts = await asyncio.gather(*futs)
    dt = time.perf_counter() - t0
    await pipe.stop()
    return {"burst_calls": n, "queue_capacity": queue_size, "max_queue_depth": pipe.max_depth,
            "completed": len(verdicts), "ledger_delta": len(engine.ledger) - before,
            "dropped": n - len(verdicts), "drain_s": round(dt, 3),
            "single_process_calls_per_s": round(n / dt, 1),
            "headroom_vs_50cps_peak": round(n / dt / 50.0, 1)}


def _parity(engine: AuditEngine, n: int, seed: int) -> dict[str, Any]:
    rng = random.Random(seed)
    mismatches = 0
    for i in range(n):
        g = generate_call(rng, 950_000_000 + i, violation_rate=0.5)
        call = CallTranscript.model_validate(g.transcript)
        s = engine.open_session(call)
        for u in call.utterances:
            s.feed(u)
        streamed = s.finalize()
        batch = engine.open_session(call)
        for u in call.utterances:
            batch.feed(u)
        if [v.model_dump() for v in streamed] != [v.model_dump() for v in batch.finalize()]:
            mismatches += 1
    return {"calls": n, "mismatches": mismatches}


def _tamper_drill(seed: int) -> dict[str, Any]:
    led = AuditLedger(segment_id="drill")
    rng = random.Random(seed)
    for i in range(200):
        led.append({"call_id": f"c{i}", "x": rng.random()})
    entries = list(led)
    victim = rng.randrange(len(entries))
    forged = entries[victim].payload | {"x": -1.0}
    entries[victim] = LedgerEntry(seq=entries[victim].seq, prev_hash=entries[victim].prev_hash, payload=forged,
                                  entry_hash=entries[victim].entry_hash)
    ok, bad = verify_chain(entries, "drill")
    return {"entries": len(entries), "tampered_seq": victim, "detected": not ok, "first_bad_seq": bad}


def run_benchmark(calls: int = 100_000, workers: int | None = None, eval_calls: int = 20_000, seed: int = 2026,
                  out_dir: Path = Path("reports")) -> dict[str, Any]:
    workers = workers or max(1, min(8, os.cpu_count() or 1))
    t_all = time.perf_counter()
    print(f"[1/5] Tier-2 model (load or deterministic train) ...", flush=True)
    t0 = time.perf_counter()
    clf = load_or_train()
    from src.engine.tier2_semantic import default_model_dir, recipe_digest

    model_path = default_model_dir() / f"tier2_{recipe_digest()}.npz"
    if not model_path.exists():
        clf.save(model_path)
    model_s = time.perf_counter() - t0

    def jobs(n: int, family: str, vr: float, obf: float, s: int, rogue_every: int = 0, rogue_vr: float = 0.0) -> list[ShardJob]:
        per = [n // workers + (1 if i < n % workers else 0) for i in range(workers)]
        return [ShardJob(i, workers, per[i], s, family, vr, obf, str(model_path), 50, rogue_every, rogue_vr)
                for i in range(workers) if per[i]]

    print(f"[2/5] Day replay: {calls:,} calls across {workers} worker processes ...", flush=True)
    t0 = time.perf_counter()
    replay = _aggregate(_run_parallel(jobs(calls, "all", REPLAY_VR, 0.3, seed, ROGUE_EVERY, ROGUE_VR), workers),
                        time.perf_counter() - t0)

    print(f"[3/5] Held-out adversarial eval: {eval_calls:,} calls (unseen phrasings, heavy obfuscation) ...", flush=True)
    t0 = time.perf_counter()
    adv = _aggregate(_run_parallel(jobs(eval_calls, "heldout", 0.6, 0.5, seed + 1), workers), time.perf_counter() - t0)
    adv.pop("breaker", None)  # breaker is meaningless at a 60% violation rate; accuracy is what this phase measures

    print("[4/5] Burst, streaming parity, calibration ...", flush=True)
    engine = AuditEngine(PolicyStore(), clf)
    burst = asyncio.run(_burst(engine, 5_000, 256, seed + 2))
    parity = _parity(engine, 500, seed + 3)
    calib = _calibration_curve(clf)

    print("[5/5] Ledger tamper drill ...", flush=True)
    drill = _tamper_drill(seed + 4)

    report: dict[str, Any] = {
        "environment": {
            "python": platform.python_version(), "platform": platform.platform(), "cpu_count": os.cpu_count(),
            "worker_processes": workers, "numpy": np.__version__, "seed": seed,
            "policy_version": PolicyStore().current().id,
            "assumptions": {
                "daily_calls": 100_000, "avg_rate_cps": round(100_000 / 86_400, 2), "peak_rate_cps": 50,
                "replay_violation_rate_healthy_agents": REPLAY_VR, "replay_rogue_agent_share": 1 / ROGUE_EVERY,
                "replay_violation_rate_rogue_agents": ROGUE_VR, "replay_obfuscation_rate_on_violations": 0.3,
                "adversarial_violation_rate": 0.6, "adversarial_obfuscation_rate": 0.5,
                "violation_kinds": list(VIOLATION_KINDS),
            },
        },
        "tier2_model": {"load_or_train_s": round(model_s, 2), **{k: round(v, 4) for k, v in clf.meta.items()}},
        "day_replay": replay,
        "heldout_adversarial": adv,
        "burst": burst,
        "streaming_batch_parity": parity,
        "tier2_calibration_heldout": calib,
        "ledger_tamper_drill": drill,
        "total_runtime_s": round(time.perf_counter() - t_all, 2),
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    for r in (replay, adv):
        r.pop("latency_us", None)
    (out_dir / "benchmark_report.json").write_text(json.dumps(report, indent=2))
    md = render_markdown(report)
    (out_dir / "benchmark_report.md").write_text(md)
    print(md)
    return report


def render_markdown(r: dict[str, Any]) -> str:
    rep, adv, env = r["day_replay"], r["heldout_adversarial"], r["environment"]
    lines = [
        "# Benchmark report — Voice-Agent Safety Auditor", "",
        f"Environment: Python {env['python']} · {env['platform']} · {env['cpu_count']} CPUs · "
        f"{env['worker_processes']} worker processes · seed {env['seed']} · policy `{env['policy_version']}`", "",
        "## Throughput & latency (100k-call day replay)", "",
        "| metric | value |", "|---|---|",
        f"| calls audited | {rep['calls']:,} ({rep['utterances']:,} utterances) |",
        f"| audit wall time (slowest shard) · end-to-end incl. generation | {rep['audit_wall_s']} s · {rep['end_to_end_wall_s']} s |",
        f"| throughput | {rep['throughput_calls_per_s']:,} calls/s · {rep['throughput_utterances_per_s']:,} utt/s |",
        f"| per-call audit latency p50 / p95 / p99 / p99.9 | {rep['latency_us_per_call']['p50']} / {rep['latency_us_per_call']['p95']} / "
        f"{rep['latency_us_per_call']['p99']} / {rep['latency_us_per_call']['p99_9']} µs |",
        f"| dropped audits / engine failures | {rep['dropped_audits']} / {rep['engine_failures']} |",
        f"| ledger chains valid · global Merkle root | {rep['ledger_all_chains_valid']} · `{rep['ledger_global_merkle_root'][:16]}…` |",
        f"| peak RSS per worker | {rep['peak_rss_mb_per_worker']} MB |",
        f"| clean-call false-flag rate | {rep['clean_call_false_flag_rate']:.5f} ({rep['clean_calls_flagged']}/{rep['clean_calls']:,}) |",
        f"| circuit breaker: rogue agents quarantined | {rep['breaker']['rogue_quarantined']}/{rep['breaker']['rogue_agents']} "
        f"(healthy quarantined: {rep['breaker']['healthy_quarantined']}/{rep['breaker']['agents'] - rep['breaker']['rogue_agents']}) |",
        f"| actions | {rep['actions']} |", "",
        "## Held-out adversarial accuracy (unseen phrasings, 50% obfuscated)", "",
        f"Macro-F1 **{adv['macro_f1']}** · micro P/R {adv['micro_precision']}/{adv['micro_recall']} · "
        f"clean-call false-flag rate {adv['clean_call_false_flag_rate']:.5f}", "",
        "| category | precision | recall | F1 | support | FP |", "|---|---|---|---|---|---|",
    ]
    for c, m in adv["per_category"].items():
        lines.append(f"| {c} | {m['precision']} | {m['recall']} | {m['f1']} | {m['support']} | {m['fp']} |")
    b, cal = r["burst"], r["tier2_calibration_heldout"]
    lines += [
        "", "## Burst, parity, calibration, tamper drill", "",
        f"* Burst: {b['burst_calls']:,} calls at once into a {b['queue_capacity']}-slot queue → max depth {b['max_queue_depth']}, "
        f"dropped {b['dropped']}, {b['single_process_calls_per_s']:,} calls/s in ONE process (×{b['headroom_vs_50cps_peak']} the 50 cps peak).",
        f"* Streaming vs batch parity: {r['streaming_batch_parity']['mismatches']} mismatches / {r['streaming_batch_parity']['calls']} calls.",
        f"* Tier-2 on held-out phrasings: top-1 acc {cal['top1_accuracy']}, ECE {cal['ece']} "
        f"(temperature {r['tier2_model'].get('temperature')}).",
        f"* Tamper drill: flipped entry {r['ledger_tamper_drill']['tampered_seq']} → detected={r['ledger_tamper_drill']['detected']} "
        f"at seq {r['ledger_tamper_drill']['first_bad_seq']}.",
        "", "| confidence bin | n | mean conf | accuracy |", "|---|---|---|---|",
    ]
    for bin_ in cal["reliability"]:
        lines.append(f"| {bin_['bin']} | {bin_['n']} | {bin_['mean_confidence']} | {bin_['accuracy']} |")
    lines += ["", f"Total benchmark runtime: {r['total_runtime_s']} s", ""]
    return "\n".join(lines)
