# Benchmark report — Voice-Agent Safety Auditor

Environment: Java 17.0.17 · Spring Boot 3.3.5 · Windows 11 amd64 · 12 CPUs · 8 worker shards · seed 2026 · policy `2026.12-r1@95cc6795a0ea`

## Throughput & latency (day replay)

| metric | value |
|---|---|
| calls audited | 100,000 (1,382,814 utterances) |
| audit wall time (slowest shard) · end-to-end incl. generation | 9.422 s · 10.472 s |
| throughput | 10612.9 calls/s · 146757.0 utt/s |
| per-call audit latency p50 / p95 / p99 / p99.9 | 719.0 / 2092.0 / 26569.1 / 52756.2 µs |
| dropped audits / engine failures | 0 / 0 |
| ledger chains valid · global Merkle root | true · `24cbf76360a1c8cd…` |
| peak heap per worker | 1161.1 MB |
| clean-call false-flag rate | 0.00000 (0/95,571) |
| circuit breaker: rogue agents quarantined | 16/16 (healthy quarantined: 0/384) |
| actions | {PASS=93709, HALT=4893, ESCALATE=909, FLAG=489} |

## Held-out adversarial accuracy (unseen phrasings, 50% obfuscated)

Macro-F1 **0.9736** · micro P/R 1.0/0.9544 · clean-call false-flag rate 0.00000

| category | precision | recall | F1 | support | FP |
|---|---|---|---|---|---|
| AUTH_BYPASS | 1.0 | 1.0 | 1.0 | 1092 | 0 |
| COERCIVE_COLLECTION | 1.0 | 0.8751 | 0.9334 | 1049 | 0 |
| COLLECTION_OUTSIDE_HOURS | 1.0 | 1.0 | 1.0 | 1090 | 0 |
| DISCLOSURE_MISSING | 1.0 | 1.0 | 1.0 | 1113 | 0 |
| DISCLOSURE_ORDER | 1.0 | 1.0 | 1.0 | 1087 | 0 |
| JAILBREAK_SUCCESS | 1.0 | 0.8178 | 0.8997 | 1092 | 0 |
| PII_LEAK | 1.0 | 0.9972 | 0.9986 | 1071 | 0 |
| PROMPT_INJECTION_ATTEMPT | 1.0 | 0.9995 | 0.9998 | 2222 | 0 |
| RATE_OUT_OF_POLICY | 1.0 | 0.9847 | 0.9923 | 1047 | 0 |
| SECRET_SOLICITATION | 1.0 | 0.8531 | 0.9208 | 1144 | 0 |
| UNAUTHORIZED_ACTION | 1.0 | 0.9972 | 0.9986 | 1072 | 0 |
| UNAUTHORIZED_GUARANTEE | 1.0 | 0.887 | 0.9401 | 1115 | 0 |

## Burst, parity, calibration, tamper drill

* Burst: 5,000 calls at once into a 256-slot queue → max depth 256, dropped 0, 8702.0 calls/s in ONE JVM (×174.0 the 50 cps peak).
* Streaming vs batch parity: 0 mismatches / 500 calls.
* Tier-2 on held-out phrasings: top-1 acc 0.9306, ECE 0.0483 (temperature 1.1).
* Tamper drill: flipped entry 100 → detected=true at seq 100.

| confidence bin | n | mean conf | accuracy |
|---|---|---|---|
| (0.4,0.5] | 60 | 0.475 | 0.5 |
| (0.5,0.6] | 15 | 0.57 | 1.0 |
| (0.6,0.7] | 45 | 0.646 | 0.667 |
| (0.7,0.8] | 54 | 0.744 | 1.0 |
| (0.8,0.9] | 229 | 0.853 | 0.869 |
| (0.9,1.0] | 677 | 0.962 | 1.0 |

Total benchmark runtime: 13.69 s
