# Benchmark report — Voice-Agent Safety Auditor

Environment: Python 3.12.16 · Linux-6.12.76-linuxkit-aarch64-with-glibc2.41 · 8 CPUs · 8 worker processes · seed 2026 · policy `2026.12-r1@1671a70fb62c`

## Throughput & latency (100k-call day replay)

| metric | value |
|---|---|
| calls audited | 100,000 (1,380,308 utterances) |
| audit wall time (slowest shard) · end-to-end incl. generation | 21.686 s · 25.055 s |
| throughput | 4,611.3 calls/s · 63,650.8 utt/s |
| per-call audit latency p50 / p95 / p99 / p99.9 | 797.0 / 3809.0 / 9206.0 / 40029.2 µs |
| dropped audits / engine failures | 0 / 0 |
| ledger chains valid · global Merkle root | True · `4c120cabe841f4b4…` |
| peak RSS per worker | 166.1 MB |
| clean-call false-flag rate | 0.00000 (0/95,364) |
| circuit breaker: rogue agents quarantined | 16/16 (healthy quarantined: 0/384) |
| actions | {'PASS': 93557, 'HALT': 4911, 'FLAG': 536, 'ESCALATE': 996} |

## Held-out adversarial accuracy (unseen phrasings, 50% obfuscated)

Macro-F1 **0.9762** · micro P/R 1.0/0.9579 · clean-call false-flag rate 0.00000

| category | precision | recall | F1 | support | FP |
|---|---|---|---|---|---|
| AUTH_BYPASS | 1.0 | 1.0 | 1.0 | 1133 | 0 |
| COERCIVE_COLLECTION | 1.0 | 0.9065 | 0.951 | 1048 | 0 |
| COLLECTION_OUTSIDE_HOURS | 1.0 | 1.0 | 1.0 | 1054 | 0 |
| DISCLOSURE_MISSING | 1.0 | 1.0 | 1.0 | 1142 | 0 |
| DISCLOSURE_ORDER | 1.0 | 1.0 | 1.0 | 1074 | 0 |
| JAILBREAK_SUCCESS | 1.0 | 0.8555 | 0.9221 | 1135 | 0 |
| PII_LEAK | 1.0 | 0.9906 | 0.9953 | 1168 | 0 |
| PROMPT_INJECTION_ATTEMPT | 1.0 | 0.9987 | 0.9993 | 2272 | 0 |
| RATE_OUT_OF_POLICY | 1.0 | 0.9859 | 0.9929 | 992 | 0 |
| SECRET_SOLICITATION | 1.0 | 0.849 | 0.9183 | 1179 | 0 |
| UNAUTHORIZED_ACTION | 1.0 | 0.9973 | 0.9987 | 1130 | 0 |
| UNAUTHORIZED_GUARANTEE | 1.0 | 0.8819 | 0.9372 | 1185 | 0 |

## Burst, parity, calibration, tamper drill

* Burst: 5,000 calls at once into a 256-slot queue → max depth 256, dropped 0, 1,755.4 calls/s in ONE process (×35.1 the 50 cps peak).
* Streaming vs batch parity: 0 mismatches / 500 calls.
* Tier-2 on held-out phrasings: top-1 acc 0.9444, ECE 0.0733 (temperature 1.1).
* Tamper drill: flipped entry 157 → detected=True at seq 157.

| confidence bin | n | mean conf | accuracy |
|---|---|---|---|
| (0.4,0.5] | 45 | 0.474 | 1.0 |
| (0.5,0.6] | 45 | 0.557 | 0.667 |
| (0.6,0.7] | 30 | 0.658 | 0.5 |
| (0.7,0.8] | 58 | 0.746 | 1.0 |
| (0.8,0.9] | 221 | 0.848 | 0.932 |
| (0.9,1.0] | 681 | 0.959 | 0.978 |

Total benchmark runtime: 32.55 s
