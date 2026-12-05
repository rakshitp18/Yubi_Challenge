**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** [Full Name]
**Institution & Roll Identifier:** [College Name | Roll Number]
**GitHub Repository Link:** [URL]
**Target Commit Hash:** [SHA]





## 1. Problem Definition
Voice agents handle 100k financial calls/day (1.16 cps average, 50+ cps peaks). Every call must be audited against hard rules: no PII leakage, no OTP/PIN/CVV solicitation, no guaranteed or out-of-band rate claims, no coercive collections, disclosure → verification → consent ordering, and RBI calling hours. The audit must resist paraphrase, obfuscation and prompt injection, be tamper-evident, and stop live calls.

## 2. Solution Approach with Use Case
1. The platform posts a transcript, or streams turns to `/v1/sessions/{id}/utterances`.
2. Each turn is canonicalised, then checked by deterministic rules, a flow FSM and a calibrated classifier.
3. The verdict is PASS, FLAG, ESCALATE or **HALT**. A halted session rejects further turns (409).
4. Repeat offenders are quarantined; verdicts go to a hash-chained, PII-free ledger.

**Trade-off:** deterministic first (auditable, fast); ML adds paraphrase recall. ML-only criticals *escalate* rather than hang up: a false halt costs a customer call.

## 3. User Interface
React console, the only UI, served prebuilt by FastAPI, so `make run`/Docker never need Node. Shows API data only, always redacted, with an explicit offline state: live telemetry, call streaming, traces, inspector, breaker drills, Merkle ledger, policy hot reload, benchmarks.

## 4. System Architecture & Technical Approach
- **Normaliser:** NFKC, homoglyphs, zero-width, leetspeak, letter-spacing, ASR fillers, spoken numbers ("twenty nine point five per cent" → 29.5).
- **Tier 1:** Luhn- and Verhoeff-validated identifiers; prefix-trie regexes (an Aho-Corasick-equivalent automaton running in C) with clause-scoped negation; rate quotes parsed and checked against product bands.
- **FSM:** a bitmask over policy-declared milestones with precedence, reset and deadline rules; O(1) memory per session.
- **Tier 2:** hashed, speaker-conditioned n-grams plus concept features feeding a numpy softmax regression (~13 µs per turn). Calibration is leave-templates-out. Thresholds are auto-selected under precision ≥ 0.98 and hard-negative FPR ≤ 1%.
- **Breaker:** threshold k is the smallest value with P[Binomial(200, 2%) ≥ k] ≤ 1e-4.
- **Runtime:** asyncio bounded queue (backpressure); `agent_id`-keyed shards need no cross-process locks.

## 5. Invariants, Concurrency & Edge Conditions
Proven with Hypothesis property tests:
- totality on arbitrary unicode;
- redaction (no 3+ digit run is ever persisted);
- action = max over violations;
- monotonicity;
- determinism and streaming ≡ batch;
- exactly one ledger entry per audit under bursts;
- fail-closed behaviour;
- a per-call policy snapshot that survives hot reloads;
- breaker soundness;
- detection of any ledger mutation.

Adversarial tests cover obfuscated and spoken PII, split-turn injection, ReDoS-shaped inputs (< 1 s), replayed turns and interleaved concurrent sessions.

## 6. Empirical Benchmarks
Environment: 8 cores, Python 3.12, seed 2026; full numbers in `reports/benchmark_report.json`.
- **100k-call replay:** 6.6k calls/s (4.2k in contended Docker). p50 0.77 ms, p99 2.8 ms. 0 dropped audits. **0 false flags on 95,364 clean calls.** Breaker caught 16/16 rogue agents and 0/384 healthy ones.
- **Held-out phrasings, 50% obfuscated (20k calls):** macro-F1 0.976 at precision 1.000. Recall is 1.00 on flow, PII, rates and injection, and 0.85–0.91 on solicitation, jailbreak, coercion and guarantees.
- **Calibration and burst:** Tier-2 ECE 0.073 on unseen phrasings; a 5,000-call burst dropped nothing.
- **Reproducibility:** the global Merkle root is identical on macOS and in the Linux container.

Caveat: the data is synthetic, generator and detectors share an author, and held-out templates were inspected while debugging.

## 7. Trade-Off Analysis & Scalability Limits
- **Linear model vs transformer:** ~1000× cheaper and deterministic, but paraphrase recall is weaker.
- **C regex-trie vs pure-Python Aho-Corasick:** the trie is ~50× faster.
- **Per-shard hash chains:** no global lock, but a Merkle anchor is needed across shards.

At 10× load the bottlenecks are Python CPU per turn (~70 µs) and the in-memory ledger writer. Remediation: `agent_id`-partitioned Kafka, stateless workers, a WORM ledger with HMAC/Merkle anchors, and Tier 2 distilled from an offline LLM judge.

## 8. AI Assistance Audit Log
**Tools:** Claude Code (Claude Opus 5.5); every change was reviewed and benchmarked.

**Flaws the AI introduced, and their fixes:**
1. **Calibration on training templates.** The temperature hit the grid floor and ECE showed ≈ 0. Diagnosed from the boundary value; fixed with leave-templates-out calibration.
2. **Base-rate blindness.** Thresholds tuned on a class-balanced fold produced 212 clean-call false alarms. Fixed with a hard-negative FPR constraint and a 0.5 floor.
3. **Guessed breaker threshold.** It quarantined 127 of 384 healthy agents; replaced with the binomial-derived k.
4. **Stale model cache key.** Stale weights were served after logic changes; the key now hashes whole module sources.
5. **Traps.** YAML parsed `no` as false; locally imported annotations made every POST return 422; opentelemetry 1.46 broke fastapi. Each is now pinned or regression-tested.



