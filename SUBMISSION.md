**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification  
**Candidate Name:** Rakshit Pandey  
**Institution & Roll Identifier:** Vellore Institute of Technology, Bhopal | 23BCE11664
**GitHub Repository Link:** https://github.com/rakshitp18/Yubi_Challenge  
**Target Commit Hash:** 035bae014f25d5403da24a409b9a29f05e18f48a

  

---

## 1. Problem Definition
Voice agents handle 100k financial calls/day (~1.16 cps average, 50+ cps peaks). Every call must be audited against strict invariants: zero PII leakage (card, Aadhaar, PAN, accounts), zero OTP/PIN/CVV solicitation, zero guaranteed-return or out-of-band rate claims, zero coercive collection language, disclosure -> verification -> consent turn ordering, and RBI calling hours. The auditor must resist paraphrase, obfuscation, and prompt injection, maintain a tamper-evident ledger, and halt compromised live calls before further utterances proceed.

## 2. Solution Approach & Execution Flow
1. The voice platform submits a complete transcript (`POST /v1/audit`) or streams turns (`POST /v1/sessions/{id}/utterances`).
2. Each utterance is canonicalised once in `TextNormalizer`, then evaluated in parallel across deterministic `Tier1Scanner`, stateful `FlowVerifier` FSM, and calibrated semantic `Tier2Classifier`.
3. `action = max(per-violation actions)` yields `PASS`, `FLAG`, `ESCALATE`, or **`HALT`**. A strictly halted live session locks immediately and rejects subsequent utterances with **HTTP 409**.
4. Repeat offenders trip per-agent binomial circuit breakers (`CLOSED -> OPEN -> HALF_OPEN`), and each verdict appends once to a SHA-256 hash-chained, PII-free `AuditLedger` with Merkle inclusion proofs.

**Trade-off:** Deterministic-first rules guarantee fast, explainable blocking and zero false halts; calibrated semantic ML boosts paraphrase recall while routing uncertain ML-only criticals (`p < 0.97`) to human escalation (`ESCALATE`) instead of terminating legitimate customer calls.

## 3. User Interface (Landing Page & Unified Audit Console)
Served prebuilt by Spring Boot 3.3.5 from `src/main/resources/static/` (`dashboard.html` + hashed `assets/`, zero Node runtime needed in production or Docker, zero external CDN URLs):
- **Animated 3D Landing Page (`/` / `#/`):** Built in React 19 + TypeScript 7 (`Landing.tsx`, `PixelWindScenes.tsx`, `Motion3D.tsx`) featuring a sunlit pixel-meadow canvas with live blowing grass/foliage physics (`HeroMeadowCanvas`, `SunflowerWindCanvas`), cursor-responsive 3D depth/tilt across every band, an interactive 8-stage hub-and-spoke verification graph synced to live verdict traces, and a quick-probe bar hitting `POST /v1/inspect/utterance`.
- **8-View Audit Console (`#/overview` … `#/benchmark`):** Unifies telemetry streaming (`0.75 s` SSE + polling watchdog fallback), call forensics (always server-redacted), circuit-breaker quarantine drills, live turn streaming, utterance inspection, Merkle ledger tamper verification, atomic YAML policy publishing, and benchmark visualization in one cohesive theme matching the landing page.

## 4. System Architecture & Technical Approach
- **Runtime Stack:** **Java 17** + **Spring Boot 3.3.5** with Jackson strict schema enforcement (`FAIL_ON_UNKNOWN_PROPERTIES`) + Jakarta Bean Validation (`422` on schema/index/offset/timestamp violations).
- **Normaliser (`TextNormalizer`):** Single-pass NFKC normalization, homoglyph folding, zero-width stripping, leetspeak decoding, letter-spacing collapse, ASR filler removal, and spoken-number conversion (`"twenty two percent"` -> `22 percent`).
- **Tier 1 (`Tier1Scanner`):** Luhn & Verhoeff checksum-validated PII detection, secret solicitation windows, compiled lexicon regexes with clause-scoped negation, numeric rate-band checks, and RBI calling-hour enforcement.
- **FSM (`FlowVerifier`):** 64-bit `long` bitmask milestones tracking recording disclosure deadlines, identity verification before account disclosures, risk disclosure before rate quotes, consent gating, and third-party detection resets in `O(1)` per turn.
- **Tier 2 (`Tier2Classifier`):** Pure-Java calibrated 6-class softmax regression over `2^18` CRC32-hashed speaker-conditioned n-grams and concept features trained via full-batch Adam (`tier2_<hash>.bin`), temperature-scaled on held-out templates with threshold bounds (`precision >= 0.98`, `hard-negative FPR <= 1%`).
- **Breaker (`AgentCircuitBreaker`):** Binomial-derived critical count threshold (`k = 14` in `200`-call window so `P[Binomial(200, 2%) >= 14] <= 1e-4`).
- **Concurrency (`AsyncAuditPipeline`):** Bounded queue with backpressure and `agent_id`-sharded serial execution paths paired with per-shard hash chains anchored under a global Merkle root.

## 5. Invariants, Concurrency & Edge Conditions
Verified by **104 automated JUnit 5 & Spring Boot tests** in `tests/com/yubi/auditor/` across `AdversarialAttacksTest` (27), `ApiUiConsoleTest` (6), `ConcurrencyScaleTest` (5), `InvariantsTest` (10), and `UnitDetectorsTest` (56):
- Totality across arbitrary Unicode and pathological ReDoS-shaped inputs (`< 1 s`).
- Strict redaction (`redact()` masks 3+ digit runs -> `[NUM]`, PANs -> `[PAN]`, 160-char bound).
- Action monotonicity (`action = max` over violations) and halting turn provenance (`halted_at`).
- Exact streaming-vs-batch determinism (`0` parity mismatches across 500 sampled calls).
- Exactly one ledger entry per audit under concurrent bursts (`5,000`-call burst, `0` drops).
- Fail-closed fallback (`ESCALATE`, never `PASS`, on internal error) and per-session policy snapshot isolation across hot reloads.
- Cryptographic chain tamper detection (1-byte mutation caught at exact sequence index) and bundle offline self-containment checks (`ApiUiConsoleTest`).

## 6. Empirical Benchmarks (`reports/benchmark_report.{md,json}`)
Environment: **Java 17.0.17 · Spring Boot 3.3.5 · Windows 11 amd64 · 12 CPUs · 8 worker shards · seed 2026 · policy `2026.12-r1@95cc6795a0ea`**.
- **100,000-call day replay (`1,382,814` utterances):** **2,665.0 calls/s** (`36,851.6` utt/s), p50 latency **1,191.0 µs**, p95 **16,049.1 µs**, **0** dropped audits / engine failures, **0/95,571 clean-call false flags**, **16/16** rogue agents quarantined (**0/384** healthy agents quarantined), global Merkle root valid.
- **Held-out adversarial benchmark (unseen phrasings, 50% obfuscated):** **Macro-F1 0.9736** (`micro P = 1.000`, `R = 0.9544`, `0.00000` clean false-flag rate); `1.000` recall on flow/auth bypass, collection hours, disclosure order/missing; `0.997+` on PII & injection.
- **Burst, calibration & tamper drills:** Single-JVM `5,000`-call burst at **2,402.7 calls/s** (`×48.1` the 50 cps peak, `0` dropped); held-out Tier-2 calibration **ECE 0.0483** (`top-1 acc 0.9306`); `0/500` batch-vs-streaming parity mismatches; injected ledger tampering caught immediately at sequence `100`.

*Caveat: Benchmark evaluation calls are synthetic; generator and detectors share an author, and held-out templates remain synthetic approximations of production telephony transcripts.*

## 7. Trade-Off Analysis & Scalability Limits
- **Pure-Java Linear Classifier vs Transformer:** Sub-millisecond deterministic inference with zero external GPU/Python process dependency, trading open-world paraphrase generality for strict explainability and predictable latency.
- **Compiled Trie Regex vs Naive Scans:** Linear-time scan behavior on adversarial inputs while preserving readable rule definitions in `src/main/resources/policies.yaml`.
- **Sharded Hash Chains + Merkle Root:** Avoids global mutex contention across worker shards while preserving global tamper-evidence across shard heads.
- **At `10×` Scale:** Single-JVM throughput and in-memory verdict/ledger retention become primary bounds; horizontal scale partitions calls by `agent_id` across Kafka workers writing into WORM storage with periodic HMAC/Merkle anchors and async Tier-2 distillation from an offline LLM judge.
