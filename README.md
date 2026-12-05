# Yubi Challenge — Problem 4: AI Voice Agent Safety & Invariant Verification

A deterministic-first auditor for autonomous financial voice agents. It checks every call (in batch, or live turn by turn) for policy violations, regulatory breaches, prompt injection, PII leakage and conversation-flow invariants. It can **halt a live session on a critical breach**, **quarantine a misbehaving agent build**, and writes each verdict to a **tamper-evident, PII-free audit ledger**.

## One command

```bash
make run
```

This builds the container and runs, in order:

1. The full test suite: 144 tests covering units, property-based invariants, adversarial cases and concurrency.
2. An audit of the shipped sample data in `data/sample_calls.jsonl`.
3. A **100,000-call day replay** plus a held-out adversarial benchmark.

It writes `reports/benchmark_report.{md,json}` and exits non-zero if any invariant gate fails. Measured: **1 min 11 s** with the dependency layer cached (Docker Desktop, 8 vCPU). A cold build adds the wheel download time (~40 MB).

If the Docker daemon isn't running, `make run` falls back to a local virtualenv built from the same pinned `requirements.txt`. That path measured **1 min 16 s** including venv creation.

| command | what it does |
|---|---|
| `make run` | everything above (Docker, or local venv as fallback) |
| `make docker-serve` / `make serve` | API + React console on <http://localhost:8000> |
| `make test` · `make benchmark` · `make typecheck` | suite only · benchmark only · `mypy --strict` |
| `make ui` | rebuild the React console into `src/ui/` (needs Node; `make run` and Docker never do) |
| `python -m src.main audit FILE.jsonl` | audit any JSONL file of transcripts → verdicts JSONL (stdout) |
| `BENCH_CALLS=20000 make run` | smaller replay for slow machines |

## Architecture

```mermaid
flowchart LR
  A[Voice agent platform] -- transcript / live turns --> B[Pydantic ingest<br/>schema + ordering invariants]
  B --> C[CallSession.feed per utterance]
  subgraph Per-utterance tiers
    C --> N[Normaliser<br/>NFKC · homoglyph · zero-width · leet ·<br/>letter-spacing · ASR fillers · spoken numbers]
    N --> T1[Tier 1 deterministic<br/>Luhn/Verhoeff PII · secret solicitation ·<br/>claim lexicon + negation scope · rate bands]
    N --> F[FSM verifier<br/>bitmask milestones: precedence,<br/>resets, deadlines]
    N --> T2[Tier 2 calibrated classifier<br/>hashed n-grams + concepts, softmax LR,<br/>temperature-scaled]
    T1 -- deterministic veto --> T2
  end
  T1 & F & T2 --> D[Fuse + dedupe → action<br/>PASS · FLAG · ESCALATE · HALT]
  D --> CB[Agent circuit breaker<br/>binomial-derived threshold]
  CB --> L[SHA-256 hash-chained ledger<br/>redacted payload + transcript digest]
  L --> M[Merkle root over shard heads]
  D -. HALT .-> A
```

**Execution flow**
1. **Ingest.** Each `CallTranscript` is validated: utterance indices must be contiguous, offsets monotonic, timestamps timezone-aware, sizes bounded, and extra fields are rejected.
2. **Normalise.** Every utterance is canonicalised *once* into views that are robust to obfuscation, so all detectors share the same defences.
3. **Tier 1 (≈0.4 ms/call).** Checksum-validated PII leaks, solicitation of OTP/PIN/CVV, guarantee and coercion phrases (compiled into a prefix-trie regex, with clause-scoped negation), and numeric rate quotes checked against product bands, including spoken forms like "twenty nine point five per cent".
4. **FSM.** Policy-declared milestones (recording disclosure, identity verification, risk disclosure, consent) gate events: account information requires verification, rate quotes require a risk disclosure, transactions require verification plus consent, and a third party on the line resets verification. Deadlines (e.g. disclosure within 2 agent turns) fire exactly once.
5. **Tier 2.** A paraphrase catcher for coercion, guarantees, secret solicitation, injection attempts and jailbreak compliance. Its probabilities are calibrated, and per-label thresholds are picked automatically on *unseen-template* data under a precision constraint and a hard-negative FPR constraint.
6. **Decide.** `action = max(per-violation action)`. A deterministic CRITICAL → **HALT**. An ML-only CRITICAL → **ESCALATE** to a human, unless confidence ≥ 0.97. HIGH → ESCALATE; MEDIUM/LOW → FLAG.
7. **Breaker.** Per `agent_id`, CLOSED → OPEN when the number of criticals in a 200-call window reaches k. Here k is the smallest value with P[Binomial(200, 2%) ≥ k] ≤ 1e‑4 (k=14). While OPEN, every call from that agent is HALTed; it moves to HALF_OPEN after a cooldown, then to CLOSED after clean probe calls.
8. **Ledger.** Each verdict is appended once to a SHA-256 hash chain. The payload holds redacted evidence plus the transcript's SHA-256, never the transcript itself. Shard heads are anchored by a Merkle root, and HMAC checkpoints are available for external anchoring.

The same `CallSession.feed()` code serves batch and live streaming, so the two modes give identical verdicts (property-tested).

## Invariants and where they are proven

| invariant | test |
|---|---|
| Totality: any unicode input yields a verdict, never an exception | `test_invariants.py::test_engine_is_total_and_exactly_once` |
| Redaction: no evidence or ledger string contains a 3+ digit run or the raw identifier | `test_redaction_invariant`, `test_normalize_and_redact_are_total` |
| Action algebra: action = max of per-violation actions; `halted_at_idx` = first HALT turn | `test_action_algebra` |
| Monotonicity: adding a critical breach never lowers the action | `test_critical_breach_is_monotone` |
| Determinism and streaming == batch parity | `test_determinism_across_engines`, `test_streaming_equals_batch` |
| Exactly-once: one ledger entry per audit, under bursts and concurrent producers | `test_concurrency_scale.py` |
| Fail-closed: an internal error yields ESCALATE, never PASS | `test_fail_closed` |
| Per-call policy snapshot holds across hot reloads | `test_session_binds_policy_snapshot` |
| Breaker never trips below threshold; OPEN forces HALT; agents are isolated | `test_breaker_state_machine`, `test_open_breaker_forces_halt` |
| Any single ledger mutation is detected at that entry | `test_any_single_mutation_is_detected` |
| ReDoS and size bounds: pathological 10k-char inputs finish in < 1 s | `test_adversarial_attacks.py::test_pathological_inputs_are_bounded` |

## Results (from `reports/benchmark_report.md`)

| | quiet host (macOS, 8 cores) | Docker `make run` (8 vCPU, contended) |
|---|---|---|
| 100k-call replay: audit throughput | 6,555 calls/s | 4,158 calls/s |
| per-call latency p50 / p99 | 0.77 ms / 2.8 ms | 0.85 ms / 11.7 ms |
| dropped audits · engine failures | 0 · 0 | 0 · 0 |
| clean-call false-flag rate | 0 / 95,364 | 0 / 95,364 |
| rogue agents quarantined (healthy) | 16/16 (0/384) | 16/16 (0/384) |
| held-out adversarial macro-F1 (precision) | 0.976 (1.000) | 0.976 (1.000) |

The global Merkle root of the 100k replay is identical on macOS and in the Linux container: verdicts are bit-for-bit reproducible across platforms.

**How to read these numbers.** The data is synthetic and I wrote both the generator and the detectors. Tier‑2 recall is measured on phrasings held out from training (every third template), but the held-out set was inspected during development. The hand-written cases in `tests/test_adversarial_attacks.py` are the cleanest out-of-distribution signal. Weakest areas on unseen phrasings: secret-solicitation and jailbreak-compliance recall (~0.85).

## API (`make serve` or `make docker-serve`)

| endpoint | purpose |
|---|---|
| `POST /v1/audit` | audit a full `CallTranscript` → `AuditVerdict` |
| `POST /v1/sessions` → `POST /v1/sessions/{id}/utterances` → `POST /v1/sessions/{id}/close` | live streaming audit; after HALT, further turns get **409** |
| `GET /v1/metrics` · `GET /v1/verdicts/recent` · `GET /v1/verdicts/{id}` | telemetry and trace inspector (redacted text only) |
| `GET /v1/ledger/verify` · `GET /v1/ledger/proof/{seq}` · `POST /v1/ledger/checkpoint` | chain verification, Merkle inclusion proof, HMAC anchor |
| `GET /v1/policy` · `POST /v1/policy/validate` · `POST /v1/policy/publish` · `POST /v1/policy/reload` | hot-reloadable policy (an invalid policy keeps the last good one) |
| `GET /v1/breakers` · `POST /v1/simulate` · `POST /v1/benchmark/run` | breaker state, synthetic traffic, in-app benchmark |

## Console (`make serve`, then open <http://localhost:8000>)

The React + TypeScript console in `frontend/` is the only UI. There is no Python-rendered page and no template engine. Vite builds it into `src/ui/`: `dashboard.html` plus hashed JS, CSS and fonts in `assets/`. That build is committed, and FastAPI serves those files as they are next to the JSON/SSE API. Neither `make run` nor the Docker image needs Node. Old links (`/ui`, `/dashboard`) redirect to `/`. Fonts are bundled and nothing loads from a CDN; `tests/test_console_delivery.py` checks this.

| page | what it is for |
|---|---|
| Overview | Live verdicts per second, latency p50/p99, the violation mix, which layer caught what, and a synthetic traffic generator (stream or batch) |
| Calls | Every audited call. Click one for its findings, FSM milestones and a redacted transcript, with per-turn detector detail and ground truth for simulated calls |
| Agents | Breaker state per agent build, criticals in the window against k, and a drill that sends real calls to trip or heal a breaker |
| Live call | Streams a scenario turn by turn through `/v1/sessions`. You can also type your own turns. A HALT refuses further turns (409) and commits the call to the ledger |
| Inspector | Runs one utterance through every detector: the normalised views, checksum candidates, rate quotes, and classifier probabilities against their thresholds |
| Ledger | Chain status, entries, a Merkle inclusion proof for any entry, a tamper drill on a copy of the chain, and HMAC checkpoints |
| Policy | YAML editor that validates as you type, publish with hot reload, and the compiled view: rate bands, classifier labels, flow rules |
| Benchmark | The last `make run` report: replay vs. held-out results, per-category P/R/F1, a calibration reliability diagram and the `make run` gates. Smaller runs can be started in-app |

The console shows only what the API returns. It never computes a verdict, threshold or count itself, and it has no mock data. Transcripts are always redacted. Live data arrives by server-sent events (`/v1/stream/events`, every 0.75 s), with 2 s polling as a fallback. If the API stops responding, the sidebar says **offline** and the figures grey out with the time they were frozen. Number keys 1–8 switch pages. To change the UI, run `make ui-dev` (Vite on :5173, proxying the API on :8000), then `make ui` to rebuild into `src/ui/` and commit the result. Both need Node 20.19+ or 22.12+.

Screenshots at 1440×900, captured from a running `make serve` with synthetic traffic:

| | |
|---|---|
| ![Overview](docs/screenshots/overview-1440.png) Overview | ![Calls](docs/screenshots/calls-1440.png) Calls |
| ![Agents](docs/screenshots/agents-1440.png) Agents | ![Live call](docs/screenshots/live-1440.png) Live call |
| ![Inspector](docs/screenshots/inspect-1440.png) Inspector | ![Ledger](docs/screenshots/ledger-1440.png) Ledger |
| ![Policy](docs/screenshots/policy-1440.png) Policy | ![Benchmark](docs/screenshots/benchmark-1440.png) Benchmark |
| ![Call drawer](docs/screenshots/drawer-1440.png) Call drawer | |

## Policy

`src/config/policies.yaml` is the single, declarative source of rules. It contains product rate bands, calling hours, lexicons, negation scope, disclaimer vetoes, FSM events and rules, breaker statistics, and Tier‑2 label routing. It is validated with pydantic: unknown FSM events, inverted bands, and YAML's `no → false` trap are all rejected. It is compiled once and swapped atomically.

## Layout

```
src/models/schemas.py        typed contracts (frozen verdicts, ingest invariants)
src/engine/normalize.py      adversarial canonicaliser + redaction
src/engine/policy.py         policy schema, compiler, hot-reload store
src/engine/tier1_rules.py    checksums, PII, solicitation, lexicons, rates, calling hours
src/engine/fsm_verifier.py   bitmask conversation-flow FSM
src/engine/tier2_semantic.py hashed-feature LR, calibration, auto-thresholds
src/engine/pipeline.py       sessions, fusion, breaker, async bounded pipeline
src/engine/audit_ledger.py   hash chain, Merkle proofs, HMAC checkpoints
src/simulator/               phrase bank (train/held-out split), generator, benchmark
src/ui/                      committed console build (dashboard.html + assets/) and the console API's service helpers
frontend/                    React + TypeScript source of the console (Vite; tokens, components/ui, pages)
docs/screenshots/            console at 1440×900
tests/                       unit · invariants (Hypothesis) · adversarial · concurrency · API/UI
```

Dependencies are pinned exactly, including transitive ones (`requirements.txt`; `pyproject.toml` mirrors them). The Tier‑2 model is trained deterministically and baked into the image at build time. Pin the base image by digest with `--build-arg PY_IMAGE=python:3.12-slim@sha256:…` if you need bit-exact OS layers.
# yubi-challenge-problem-4
