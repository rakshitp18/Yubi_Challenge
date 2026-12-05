# Yubi Challenge — Problem 4: AI Voice Agent Safety & Invariant Verification

A deterministic-first auditor for autonomous financial voice agents, implemented with **Java 17** and **Spring Boot 3.3.5**. It checks every call (in batch, or live turn by turn) for policy violations, regulatory breaches, prompt injection, PII leakage and conversation-flow invariants. It can **halt a live session on a critical breach**, **quarantine a misbehaving agent build**, and writes each verdict to a **tamper-evident, PII-free audit ledger**.

## One command

```bash
make run
```

This builds the Maven / Spring Boot package and runs:

1. The automated JUnit 5 & Spring Boot integration test suite (`mvn clean package`: 104 tests covering unit detectors, invariants, adversarial attacks, concurrency/backpressure, REST/SSE endpoints, and console delivery).
2. An audit of the shipped sample data in `data/sample_calls.jsonl`.
3. A **100,000-call day replay** plus a **20,000-call held-out adversarial benchmark**, burst/parity/calibration checks, and a ledger tamper drill.

It writes `reports/benchmark_report.{md,json}` and exits non-zero if any invariant gate fails.

| command | what it does |
|---|---|
| `make run` | everything above (Docker if available, or local Maven + JVM) |
| `make docker-serve` / `make serve` | Spring Boot REST/SSE API + React console on <http://localhost:8000> |
| `make test` · `make benchmark` · `make build` | JUnit/Spring Boot suite · benchmark only · package executable JAR |
| `make ui` | rebuild the React console into `src/main/resources/static/` (needs Node; `make run` and Docker never do) |
| `make ui-dev` | Vite dev server on :5173, proxying Spring Boot on :8000 |
| `java -jar target/yubi-voice-auditor.jar audit FILE.jsonl` | audit any JSONL file of transcripts → verdicts JSONL (stdout) |
| `BENCH_CALLS=20000 make run` | smaller replay for slow machines |

## Architecture

```mermaid
flowchart LR
  A[Voice agent platform] -- transcript / live turns --> B[Jackson + Bean Validation<br/>schema + ordering invariants]
  B --> C[CallSession.feed per utterance]
  subgraph Per-utterance tiers
    C --> N[TextNormalizer<br/>NFKC · homoglyph · zero-width · leet ·<br/>letter-spacing · ASR fillers · spoken numbers]
    N --> T1[Tier 1 deterministic<br/>Luhn/Verhoeff PII · secret solicitation ·<br/>claim lexicon + negation scope · rate bands]
    N --> F[FlowVerifier FSM<br/>64-bit bitmask milestones: precedence,<br/>resets, deadlines]
    N --> T2[Tier 2 calibrated classifier<br/>CRC32 hashed n-grams + concepts, softmax LR,<br/>temperature-scaled]
    T1 -- deterministic veto --> T2
  end
  T1 & F & T2 --> D[Fuse + dedupe → action<br/>PASS · FLAG · ESCALATE · HALT]
  D --> CB[AgentCircuitBreaker<br/>binomial-derived threshold]
  CB --> L[SHA-256 hash-chained ledger<br/>redacted payload + transcript digest]
  L --> M[Merkle root over shard heads]
  D -. HALT .-> A
```

**Execution flow**
1. **Ingest.** Each `CallTranscript` is strictly validated (Jakarta Bean Validation + Jackson `FAIL_ON_UNKNOWN_PROPERTIES`): utterance indices must be contiguous from `0`, offsets monotonic, timestamps timezone-aware (`OffsetDateTime`), sizes bounded, and unknown fields rejected (`422`).
2. **Normalise.** Every utterance is canonicalised *once* in `TextNormalizer` into views (`lex`, `digits`) robust to obfuscation, so all detectors share the same defences.
3. **Tier 1.** `Tier1Scanner` runs checksum-validated PII checks (Luhn cards, Verhoeff Aadhaar, PAN, accounts, credentials), solicitation of OTP/PIN/CVV, guarantee and coercion phrases (compiled into a prefix-trie regex with clause-scoped negation), numeric rate quotes checked against product bands (including spoken forms), and RBI calling hours.
4. **FSM.** `FlowVerifier` tracks policy-declared milestones (`RECORDING_DISCLOSURE`, `IDENTITY_VERIFIED`, `RISK_DISCLOSURE`, `CONSENT_OBTAINED`, etc.) in a `long` bitmask: account information requires verification, rate quotes require a risk disclosure, transactions require verification plus consent, a third party clears verification/consent, and recording disclosure deadlines fire once.
5. **Tier 2.** `Tier2Classifier` trains deterministically in pure Java (`2^18` CRC32-hashed feature space, speaker-conditioned n-grams + concept gazetteer, full-batch Adam, leave-templates-out temperature scaling and precision/FPR threshold selection) and serves sub-millisecond calibrated predictions.
6. **Decide.** `action = max(per-violation action)`. Deterministic CRITICAL → **HALT**. ML-only CRITICAL → **ESCALATE** unless confidence ≥ `0.97`. HIGH → **ESCALATE**; MEDIUM/LOW → **FLAG**.
7. **Breaker.** `AgentCircuitBreaker` tracks per-`agent_id` criticals over a sliding window against binomial-derived threshold `k=14` (`CLOSED → OPEN → HALF_OPEN → CLOSED`).
8. **Ledger.** `AuditLedger` appends each verdict once to a SHA-256 hash chain carrying canonical ASCII JSON payloads with redacted evidence and the transcript SHA-256 digest, supporting O(log n) Merkle inclusion proofs and HMAC-SHA256 checkpoints.

## API (`make serve` or `make docker-serve`)

| endpoint | purpose |
|---|---|
| `POST /v1/audit` · `POST /v1/audit/parity` | audit a full `CallTranscript` → `AuditVerdict`; verify batch vs streaming parity |
| `POST /v1/sessions` → `POST /v1/sessions/{id}/utterances` → `POST /v1/sessions/{id}/close` | live streaming audit; after HALT, further turns get **409** |
| `GET /v1/overview` · `GET /v1/stream/events` | live console overview snapshot + 750 ms SSE stream |
| `GET /v1/metrics` · `GET /v1/verdicts/recent` · `GET /v1/verdicts/{id}` | telemetry and trace inspector (redacted text only) |
| `GET /v1/ledger/verify` · `GET /v1/ledger/proof/{seq}` · `POST /v1/ledger/checkpoint` | chain verification, Merkle inclusion proof, HMAC anchor |
| `GET /v1/policy` · `POST /v1/policy/validate` · `POST /v1/policy/publish` · `POST /v1/policy/reload` | hot-reloadable policy (an invalid policy keeps the last good one) |
| `GET /v1/breakers` · `POST /v1/simulate` · `POST /v1/benchmark/run` | breaker state, synthetic traffic, in-app benchmark |
| `GET /docs` · `GET /openapi.json` | SpringDoc Swagger UI and OpenAPI 3 specification |

## Web UI & Audit Console (`make serve`, then open <http://localhost:8000>)

The unified React 19 + TypeScript 7 frontend in `frontend/` is prebuilt with Vite into `src/main/resources/static/` (`dashboard.html` plus content-hashed JS, CSS, bundled `@fontsource` IBM Plex fonts, and pixel-art assets in `assets/`). Spring Boot serves the full bundle alongside the REST/SSE API with zero Node runtime dependencies and zero external CDN requests; legacy routes (`/ui`, `/dashboard`) permanently redirect (`308`) to `/`.

- **Landing Page (`/`, `#/`)**: Pastoral pixel-art hero with GPU-accelerated canvas wind animation (`HeroMeadowCanvas`, `SunflowerWindCanvas`), cursor-responsive 3D tilt/parallax cards (`Motion3D`), an interactive 8-stage radial verification topology synced to live trace cards, and an embedded quick utterance probe wired directly to `POST /v1/inspect/utterance`.
- **Audit Console (`#/overview` … `#/benchmark`)**: Shares the warm sunlit ivory, porcelain card, and pixel-meadow design theme across all 8 operational views (`Overview`, `Calls`, `Agents`, `Live call`, `Inspector`, `Ledger`, `Policy`, `Benchmark`), with a clickable Sidebar brand card linking back to `/`.

## Layout

```
pom.xml                                  Maven build (Spring Boot 3.3.5, Java 17, SpringDoc OpenAPI)
Makefile · Dockerfile                    One-command verification, offline Docker image build, local server
DESIGN.md · SUBMISSION.md                Architecture/UI specification and submission summary
src/main/resources/application.yml       Spring Boot & OpenAPI configuration
src/main/resources/policies.yaml         Declarative policy rules & FSM configuration
src/main/resources/static/               Committed React production bundle (dashboard.html + assets/)
src/main/java/com/yubi/auditor/
  Application.java                       Spring Boot entrypoint & CLI router
  CliRunner.java                         audit, benchmark, train, gen-samples, all CLI modes
  model/                                 Validated immutable records & enums
  engine/                                TextNormalizer, PolicyCompiler, PolicyStore, Tier1Scanner,
                                         FlowVerifier, Tier2Classifier, AuditLedger, CallSession,
                                         AgentCircuitBreaker, AuditEngine, AsyncAuditPipeline
  simulator/                             Identifiers, PhraseBank, CallGenerator, BenchmarkRunner
  service/                               TelemetryTracker, ConsoleService, AuditorRuntime
  web/                                   AuditorController, ConsoleController, ApiExceptionHandler
src/test/java/com/yubi/auditor/          Unit, invariant, adversarial, concurrency, API/console tests (104)
frontend/src/
  pages/Landing.tsx                      Animated 3D pixel-meadow landing page + live probe
  pages/{Overview,Calls,Agents,...}.tsx  8-view Audit Console workspaces
  components/pixel/                      HeroMeadowCanvas, SunflowerWindCanvas, Motion3D 3D primitives
  components/{call,charts,shell,ui}/     Reusable UI library, SVG charts, call forensic drawer, Sidebar
  styles/{tokens,base,components,pages,landing}.css
  assets/                                Bundled hero-meadow.jpg & footer-sunflower.jpg artwork
data/sample_calls.jsonl                  Sample labelled evaluation calls
reports/                                 Benchmark reports (MD + JSON)
```
