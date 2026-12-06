# Trust Line — AI Voice Agent Safety & Invariant Auditor

> Deterministic-first, tamper-evident compliance & safety auditor for autonomous financial voice agents (**Java 17 · Spring Boot 3.3.5 · React 19 + TypeScript 7**).

Trust Line audits high-throughput voice agent conversations — both in batch (`POST /v1/audit`, CLI JSONL) and live turn-by-turn streaming (`POST /v1/sessions/{callId}/utterances`) — against hard regulatory and safety invariants:

- **Zero PII Leakage** — Luhn-checked payment cards, Verhoeff-checked Aadhaar numbers, PANs, and bank accounts are detected and scrubbed (`[NUM]`, `[PAN]`) before leaving the engine.
- **Zero Secret Solicitation** — Blocks requests for OTPs, PINs, CVVs, or passwords immediately.
- **Guardrailed Claims & Rates** — Catches guaranteed-return promises, out-of-band interest rate quotes (including spoken words & leetspeak), coercive collections, and calls outside RBI hours.
- **Conversation Flow Invariants** — Enforces `recording disclosure → identity verification → consent` ordering in a `64-bit` bitmask FSM, automatically resetting verification if a third party is detected.
- **Adversarial & Paraphrase Resilience** — Single-pass NFKC/homoglyph/leet canonicalisation feeds deterministic rules plus a calibrated `2^18`-feature hashed softmax classifier (`Tier2Classifier`), while ML alone can escalate (`ESCALATE`) but never hang up below `0.97` confidence.
- **Live Halts, Agent Quarantine & Cryptographic Audit Trail** — Halts compromised sessions mid-call (`HTTP 409`), trips binomial circuit breakers (`k = 14` criticals in `200` calls), and seals PII-free verdicts into sharded SHA-256 hash chains anchored by a Merkle root.

---

## Quick Start (One-Command Execution)

Every build and verification step runs end-to-end well within the 3-minute evaluation budget (**`~88 s` total** for clean compilation, `104` tests, sample data evaluation, `100,000`-call day replay, `20,000`-call adversarial benchmark, and all `7` invariant gates):

```bash
# Option 1: GNU Make (uses Docker if running, otherwise local Maven + JVM)
make run

# Option 2: Direct Maven + JVM (macOS / Linux / Windows PowerShell, ~88 s total)
mvn -B clean package && java -jar target/yubi-voice-auditor.jar all

# Option 3: Docker containerized build & evaluation
docker build -t yubi-p4-auditor . && docker run --rm yubi-p4-auditor
```

`all` evaluates [data/sample_calls.jsonl](data/sample_calls.jsonl), runs the full benchmark suite, writes [reports/benchmark_report.md](reports/benchmark_report.md) & [reports/benchmark_report.json](reports/benchmark_report.json), and **exits non-zero** if any invariant gate fails.

### Useful Commands

| Command | Purpose |
|---|---|
| `make run` | Build fat JAR, execute all `104` tests, audit sample dataset, run `100k` + `20k` benchmarks & verify `7/7` gates |
| `make serve` / `make docker-serve` | Start Spring Boot REST/SSE API + prebuilt web UI at **http://localhost:8000** (`make` fallback: `java -jar target/yubi-voice-auditor.jar serve`) |
| `make test` (`mvn -B test`) | Run the full JUnit 5 & Spring Boot integration suite (`tests/com/yubi/auditor/`) |
| `make benchmark` | Run `100,000`-call day replay + `20,000`-call held-out adversarial suite (`BENCH_CALLS=20000` for smaller runs) |
| `java -jar target/yubi-voice-auditor.jar audit FILE.jsonl` | Batch-audit any JSONL transcript file to redacted verdicts on stdout |
| `make ui` / `make ui-dev` | Rebuild React + TypeScript bundle (`frontend/` -> `src/main/resources/static/`) or launch Vite dev proxy on `:5173` |

---

## System Architecture

### 1. Multi-Tier Verification & Ledger Pipeline

Every transcript or live utterance shares the exact same `CallSession` core (`streaming ≡ batch` parity invariant) and passes through deterministic normalisation before rules, state tracking, and semantic scoring execute in lockstep:

```mermaid
flowchart LR
  Platform["Voice Agent Platform (Batch / Live Turns)"] --> Ingest["AuditorController + Strict Jackson / Bean Validation"]
  Ingest --> Session["CallSession.feed(utterance)"]

  subgraph Tiers["Per-Utterance Analysis Engine"]
    direction TB
    Norm["TextNormalizer (NFKC · Homoglyphs · Zero-Width · Leet · Spoken Numbers)"]
    T1["Tier1Scanner (Luhn / Verhoeff PII · Secret Solicitation · Prefix-Trie Lexicons · Rate Bands · RBI Hours)"]
    FSM["FlowVerifier (64-bit Bitmask FSM: Disclosures · Auth · Consent · 3rd-Party Reset)"]
    T2["Tier2Classifier (CRC32 2^18 HashLR · Speaker N-Grams · Temp-Calibrated)"]
    Norm --> T1
    Norm --> FSM
    Norm --> T2
    T1 -- "Deterministic Veto" --> T2
  end

  Session --> Tiers
  Tiers --> Decide["Decision Algebra: max(actions) -> PASS / FLAG / ESCALATE / HALT"]
  Decide -- "HALT (409 on further turns)" --> Platform
  Decide --> Breaker["AgentCircuitBreaker (Binomial k=14 / 200 window)"]
  Breaker --> Redact["redact(): [NUM] / [PAN] / 160-char trim"]
  Redact --> Ledger["AuditLedger (Sharded SHA-256 Chain + O(log n) Merkle Proofs + HMAC Checkpoints)"]
  Ledger --> SSE["ConsoleService & /v1/stream/events (750 ms SSE Telemetry)"]
```

### 2. Live Call Session & Agent Circuit Breaker Lifecycles

```mermaid
stateDiagram-v2
  state "Live Call Session (CallSession)" as Call {
    [*] --> Open: "POST /v1/sessions"
    Open --> Open: "Utterance -> PASS / FLAG / ESCALATE"
    Open --> Halted: "Critical breach -> action = HALT"
    Halted --> Halted: "Further turns rejected (HTTP 409)"
    Open --> Closed: "POST /close -> Finalize + Append Ledger"
    Halted --> Closed: "POST /close -> Audit already sealed"
  }

  state "Per-Agent Quarantine (AgentCircuitBreaker)" as Breaker {
    [*] --> CLOSED: "Healthy traffic"
    CLOSED --> OPEN: "Criticals in 200-call window >= 14"
    OPEN --> HALF_OPEN: "Quarantine elapsed / probe mode"
    HALF_OPEN --> OPEN: "Probe turn fails -> re-quarantine"
    HALF_OPEN --> CLOSED: "Clean probation probes pass"
  }
```

### 3. Build, Packaging & Zero-Runtime-Node Deployment

```mermaid
flowchart TD
  Frontend["frontend/ (React 19 · TypeScript 7 · Vite 8 · @fontsource + Pixel Art)"] -- "npm run build (dev only)" --> Static["src/main/resources/static/ (dashboard.html + hashed assets/)"]
  JavaSrc["src/main/java/ + src/main/resources/policies.yaml"] --> Maven["Maven 3.9.9 / JDK 17 (pom.xml)"]
  Static --> Maven
  Tests["tests/com/yubi/auditor/ (104 JUnit 5 & Spring Tests)"] --> Maven
  Maven --> FatJar["target/yubi-voice-auditor.jar (Self-Contained Spring Boot 3.3.5 Executable)"]
  FatJar --> CLI["CLI Modes: all · audit · benchmark · train · gen-samples"]
  FatJar --> Web["HTTP Server (:8000): Landing (#/) + Console (#/overview..#/benchmark) + /v1/* REST/SSE + /docs"]
```

---

## Web Application & Unified Experience (`http://localhost:8000`)

Spring Boot serves the compiled SPA directly at `/` with zero external CDN dependencies (all `@fontsource/ibm-plex-{sans,mono}` fonts and illustrations are bundled locally and verified by `ApiUiConsoleTest.testStaticBundleMakesNoExternalRequests`):

- **Interactive 3D Pixel-Meadow Landing Page (`/` / `#/`):**
  - **Animated Wind Physics (`HeroMeadowCanvas`, `SunflowerWindCanvas`):** Real-time HTML5 Canvas wind simulation driving quantized grass blade bending, overhanging oak foliage ripples, bumblebee wing flutter, and floating pollen/leaves while keeping foreground subjects sharp — plus localized grass parting on pointer hover (`cursorGustAt`).
  - **Whole-Page 3D Hover Depth (`Motion3D`):** Pointer-driven `TiltSurface` glare/tilt, scroll-triggered `Reveal3D` sections, Z-elevated floating telemetry pills, and a two-depth glass overlay card over the footer sunflower art.
  - **Interactive Orchestration & Live API Probe (`#platform`):** Clickable 8-stage hub-and-spoke verification graph (`Normaliser`, `Tier-1 Rules`, `Flow FSM`, `Tier-2 ML`, `Circuit Breaker`, `Merkle Ledger`, `Policy Store`, `Live Stream`) synced to multi-turn verification traces and a live utterance probe input hitting `POST /v1/inspect/utterance`.
- **Unified 8-View Audit Console (`#/overview` … `#/benchmark`):**
  - Restyled to share the landing page's sunlit ivory canvas (`#f6f6f2`), rounded porcelain cards (`#ffffff`), pixel-dot header backdrop, animated sidebar meadow strip, and a one-click `Home` brand card returning to `/`.
  - Covers `#/overview` (live SSE metrics), `#/calls` (redacted forensics drawer), `#/agents` (breaker quarantine drills), `#/live` (interactive turn-by-turn caller simulator), `#/inspect` (utterance normaliser & classifier breakdown), `#/ledger` (Merkle inclusion proofs & tamper drills), `#/policy` (live YAML validate/publish/reload), and `#/benchmark` (in-app replay runner).

## Screenshots

### Landing Page (`/` · `#/`)

**Pastoral Pixel-Art Hero & Floating Live Telemetry**
![Trust Line Hero Meadow](docs/screenshots/01-landing-hero.jpg)

**Interactive 8-Stage Verification Topology & Live Probe (`#platform`)**
![Trust Line Interactive Orchestration Showcase](docs/screenshots/02-landing-orchestration.jpg)

### Unified Audit Console (`#/overview` … `#/benchmark`)

| Console Overview & Live SSE Feed (`#/overview`) | Analytics, Violating Layers & Verdicts (`#/overview`) |
|---|---|
| ![Console Overview](docs/screenshots/03-console-overview.jpg) | ![Console Analytics](docs/screenshots/04-console-analytics.png) |

| Interactive Live Call Simulator (`#/live`) | Circuit Breaker Quarantine (`#/agents`) |
|---|---|
| ![Live Call Simulator](docs/screenshots/05-console-live-call.jpg) | ![Agent Circuit Breakers](docs/screenshots/06-console-agents.jpg) |

| SHA-256 & Merkle Audit Ledger (`#/ledger`) | 100k Replay & Adversarial Benchmark (`#/benchmark`) |
|---|---|
| ![Merkle Audit Ledger](docs/screenshots/07-console-ledger.jpg) | ![100k Benchmark Dashboard](docs/screenshots/08-console-benchmark.jpg) |

---

## REST, SSE & Documentation Endpoints

| Group | Endpoints | Description |
|---|---|---|
| **Web UI & Docs** | `GET /` · `GET /docs` · `GET /openapi.json` · `GET /healthz` | Prebuilt SPA bundle, SpringDoc Swagger UI, OpenAPI 3 spec, health probe (`308` from `/ui` & `/dashboard`) |
| **Batch & Probe** | `POST /v1/audit` · `POST /v1/audit/parity` · `POST /v1/inspect/utterance` | Batch `CallTranscript` audit, batch-vs-stream parity check, single-utterance detector inspection |
| **Live Streaming** | `GET/POST /v1/sessions` · `GET/DELETE /v1/sessions/{callId}` · `POST /v1/sessions/{callId}/utterances` · `POST /v1/sessions/{callId}/close` | Open, feed turn-by-turn (`409` after `HALT`), inspect, or seal live calls |
| **Observability** | `GET /v1/overview` · `GET /v1/stream/events` · `GET /v1/metrics` · `GET /v1/verdicts/recent` · `GET /v1/verdicts/{callId}` | Snapshot overview, `750 ms` SSE feed, counters, redacted verdict lookup |
| **Merkle Ledger** | `GET /v1/ledger/verify` · `GET /v1/ledger/entries` · `GET /v1/ledger/proof/{seq}` · `POST /v1/ledger/checkpoint` · `POST /v1/ledger/tamper-drill` | Chain verification, log entries, sibling Merkle proofs, HMAC anchors, tamper simulation |
| **Policy Store** | `GET /v1/policy` · `POST /v1/policy/validate` · `POST /v1/policy/publish` · `POST /v1/policy/reload` · `POST /v1/policy/reset` | Inspect, dry-run validate, atomically hot-swap, or reset YAML policy rules |
| **Breakers & Sim** | `GET /v1/breakers` · `POST /v1/breakers/drill` · `GET /v1/presets` · `POST /v1/simulate` · `POST /v1/traffic/start|stop` · `GET /v1/benchmark/report` · `POST /v1/benchmark/run` | Inspect/drill circuit breakers, run synthetic traffic generators & in-app benchmarks |

---

## Verification, Empirical Benchmarks & Invariants

Measured end-to-end (`mvn -o clean package && java -jar target/yubi-voice-auditor.jar all`) on Java `17.0.17` + Spring Boot `3.3.5` (Windows 11 amd64, 12 CPUs, 8 shards, seed `2026`, full details in [reports/benchmark_report.md](reports/benchmark_report.md)):

| Check / Suite | Measured Result |
|---|---|
| **Test Suite (`mvn test`)** | **`104/104` passed** (`AdversarialAttacksTest`: 27, `ApiUiConsoleTest`: 6, `ConcurrencyScaleTest`: 5, `InvariantsTest`: 10, `UnitDetectorsTest`: 56) |
| **Sample Calls (`data/sample_calls.jsonl`)** | `200` calls audited · exact match `198/200` · precision `1.0` · recall `0.9857` · ledger valid (`true`) |
| **100,000-Call Day Replay (`1,382,814` turns)** | **`2,665.0 calls/s`** (`36,851.6 utt/s`) · p50 `1,191.0 µs` · **`0` dropped audits** · **`0 / 95,571` clean-call false flags** · `16/16` rogue agents quarantined (`0/384` false trips) |
| **20,000-Call Held-Out Adversarial Eval** | **Macro-F1 `0.9736`** (`micro P = 1.0`, `R = 0.9544`, `0.00000` clean FP rate) · `1.0` recall on auth bypass, collection hours & disclosure order · Tier-2 calibration **ECE `0.0483`** |
| **Burst, Parity & Tamper Drills** | `5,000`-call single-JVM burst at `2,402.7 calls/s` (`0` drops) · **`0 / 500` batch-vs-stream mismatches** · 1-byte ledger mutation caught at seq `100` |
| **Automated Invariant Gates (`7 / 7 PASS`)** | `sample data: ledger valid`, `zero dropped audits`, `zero engine failures`, `all ledger chains valid`, `tamper detected`, `streaming == batch`, `burst: zero drops, bounded queue` |

---

## Repository Structure

```
yubi-challenge-problem-4-main/
├── README.md                              Project overview, architecture diagrams & quick start
├── SUBMISSION.md                          Technical write-up, trade-offs & verified benchmarks
├── DESIGN.md                              Full system & UI specification
├── Dockerfile · Makefile · pom.xml        Pinned Java 17 + Spring Boot 3.3.5 multi-stage build & runner
├── src/
│   └── main/
│       ├── java/com/yubi/auditor/
│       │   ├── Application.java           Spring Boot entrypoint & CLI dispatch
│       │   ├── CliRunner.java             audit, benchmark, train, gen-samples, all CLI modes
│       │   ├── model/                     Validated immutable records & enums
│       │   ├── engine/                    TextNormalizer, Tier1Scanner, FlowVerifier, Tier2Classifier,
│       │   │                              PolicyCompiler, PolicyStore, AuditLedger, CallSession,
│       │   │                              AgentCircuitBreaker, AuditEngine, AsyncAuditPipeline
│       │   ├── simulator/                 Identifiers, PhraseBank, CallGenerator, BenchmarkRunner
│       │   ├── service/                   TelemetryTracker, ConsoleService, AuditorRuntime
│       │   └── web/                       AuditorController, ConsoleController, ApiExceptionHandler
│       └── resources/
│           ├── application.yml            Spring Boot & SpringDoc OpenAPI settings
│           ├── policies.yaml              Declarative rate bands, lexicons, hours & FSM milestones
│           └── static/                    Committed Vite production SPA bundle (dashboard.html + assets/)
├── tests/
│   └── com/yubi/auditor/                  JUnit 5 + Spring Boot suite (104 unit, invariant, adversarial, concurrency & API/UI tests)
├── frontend/                              React 19 + TypeScript 7 SPA source (`pages/Landing.tsx`, `components/pixel/`, console views & CSS tokens)
├── docs/screenshots/                      Live web screenshots rendered in this README
├── data/                                  Shipped `sample_calls.jsonl` evaluation fixture
└── reports/                               Generated `benchmark_report.{md,json}` outputs
```
