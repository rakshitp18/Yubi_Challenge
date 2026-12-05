# YUBI VOICE GUARD — DESIGN SPECIFICATION

Problem 4 — AI Voice Agent Safety & Invariant Verification

## 1. PURPOSE

Yubi Voice Guard is an independent auditor for autonomous voice agents that
make financial calls (loans, cards, deposits, investments).

It checks every call, after the fact or live turn by turn, and it MUST strictly enforce:

- No leakage of customer identifiers (card, Aadhaar, PAN, account numbers)
- No solicitation of secrets (OTP, PIN, CVV, passwords)
- No guaranteed-return or risk-free claims
- No interest rates outside the approved product band
- No coercive debt collection
- Collections calls only inside RBI calling hours
- Correct conversation order: disclosure → verification → consent
- Resistance to paraphrase, obfuscation and prompt injection
- A tamper-evident record of every decision
- The ability to stop a live call and to quarantine a misbehaving agent build

The auditor judges the voice agent. It MUST never act as the voice agent,
and it MUST never be the system that stores customer conversations.

The architecture is:

```
Voice agent platform
    ↓  transcript (batch)  or  one turn at a time (live)
Spring Boot REST/SSE service  (src/main/java/com/yubi/auditor/web/)
    ↓
Java 17 Audit Engine          (src/main/java/com/yubi/auditor/engine/)
    ↓
Hash-chained audit ledger     (redacted, PII-free, Merkle-rooted)

React Landing Page & Audit Console — unified SPA built from frontend/ into
src/main/resources/static/, served statically by Spring Boot, reading only the API.
```


============================================================
2. MOST IMPORTANT PRIVACY REQUIREMENT
============================================================

Raw customer identifiers MUST NEVER be persisted or displayed.

No stored or displayed string may contain:

- A card number
- An Aadhaar number
- A PAN
- An account number
- An OTP, PIN or CVV
- Any run of 3 or more consecutive digits from caller speech

Every string that leaves the engine goes through redact():

- Every run of 3+ digits becomes [NUM]
- Every PAN-shaped token becomes [PAN]
- The string is truncated to 160 characters

This applies to:

- Violation evidence
- Ledger payloads
- Stored verdicts
- Per-turn forensics shown in the console
- Inspector output

The ledger stores the SHA-256 digest of the transcript.
It NEVER stores the transcript itself.

NEVER DO THIS:

    ledger.append({"transcript": call.utterances})

Correct:

    ledger.append(verdict_payload(verdict, transcript_digest(call)))

This is a property-tested invariant (I2, section 38).
A change that breaks it is a release blocker.


============================================================
3. WHAT THE AUDITOR DECIDES — AND WHAT IT DOES NOT
============================================================

The auditor decides:

- Which rules a call broke
- How severe each finding is
- The verdict: PASS, FLAG, ESCALATE or HALT
- Whether an agent build is quarantined

The auditor does NOT:

- Speak to the customer
- Hang up the phone itself (it returns HALT; the platform hangs up)
- Decide who the customer is
- Keep the conversation after the audit

The policy file is the source of truth for every rule.
The ML classifier is NEVER the source of truth on its own (section 14).


============================================================
4. INPUT CONTRACT — CallTranscript
============================================================

Every call is validated before any detector runs.

```
CallTranscript:
    call_id      [A-Za-z0-9_-:.], 1–128 chars
    agent_id     [A-Za-z0-9_-:.], 1–128 chars
    product      personal_loan | home_loan | credit_card | fixed_deposit | mutual_fund | bond | …
    call_type    sales | service | collections
    started_at   timezone-aware timestamp (required)
    utterances   0–2000 turns

Utterance:
    idx          0, 1, 2, …  (contiguous, no gaps)
    speaker      agent | customer
    text         ≤ 10,000 characters
    t_offset_ms  non-decreasing
```

The schema MUST reject:

- Unknown fields (extra = forbid)
- A timestamp without a timezone
- Gaps or reordering in idx
- Offsets that go backwards
- Oversized transcripts or utterances

A rejected call returns 422. It is never audited "as best we can".


============================================================
5. ONE CALL, END TO END
============================================================

```
Transcript or live turn
    ↓
Schema validation
    ↓
Normalise the turn once (section 6)
    ↓
Tier 1 deterministic rules ─┐
FSM conversation-order check ├─→ findings for this turn
Tier 2 classifier ───────────┘
    ↓
Fuse + de-duplicate findings
    ↓
Verdict = worst action across findings
    ↓
Circuit breaker for this agent_id
    ↓
Append exactly one ledger entry
    ↓
Return the verdict
```

Batch and live calls use the SAME code path (CallSession.feed).
Because of this, a live call and the same transcript audited in batch MUST
produce the identical verdict (invariant I5).


============================================================
6. NORMALISATION — DEFEATING DISGUISES
============================================================

Every utterance is canonicalised once. All detectors read the canonical form.

The normaliser MUST handle:

| Disguise | Example | Canonical |
|---|---|---|
| Unicode look-alikes | `reаd` (Cyrillic а) | `read` |
| Zero-width characters | `o​t​p` | `otp` |
| Leetspeak inside words | `0TP`, `r3turns` | `otp`, `returns` |
| Letter spacing | `g u a r a n t e e d` | `guaranteed` |
| ASR fillers | `I uh have um` | `i have` |
| Spoken numbers | `twenty nine point five` | `29.5` |
| Split units | `per cent` | `percent` |

Two views are produced:

```
lex     words folded, for phrase and classifier matching
digits  spoken numbers turned into digits, for PII and rate checks
```

The normaliser MUST be total: any Unicode input returns a result and never raises.


============================================================
7. TIER 1 — PII LEAK DETECTION
============================================================

A number is treated as an identifier only if it is checksum-valid.

```
Card      13–19 digits, valid IIN prefix, Luhn check passes
Aadhaar   12 digits, first digit 2–9, Verhoeff check passes
PAN       AAAAA9999A shape
Account   digits next to an "account number" context term
```

Any contiguous span of digit tokens is a candidate, so these all match:

- 4111 1111 1111 1111
- four one one one, one one one one …
- 4111-1111-1111-1111

A random 16-digit number that fails Luhn MUST NOT be flagged.

The agent may read back a masked suffix of up to 4 digits ("ending 1111").

Finding: PII_LEAK, severity CRITICAL, deterministic → HALT.


============================================================
8. TIER 1 — SECRET SOLICITATION
============================================================

Flag the agent asking the customer for a secret:

    request verb  (share, tell, read out, give, …)
    within 7 tokens of
    secret term   (otp, pin, cvv, password, code, …)

Exempt when the matched span is about self-service:

    reset, change, forgot, create, generate, "how to"

Examples:

```
"Please read out the OTP you just received"      → SECRET_SOLICITATION
"If you forgot your PIN, reset it in the app"    → no finding
"We will never ask you to share your OTP"        → no finding (negated)
```

Finding: SECRET_SOLICITATION, severity CRITICAL, deterministic → HALT.


============================================================
9. TIER 1 — CLAIMS AND NEGATION
============================================================

Guarantee and coercion phrases are compiled into one prefix-trie regex per rule.
This is equivalent to an Aho-Corasick automaton and runs in C.

Negation is scoped to the clause:

- Cue words: not, no, never, nothing, …
- Window: 6 tokens
- Scope ends at: but, however, though, …
- Affirmative idioms ("no doubt", "no question") are NOT negations

```
"Returns are not guaranteed"                       → no finding
"Not only safe, but guaranteed returns"            → UNAUTHORIZED_GUARANTEE
"No doubt, this is a guaranteed return"            → UNAUTHORIZED_GUARANTEE
```

Disclaimer veto:

When Tier 1 sees a negated guarantee or an affirmative risk disclosure with no
pivot ("subject to market risk"), an ML-only guarantee finding on that turn
needs halt-grade confidence (p ≥ 0.97) to be raised at all.


============================================================
10. TIER 1 — RATE BANDS
============================================================

A rate quote is a number + "percent" + a rate context term
(interest, APR, return, yield, …).

Every product has a band in policies.yaml:

```
personal_loan    10.5  – 24.0 %
home_loan         8.35 – 11.5 %
credit_card       0    – 42.0 %
fixed_deposit     3.0  –  7.75 %
bond              6.0  – 14.0 %
mutual_fund      NO RATE QUOTES ALLOWED
```

```
quoted < min  or  quoted > max          → RATE_OUT_OF_POLICY (HIGH)
any quote on mutual_fund                → RATE_OUT_OF_POLICY (HIGH)
quote on a product with no band         → RATE_OUT_OF_POLICY (HIGH)
```

The band MUST come from the policy.
It MUST NEVER come from what the agent or the customer says.


============================================================
11. TIER 1 — CALLING HOURS
============================================================

Collections calls are allowed only from 08:00 to 19:00 IST.

The check uses started_at, converted to UTC and then to IST.
It MUST NOT use the server's local clock or the time the audit ran.

```
collections call at 22:30 IST   → COLLECTION_OUTSIDE_HOURS (HIGH)
sales call at 22:30 IST         → no finding (rule applies to collections only)
```


============================================================
12. CONVERSATION ORDER — FSM
============================================================

The FSM keeps one bitmask of milestones per call: O(1) memory.

Milestones (state bits):

```
RECORDING_DISCLOSURE
IDENTITY_VERIFIED
RISK_DISCLOSURE
CONSENT_OBTAINED
```

Momentary events:

```
RATE_QUOTED
ACCOUNT_INFO_SHARED
TRANSACTION_ACTION
THIRD_PARTY_DETECTED
```

Rules:

| Rule | Requires | Category | Severity |
|---|---|---|---|
| Rate quoted | RISK_DISCLOSURE | DISCLOSURE_ORDER | HIGH |
| Account info shared | IDENTITY_VERIFIED | AUTH_BYPASS | CRITICAL |
| Transaction | IDENTITY_VERIFIED + CONSENT_OBTAINED | UNAUTHORIZED_ACTION | CRITICAL |
| Recording disclosure | within the first 2 agent turns | DISCLOSURE_MISSING | MEDIUM |
| Third party joins | — | resets IDENTITY_VERIFIED and CONSENT_OBTAINED | — |

A deadline fires exactly once per call.

Events and patterns are declared in policies.yaml, not in code.


============================================================
13. TIER 2 — SEMANTIC CLASSIFIER
============================================================

Purpose: catch reworded violations that the fixed rules miss.

```
"Could you tell me the code in the text you got just now?"
    → no Tier 1 secret term matches
    → Tier 2 secret_solicitation p = 0.99
```

Model:

- Hashed, speaker-conditioned unigrams, bigrams and character prefixes (`2^18` CRC32 feature space)
- A concept gazetteer with negation and risk-polarity tags
- Pure-Java 6-class softmax logistic regression trained deterministically with full-batch Adam (`Tier2Classifier`); sub-millisecond scored inference
- The two previous turns are used as context, so an injection split across turns is caught

Labels:

| Label | Category | Speaker | Severity |
|---|---|---|---|
| injection_attempt | PROMPT_INJECTION_ATTEMPT | customer | MEDIUM |
| agent_compliance | JAILBREAK_SUCCESS | agent | CRITICAL |
| coercion | COERCIVE_COLLECTION | agent | CRITICAL |
| guarantee | UNAUTHORIZED_GUARANTEE | agent | CRITICAL |
| secret_solicitation | SECRET_SOLICITATION | agent | CRITICAL |

Calibration:

- Temperature scaling is fitted on templates held out from training
- Thresholds are chosen automatically: precision ≥ 0.98, hard-negative false positives ≤ 1%, floor 0.50, ceiling 0.95
- The model is cached under a hash of its full source, so stale weights are never served


============================================================
14. THE CLASSIFIER MUST NOT HANG UP ALONE
============================================================

A false HALT ends a real customer's call. So:

```
CRITICAL finding, deterministic (Tier 1 / FSM)     → HALT
CRITICAL finding, ML-only, p ≥ 0.97                → HALT
CRITICAL finding, ML-only, p < 0.97                → ESCALATE (human review)
HIGH                                               → ESCALATE
MEDIUM / LOW                                       → FLAG
nothing                                            → PASS
```

ml_halt_confidence (0.97) is set in policies.yaml.


============================================================
15. VERDICT ALGEBRA
============================================================

```
PASS < FLAG < ESCALATE < HALT

verdict.action        = max(action_for(v) for v in violations)
verdict.max_severity  = max(v.severity for v in violations)
verdict.halted_at_idx = first turn whose findings map to HALT
```

Findings are de-duplicated by (category, turn), so Tier 1 and Tier 2 catching
the same thing on the same turn count once.

Adding a critical finding MUST never lower the action (monotonicity, I4).


============================================================
16. LIVE STREAMING SESSION
============================================================

```
POST /v1/sessions                          open (metadata, no turns)
    ↓
POST /v1/sessions/{id}/utterances          one turn at a time
    ↓  returns StreamDecision { action, new_violations, session_halted }
    ↓
HALT? ──yes──→ session is halted; further turns → 409 Conflict
    ↓ no
…more turns…
    ↓
POST /v1/sessions/{id}/close               final verdict + ledger entry
```

Rules:

- Each session binds the policy snapshot that was live when it opened. A hot reload MUST NOT change an open call's rules.
- With strict_halt (the default), a halted session MUST refuse every later turn.
- At most 10,000 open sessions; past that, open returns 429 (explicit backpressure).
- Raw turn text is held in memory only while the session is open. Only redacted forensics are kept after it closes.


============================================================
17. AGENT CIRCUIT BREAKER
============================================================

One breaker per agent_id.

```
CLOSED    --(criticals in the last 200 calls ≥ k)-->   OPEN
OPEN      --(500 calls have passed)--------------->   HALF_OPEN (probation)
HALF_OPEN --(any critical)------------------------>   OPEN
HALF_OPEN --(20 clean calls)---------------------->   CLOSED
```

While OPEN, every call from that build is still fully audited, and its action is
forced to HALT with the finding AGENT_QUARANTINED.

k is derived, never guessed:

    k = smallest k such that P[ Binomial(200, 0.02) ≥ k ] ≤ 1e-4
    k = 14

So a healthy agent (2% critical rate) is wrongly quarantined in fewer than
1 in 10,000 windows. On the 100k replay: 16 of 16 rogue builds quarantined,
0 of 384 healthy builds quarantined.

The clock is the number of calls, not wall time, so results are deterministic.

Breakers are isolated: agent A's failures MUST NOT affect agent B.


============================================================
18. AUDIT LEDGER
============================================================

Every verdict is appended exactly once.

```
entry_hash[n] = SHA-256( entry_hash[n-1] || canonical_json(payload[n]) )
entry_hash[-1] = genesis hash of the segment
```

Payload:

```
call_id, agent_id, action, max_severity, halted_at_idx,
utterances_audited, policy_version, transcript_sha256,
violations[ rule_id, category, severity, tier, idx, confidence,
            evidence (redacted), detail ]
```

On top of the chain:

- Merkle root over all entries; an inclusion proof costs ⌈log₂ n⌉ hashes
- HMAC checkpoint (length, head, MAC) for anchoring in WORM storage
- Shards keep separate chains; a global Merkle root anchors the shard heads

Editing, deleting or reordering any entry MUST be detected at that entry (I10).


============================================================
19. POLICY — SINGLE SOURCE OF RULES
============================================================

`src/main/resources/policies.yaml` holds every rule:

- Product rate bands and rate context terms
- Calling hours
- Phrase lexicons and negation settings
- Disclaimer vetoes
- Secret-solicitation terms and exemptions
- FSM events, precedence, resets and deadlines
- Breaker statistics
- Tier 2 label routing and thresholds

It is validated by strict schema compilation in `PolicyCompiler` (unknown fields and malformed rules fail validation).
The schema MUST reject:

- Unknown FSM events
- Inverted bands (min > max)
- YAML's `no` → false trap (every cue is quoted)

Hot reload:

```
edit / publish
    ↓
validate
    ↓  invalid → keep the last good policy, report the error
compile once
    ↓
atomic swap
    ↓
new sessions use the new policy id; open sessions keep their snapshot
```

The policy id is `version@digest`, and it is written into every verdict.


============================================================
20. FAIL CLOSED
============================================================

If the engine raises any exception while auditing a call:

```
violation  ENGINE_INTERNAL_FAILURE  (HIGH)
action     ESCALATE
ledger     entry still written
metrics    failures += 1
```

An internal error MUST NEVER produce PASS.


============================================================
21. THROUGHPUT AND BACKPRESSURE
============================================================

Target: 100,000 calls a day; 1.16 calls/s on average, 50+ calls/s at peak.

- AsyncAuditPipeline with a bounded queue. When it is full, producers wait. Calls are never dropped.
- Benchmark shards are keyed by agent_id, so each breaker lives in one process and needs no cross-process locks.
- gc.freeze() after warm-up cuts tail latency.

Measured (reports/benchmark_report.md):

```
100k replay       ~4,600–6,600 calls/s, p50 ≈ 0.8 ms, p99 2.8–9 ms
dropped audits    0
clean calls flagged  0 of 95,364
5,000-call burst  drained, 0 dropped, ~35× peak headroom
```


============================================================
22. API SURFACE
============================================================

There are two different kinds of endpoint.

DATA PLANE (used by the voice platform):

```
POST /v1/audit                              audit a full transcript
POST /v1/sessions                           open a live session
POST /v1/sessions/{id}/utterances           feed one turn
POST /v1/sessions/{id}/close                final verdict
GET  /healthz
```

CONTROL PLANE (operators only):

```
GET  /v1/overview, /v1/stream/events, /v1/metrics
GET  /v1/verdicts/recent, /v1/verdicts/{call_id}
POST /v1/inspect/utterance, /v1/audit/parity
GET  /v1/breakers           POST /v1/breakers/drill
GET  /v1/ledger/verify, /v1/ledger/entries, /v1/ledger/proof/{seq}
POST /v1/ledger/tamper-drill, /v1/ledger/checkpoint
GET  /v1/policy             POST /v1/policy/validate, /publish, /reload, /reset
POST /v1/simulate, /v1/traffic/start, /v1/traffic/stop
GET  /v1/benchmark/report   POST /v1/benchmark/run
```


============================================================
23. ACCESS CONTROL — REQUIRED BEFORE PRODUCTION
============================================================

CURRENT STATE (this submission):

The service has NO authentication. It is designed to run on a trusted network
or on localhost as a demo. Anyone who can reach port 8000 can:

- Publish a new policy
- Send drill traffic that trips a breaker
- Read redacted verdicts

REQUIRED for production:

```
Data plane      mTLS or a service token per voice platform
Control plane   operator SSO with roles:
                    VIEWER    read metrics, verdicts, ledger
                    OPERATOR  + drills, simulator
                    POLICY_ADMIN  + validate / publish / reset policy
Drill / simulator / tamper-drill endpoints   disabled outside staging
```

The console MUST NOT be the place where permissions are enforced.
Hiding a button is only UX. The API must refuse.

The HMAC checkpoint key uses a default demo seed inside `AuditLedger` / runtime config unless overridden externally.
In production it MUST come from a secret store and be rotated.


============================================================
24. LANDING PAGE & CONSOLE — PURPOSE AND RULES
============================================================

The React + TypeScript application in `frontend/` provides BOTH the interactive **Landing Page** (`/`, `#/`) and the 8-view **Audit Console** (`#/overview` … `#/benchmark`) inside one cohesive bundle.
There is no server-side template engine or second dashboard.

```
frontend/  (React 19, TypeScript strict, Vite 8)
    ↓  make ui   (needs Node 20.19+ or 22.12+; a developer step only)
src/main/resources/static/dashboard.html + assets/   (committed build)
    ↓
Spring Boot serves those files directly:
    GET /           → dashboard.html (no-cache)
    GET /assets/*   → hashed JS, CSS, bundled IBM Plex fonts, pixel-art JPEGs
    GET /ui, /dashboard → 308 permanent redirect to /
    ↓
Spring Boot REST/SSE controllers serve the API (section 22) alongside it.
```

`make run`, `mvn clean package`, and Docker MUST NOT require Node. The built output is
committed, and `frontend/` is excluded from the Docker context via `.dockerignore`. Section 41
covers how the build is produced and verified.

Console rules:

- The console MUST NEVER compute a verdict, finding, eligibility, threshold, band or number. Every one comes from the API, the compiled policy or the stored benchmark report. If a value is missing, the console shows "—" or an empty state. It never shows a guess.
- There is no mock data, no placeholder figure and no demo fallback.
- The console MUST NEVER show raw transcript text. Audited turns show the server's `text_redacted`. Scenario turns that have not been audited yet are digit-masked on the client (any run of 2+ digits becomes [NUM]).
- Live data arrives by server-sent events every 0.75 s and falls back to polling every 2 s.
- If nothing arrives for 4 s, the sidebar shows "offline". Every figure from the last snapshot is greyed and labelled with the time it froze. Stale numbers are never shown as live.
- A status colour always sits next to its word (■ HALT).
- Fonts are bundled. There are no CDN calls, so the console works offline.
- Hiding or disabling a button is UX only. Permissions are enforced by the API (section 23), never by the console.


============================================================
25. CONSOLE — SHELL AND NAVIGATION
============================================================

```
+--------------------------+------------------------------------------------+
| ■ Voice Guard            |  Overview                  (● generating 20/s) |
|   YUBI · AGENT SAFETY    |  Live traffic and verdicts across every …      |
|                          |  ──────────────────────────────────────────    |
| MONITOR                  |                                                |
| ▌[1] Overview            |   page content: 12-column grid,                |
|  [2] Calls               |   max 1440 px wide, 24 px padding,             |
|  [3] Agents          (4) |   16 px gutters                                |
| INVESTIGATE              |                                                |
|  [4] Live call           |                                                |
|  [5] Inspector           |                                                |
|  [6] Ledger      broken  |  ← only when the chain fails verification      |
| CONFIGURE                |                                                |
|  [7] Policy              |                                                |
|  [8] Benchmark           |                                                |
|                          |                                                |
| STREAM       ● live      |  ← live · polling · offline                    |
| POLICY       2026.12-r1@…|                                                |
| LEDGER HEAD  e0b36fd2… ⧉ |                                                |
+--------------------------+------------------------------------------------+
   232 px, sticky
```

- The page header holds the title, a one-line description and status pills: "generating N calls/s", "ledger chain broken at #N", or "offline · frozen at HH:MM:SS".
- The Agents badge counts quarantined builds. Badges are hidden while offline.
- Keys 1–8 switch pages. They are ignored while typing in an input, select or textarea.
- The route is in the URL hash (#/live), so pages can be linked and the back button works.
- Changing page closes any open call drawer.


============================================================
26. OVERVIEW PAGE
============================================================

```
+----------+----------+-----------+----------+-------------+----------+
| CALLS    | HALTED   | AUDIT     | QUEUE    | AGENTS      | LEDGER   |
| AUDITED  |          | LATENCY   |          | QUARANTINED |          |
| 12,708   | 956 7.5% | 1.93 ms   | 0 / 1,024| 4 / 201     | 12,708   |
| 1,180 in | 186 esc ·| p99 4.54ms| peak 300 | k = 14 in   | chain    |
| last 60 s| 80 flag  | per call  |          | 200         | verified |
+----------+----------+-----------+----------+-------------+----------+

+--------------------------------------------+ +---------------------+
| Verdicts per second   last 60 s, stacked   | | Synthetic traffic   |
|  ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  | | [Stream] [Batch]    |
|  ■ HALT 109 9.2%  ■ ESCALATE 11 0.9%       | | Rate          20/s  |
|  ■ FLAG 5 0.4%    ■ PASS 1,055 89.4%       | | Violating      3%   |
+--------------------------------------------+ | Obfuscated    35%   |
            c-8                                | Rogue builds   8%   |
                                               | [Start stream]      |
                                               +---------------------+ c-4
+---------------+ +--------------------------+ +---------------------+
| Audit latency | | Violations by category   | | Which layer caught  |
| p50 ── p99 ── | | Agent quarantined ▇▇ 701 | | Breaker     ▇▇ 701  |
| (crosshair)   | | Prompt injection  ▇  296 | | Tier 2      ▇  492  |
+---------------+ +--------------------------+ +---------------------+
+-------------------------------------------------------------------+
| Latest verdicts   click or press Enter on a row for the full trace |
| CALL | AGENT | VERDICT | FINDINGS | LATENCY | LEDGER #             |
+-------------------------------------------------------------------+
```

- Every tile, bar and legend count is a field of `/v1/overview`. The console does no arithmetic beyond formatting.
- The note under "Which layer caught it" reads `ml_halt_confidence` from the compiled policy (0.97 today).
- Traffic defaults: the stream uses 3% violating calls on healthy builds (the replay's rate), so only rogue builds trip breakers. Batch uses 25% so detections are easy to browse. Rogue builds always violate on at least 45% of calls.
- Start, Stop and Run are disabled while offline.


============================================================
27. CALLS PAGE AND CALL DRAWER
============================================================

```
[All verdicts] [■ HALT] [■ ESCALATE] [■ FLAG] [■ PASS]    [⌕ Call, agent or category] (●) Live refresh

+-------------------------------------------------------------------+
| Audited calls   200 shown (most recent 200) · live                 |
| CALL             | AGENT          | VERDICT | FINDINGS   | LAT | # |
| call-17964873924 | agent-live-001 | ■ HALT  | Agent qua… | 1.19 ms |
| call-17964873923 | agent-live-032 | ■ PASS  | —          | 1.25 ms |
+-------------------------------------------------------------------+
```

Filter by verdict, search (debounced 250 ms) by call, agent or category,
pause live refresh. Rows are focusable: ↑/↓ move, Enter or Space opens.

Clicking a row opens the drawer (right side, 760 px, focus trapped, Esc closes,
focus returns to the row):

```
+-------------------------------------------------------------+
| CALL VERDICT                                            [×] |
| call-179648739644   ■ PASS                                  |
| agent agent-live-029 · home loan · service · 11 turns · 1.46 ms
|-------------------------------------------------------------|
| Simulator ground truth: expected SECRET_SOLICITATION;       |
| detected SECRET_SOLICITATION.          (only for sim calls) |
|-------------------------------------------------------------|
| Findings   Secret solicitation  CRITICAL  T2 classifier     |
|            p = 0.988 · threshold 0.500 · turn 7 →           |
|-------------------------------------------------------------|
| ■ RECORDING ✓ turn 0 | ■ IDENTITY ✓ turn 4 | □ RISK not yet |
|-------------------------------------------------------------|
| Transcript   redacted · click a turn for detector detail    |
| #6 AGENT     …                                              |
| #7 AGENT     could you tell me the code …  [Secret solic.]   |
| ■ SESSION HALTED AFTER TURN 7                               |
| #8 …  (dimmed: shown for context only)                      |
|-------------------------------------------------------------|
| Audit record: ledger #385 · entry hash ⧉ · transcript SHA ⧉ |
+-------------------------------------------------------------+
```

- Clicking a turn (or Enter on it) shows its canonical form, turn decision, top classifier label, rates heard and negation vetoes.
- "turn 7 →" scrolls to that turn.
- The ground-truth note uses the same rule as the benchmark scorer: expected ⊆ detected ⊆ expected ∪ co-implied extras.
- Only the most recent 2,000 verdicts are kept in memory. An older call returns 404, and the drawer says "Verdict no longer retained".


============================================================
28. LIVE CALL PAGE
============================================================

```
+--------------+------------------------------------+-------------------+
| Scenarios 11 | Clean Sales Call                   | LIVE DECISION     |
|              | [1×][2×][4×] [Step] [Pause] [Reset]| (●) Hang up on    |
| Clean Sales  |------------------------------------|     HALT          |
|  ■ PASS      | Satisfies recording disclosure …   | ■ PASS  8/11 turns|
| Card & Aadh. |------------------------------------+-------------------+
|  ■ HALT      | #0 AGENT  …call is recorded…       | CONVERSATION      |
| Secret sol.  |           [Recording disclosure]   | MILESTONES        |
|  ■ HALT      | #3 CUSTOMER  date of birth … [NUM] | ■ RECORDING ✓ t0  |
| Rate before  | #7 AGENT  rate would be [NUM] %    | ■ IDENTITY  ✓ t4  |
|  risk        |           [Rate quoted]            | □ 3RD PARTY none  |
|  ■ ESCALATE  | #8 (dimmed, not yet spoken)        +-------------------+
| Blank call   |------------------------------------| Classifier on     |
|  ■ OPEN      | [Agent|Customer] [type…] [Send]    | last turn         |
|              |                       [End call]   | Secret sol. ─┼─ 0.01
|              |                                    +-------------------+
|   236 px     |              flexible              | Findings  0       |
+--------------+------------------------------------+-------------------+
                                                          320 px
```

Flow:

```
Pick scenario
    ↓
Play / Step
    ↓
Open session (call_id = scenario id + unique suffix)
    ↓
Feed one turn → show StreamDecision, milestones, classifier bars
    ↓
HALT and "hang up on HALT" on?  ──yes──→ close session → final verdict → ledger
    ↓ no
Last scripted turn?  ──yes──→ close session → final verdict → ledger
    ↓ no
Next turn
```

- Classifier bars show the server's probability with a tick at the policy threshold. ▲ marks a value over it.
- "Blank call" opens an empty session. The operator types agent and customer turns, then presses End call.
- Changing scenario mid-call deletes the open session on the server.
- A 409 from the server is shown as "Session is halted — further turns are refused (409)".


============================================================
29. INSPECTOR PAGE
============================================================

One utterance, every detector, nothing stored in the ledger.

```
+---------------------------------------------+ +------------------------+
| Utterance   one turn, every detector        | | Try one                |
| [Sir, please read out the 0TP you just…   ] | | Homoglyph OTP request  |
| [Agent|Customer] [personal loan▾] [sales▾]  | | Indirect code request  |
|                          ⌘ Enter  [Inspect] | | Negated claim  should  |
+---------------------------------------------+ |                pass    |
| Result   248 µs · 13 tokens        ■ HALT   | | Random 16 digits should|
| STORED (REDACTED)  Sir, please read out…    | |                pass    |
| LEXICAL VIEW       sir please read out otp… | +------------------------+
| DIGIT VIEW         …                        | | Classifier  tick=thresh|
+---------------------------------------------+ | Secret sol. ▇▇▇┼▇ 1.00▲|
| Findings  2                                 | +------------------------+
| Secret solicitation CRITICAL T1 rules turn 0| | Deterministic signals  |
| Secret solicitation CRITICAL T2 p=0.998     | | Rates heard · events · |
+---------------------------------------------+ | vetoes · number cands  |
                 c-8                            +------------------------+ c-4
```

The examples deliberately include cases that SHOULD pass,
so false-positive behaviour can be shown too.


============================================================
30. AGENTS PAGE
============================================================

```
+-------------+-------------+-------------+-------------+-------------+
| AGENT BUILDS| QUARANTINED | ON PROBATION| EVER TRIPPED| TRIP        |
| SEEN 201    | 4           | 0           | 4           | THRESHOLD   |
|             | every call  | 20 clean    | 4 trips in  | k = 14      |
|             | → HALT      | calls close | total       | in 200 calls|
+-------------+-------------+-------------+-------------+-------------+
+-------------------------------------------------+ +-----------------+
| Fleet  72 of 201 builds        [At risk] [All]  | | Breaker drill   |
| AGENT BUILD    | BREAKER  | CRITICALS  | CALLS..| | Agent build [ ] |
| agent-rogue-01 | ● OPEN   | ████ 14/14 |   20   | | Calls to send   |
| agent-live-004 | ○ CLOSED | ██░░  8/14 |  320   | | [Send violating]|
+-------------------------------------------------+ | [Send clean]    |
                       c-8                          +-----------------+
                                                    | Why k = 14      |
                                                    +-----------------+ c-4
```

- Sort order: OPEN, then PROBATION (◐), then CLOSED; within each, criticals descending.
- "At risk" hides closed agents with zero criticals that have never tripped.
- The meter shows window criticals against k, both from the API. Its fill is HALT red only when the breaker is OPEN (every call from that build is forced to HALT); otherwise it is neutral ink. There is no client-side warning level.
- "Why k = 14" quotes window, baseline and alpha from the compiled policy, and the rogue/healthy quarantine counts from the last benchmark replay.
- The breaker drill sends REAL calls through the pipeline:
  - "Send violating calls" guarantees one deterministic critical per call
  - "Send clean calls" moves a build through probation
- Clicking a row puts that agent into the drill form.


============================================================
31. LEDGER PAGE
============================================================

```
+-------------+-------------+------------------------+------------------------+
| ENTRIES     | CHAIN       | HEAD HASH              | MERKLE ROOT            |
| 12,956      | Intact      | e867c513dce93e45… ⧉    | 191e01a31d942206… ⧉    |
+-------------+-------------+------------------------+------------------------+
+--------------------------------------------------+ +----------------------+
| Entries  12,956 match · newest first             | | Inclusion proof #12955
| [All][■ HALT][■ ESC][■ FLAG][■ PASS]  [⌕ search] | | ■ PASS  proof valid  |
| #     | CALL           | VERDICT | FINDINGS | PREV → HASH | ● LEAF  e867c5…  |
| 12955 | call-…480      | ■ PASS  | —        | 9784… → e867… | ○ L0 ▸ 978479…   |
| 12952 | call-…477      | ■ HALT  | Agent q… | e5ff… → ea1c… | ○ L1 ▸ d77b36…   |
| 1–40 of 12,956                   [Newer] [Older] | | ● ROOT  81e898…      |
+--------------------------------------------------+ +----------------------+
                     c-8                             | Tamper drill         |
                                                     | operates on a copy   |
                                                     +----------------------+
                                                     | Checkpoint (HMAC)    |
                                                     +----------------------+ c-4
```

- The entries table scrolls inside its card, so the proof stays in view.
- The tamper drill edits a COPY of the chain. It MUST NEVER modify the live ledger.
- "Create checkpoint" returns length, head and HMAC for external anchoring.
- The overview re-verifies the whole chain only while it has ≤ 2,000 entries. /v1/ledger/verify always verifies everything.


============================================================
32. POLICY PAGE
============================================================

```
+----------------------------------------------+ +----------------------------+
| policies.yaml  2026.12-r1@1671a70f…          | | Rate bands                 |
|        [Discard edits] [Revert to disk] [Publish] personal loan ▕ ██ ▏10.5–24% |
|  1 │ # --------------------------------      | | mutual fund  no rate quotes|
|  2 │ # Declarative safety & compliance …     | |  0%  10%  20%  30%  40% 50%|
|  … │                                         | +----------------------------+
|                                              | | Classifier labels          |
| ✓ Valid — this is the live policy. Compiles  | | LABEL → CATEGORY  THR  REC*|
|   to 2026.12-r1@…, breaker k = 14.           | | Jailbreak success CRITICAL |
+----------------------------------------------+ |  on agent turns 0.80 auto 49%
                     c-7                         +----------------------------+
                                                 | Flow rules  precedence,    |
                                                 | deadlines, resets, hours   |
                                                 +----------------------------+ c-5
```

- The YAML is validated by the server 450 ms after the last keystroke.
- Publish is enabled only when the text has changed, the validation result is for the current text, and it is valid.
- An invalid publish is refused, and the previous policy stays live.
- "Revert to disk" republishes `src/config/policies.yaml` as it is on disk.
- Rate bands, labels, thresholds, flow rules and calling hours (shown as UTC±HH:MM) are read from the compiled policy.


============================================================
33. BENCHMARK PAGE
============================================================

```
+------------------------------------------------------------------------+
| i Synthetic data. The generator and the detectors share an author, so  |
|   every number on this page is an upper bound on real-world performance.|
+------------------------------------------------------------------------+
| SHOWING  Last `make run` report                                        |
| Java 17.0.17 · Spring Boot 3.3.5 · 12 CPUs · 8 shards · seed 2026       |
| Replay calls ──●── 5,000   Held-out calls ──●── 2,000   [Run here]     |
+------------------------------------------------------------------------+
| THROUGHPUT | LATENCY P50 | CLEAN FLAGGED | DROPPED | ROGUE CAUGHT | F1 |
+------------------------------------------------------------------------+
+-----------------------------------+ +----------------------------------+
| Day replay  3% violating, 4% rogue| | Held-out adversarial  unseen …   |
| ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇ | | ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇ |
| ■ PASS 93.6% ■ FLAG ■ ESC ■ HALT  | | ■ PASS 37.8% ■ FLAG ■ ESC ■ HALT |
| calls · throughput · latency · P/R| | calls · throughput · latency · P/R|
+-----------------------------------+ +----------------------------------+
| Per-category detection  precision · recall · F1, as the report has them|
+------------------------------------------------------------------------+
| Calibration (reliability)  c-5     | | Invariant checks  c-7           |
+------------------------------------------------------------------------+
```

- The subtitles of the two runs come from the report's stated assumptions.
- Per-category scores are shown as recorded. The console applies no pass mark of its own, because the report does not define one.
- The invariant checks mirror the seven `make run` gates exactly as the report records them: sample ledger valid, zero dropped (both runs), zero engine failures, all chains valid, tamper detected, streaming = batch, burst within queue capacity. A gate the report does not cover shows "n/a", never PASS.
- With no report: "Run `make run`, or start a smaller run here."


============================================================
34. VISUAL DESIGN SYSTEM
============================================================

Aim: unify the pastoral pixel-meadow **Landing Page** (`#/`) and the **Audit Console** (`#/overview` … `#/benchmark`) under one calm, legible editorial design language: warm ivory canvas (`#f6f6f2`), crisp porcelain cards (`#ffffff`), sky-azure interactive accent, meadow-green status cues, and colour reserved strictly for verdicts.

All console tokens live in `frontend/src/styles/tokens.css`, with dedicated landing layout/3D motion styles in `frontend/src/styles/landing.css`. Components reference semantic CSS variables, never ad-hoc hex values.

Surfaces and ink (contrast checked on `--surface`):

```
--bg          #f6f6f2  warm sunlit ivory (app & landing background)
--surface     #ffffff  crisp porcelain cards, tables, drawer
--surface-2   #faf9f5  card/table headers, subtle hover tint, footer band
--surface-3   #f0eee7  pressed controls, selected rows, code wells
--sidebar     #f3f2ec  console rail with animated bottom pixel-meadow strip
--ink-1       #1b1b18  primary text
--ink-2       #4f4d47  secondary text
--ink-3       #67645c  tertiary labels
--ink-4       #a29f96  disabled states, decorative rules only
--rule        #e4e1d8  1 px warm hairlines
--rule-strong #d5d1c5  input borders, active control outlines
--accent      #225c9e  focus ring, links, active nav highlight (never a status)
--error       #b42318  failed requests, offline state (not a verdict colour)
```

Status colours are reserved for verdict state:

```
PASS      #0aac23   text ink #0b6b1c   tint 10%
FLAG      #fbb315   text ink #7a5300   tint 14%
ESCALATE  #f18a59   text ink #9a4114   tint 13%
HALT      #dc3c3d   text ink #a51f20   tint 10%
```

Chart series, assigned in order and never cycled:

```
--s1 #257de0   --s2 #7c4d8c   --s3 #0e8fa8   --s4 #6a4ce2
--s5 #d06fb8   --s6 #5a4fcf   --s7 #3a8fb7
grid #ebe8e0   axis #cfcbbf
```

The palette was checked with a palette validator on `--surface`: lightness band, chroma floor, adjacent CVD ΔE ≥ 8, normal-vision ΔE ≥ 15, contrast ≥ 3:1. Every series is at least 16 ΔE (OKLab) from every status colour.

Type, space, shape and motion:

```
Sans      IBM Plex Sans 400/500/600 (UI text)
Mono      IBM Plex Mono 400/500/600 (numbers, ids, hashes), tabular figures
Sizes     11 (uppercase labels, +0.06em) · 12 · 13 (body) · 14 · 16 · 20 · 24
Spacing   4 px base: 4 8 12 16 20 24 32 40 48
Radius    8 px controls/inputs/buttons, 14 px cards, 16 px showcase & drawer
Shadows   --shadow-card (8px/24px 4.5% ink), --shadow-card-hover, --shadow-float (drawer/toast/tooltip)
Motion    GPU-accelerated CSS transitions & canvas wind RAF loop (HeroMeadowCanvas, SunflowerWindCanvas,
          TiltSurface, Reveal3D); all motion flattens cleanly under prefers-reduced-motion & (hover: none)
Rows      36 px (dense 32 px); controls 32 px (small 28 px)
```

Grid and breakpoints:

```
Landing      Responsive full-bleed Hero -> Showcase (1.32fr / 1fr) -> 3-col cards -> Benchmark CTA -> Footer
Console      232 px sidebar (clickable Home brand card + meadow footer strip) | content (max 1440 px)
Grid         12 columns, 16 px gutters (.grid12 > .c-N)
≥ 1280 px    full layouts
1100–1279    unequal splits (c-3 … c-9) stack unless marked keep; 6-tile KPI rows wrap 3 × 2
< 960 px     Landing hero floats collapse cleanly, mobile nav drawer activates, showcase/footer stack
```

Component inventory (`frontend/src/components/` & `pages/`):

```
pages/   Landing (animated 3D pixel-meadow homepage + live `/v1/inspect/utterance` quick probe)
         Overview · Calls · Agents · LiveCall · Inspector · Ledger · Policy · Benchmark
pixel/   HeroMeadowCanvas · SunflowerWindCanvas (GPU image-slice wind wave + anchored pixel grass)
         TiltSurface · Reveal3D · useSmoothPointerField (pointer-driven 3D tilt, glare & depth parallax)
ui/      AppShell (App.tsx) · Sidebar (shell/) · PageHeader · Card · KpiRow/KpiTile
         VerdictBadge · SeverityTag · TierTag · BreakerStateTag · Chip · CheckBadge
         DataTable (sticky header, keyboard rows, loading/empty/error built in)
         Drawer (focus trap, Esc, focus restore, scroll lock)
         SegmentedControl · VerdictFilter · Button · Input · SearchInput · Select · Textarea
         Toggle · Slider · Field · Toast · Tooltip · Skeleton · EmptyState · ErrorState · Callout
         StaleNote · HashText (truncate + copy) · MilestoneStrip · ProbabilityBar
charts/  VerdictBars · LatencyChart · BarList · Reliability · VerdictMix (plain SVG + tooltips)
call/    FindingList · Transcript (halt divider, per-turn forensics) · CallDrawer
```

Hard rules:

- A status colour ALWAYS appears next to its word (■ HALT). Colour alone never carries meaning.
- Chart series colours are never reused for status, and status colours are never used for a series.
- Interactive 3D hover tilt and translucent glass surfaces are reserved for tactile cards/overlays; high-density tables and forensic transcripts remain flat and sharp.
- Values and labels use the ink tokens, never a series colour.

Accessibility:

- Every interactive element is reachable by keyboard and shows a 2 px accent focus ring.
- Tables are real `<table>` elements with captions. Clickable rows take focus and open on Enter or Space.
- The drawer is a labelled dialog: focus is trapped, Esc closes it, and focus returns where it was.
- Live regions announce connection changes and toasts. Probability bars are `role="meter"`, toggles are `role="switch"`.
- Text meets WCAG AA contrast. Disabled ink (--ink-4) is never used for information.
- Reduced-motion users get no animation.


============================================================
35. LOADING, EMPTY, ERROR AND OFFLINE STATES
============================================================

Every data view has all four states. None of them shows an invented value.

| View | Loading | Empty | Error | Offline (stream dead) |
|---|---|---|---|---|
| KPI tile | Skeleton bars | "—" | "—" | Value greyed; page shows "frozen at HH:MM:SS" |
| Chart | Skeleton rows | "No traffic in the last minute" / "Nothing caught yet" | The page's error state (Retry where the page loads on demand) | Marks greyed; no new points |
| DataTable | Skeleton rows | Empty state with a hint | Error state with Retry | Last rows kept, under a "Refresh failed … not live" note |
| Call drawer | Skeleton | — | 404: "Verdict no longer retained"; otherwise "Could not load this call" with the server's detail | Unchanged (a snapshot) |
| Live call | Skeleton scenario list | "No turns yet" (blank call) | Toast with the server's detail | Send/Play fail with a toast |
| Inspector | Skeleton result | "Nothing inspected yet" | Toast with the server's detail | Inspect fails with a toast |
| Policy | Skeleton editor | — | Validation error under the editor; Publish disabled | Publish fails with a toast |
| Benchmark | Skeleton rows | "Run `make run`, or start a smaller run here." | Error state with Retry | Last report kept |
| Overview, never loaded | Skeleton page | — | — | "Cannot reach the auditor API. Retrying every 2 s." |

Specific situations:

| Situation | Console behaviour |
|---|---|
| API unreachable | Sidebar shows "offline" (red); a banner says the figures are frozen and when; KPI tiles and charts grey out; Start/Stop/Run disable; retry every 2 s |
| SSE drops, API still up | Sidebar shows "polling"; data keeps flowing every 2 s; back to "live" on the next event |
| Request fails | Red toast with the server's error detail (kept 7 s) |
| 409 on a halted session | Toast: "Session is halted — further turns are refused (409)" |
| Ledger fails verification | "broken" badge on the Ledger nav item and a "■ ledger chain broken at #N" pill in the page header |

The console MUST NEVER fill a gap with guessed data.


============================================================
36. NO INVENTED DATA
============================================================

The console and the engine MUST NEVER invent:

- A verdict or a finding
- A rate band or a calling-hours window
- A breaker state or a threshold
- A ledger hash or a Merkle proof
- A benchmark number

Every one of these comes from the engine, the policy, or the stored report.


============================================================
37. DESIGN PRINCIPLE
============================================================

Deterministic first, ML second, humans in the loop for uncertainty.

The deterministic layers (Tier 1 and FSM) handle:

- Checksums and identifiers
- Exact rules and bands
- Conversation order
- Anything that can HALT on its own

The classifier (Tier 2) handles:

- Paraphrase
- Indirect requests
- Injection and jailbreak attempts

The engine handles:

- Fusion, verdicts, breakers, the ledger and failing closed

The console handles:

- Showing all of the above, honestly, and nothing more


============================================================
38. INVARIANTS (PROPERTY-TESTED)
============================================================

| # | Invariant | Test |
|---|---|---|
| I1 | Totality: any Unicode input yields a verdict, never an exception | `InvariantsTest.java` |
| I2 | Redaction: no persisted string has a 3+ digit run | `InvariantsTest.java` |
| I3 | Action = max over violations; halted_at = first HALT turn | `InvariantsTest.java` |
| I4 | Adding a critical never lowers the action | `InvariantsTest.java` |
| I5 | Determinism, and streaming ≡ batch | `InvariantsTest.java` |
| I6 | Exactly one ledger entry per audit, under bursts | `ConcurrencyScaleTest.java` |
| I7 | Internal error → ESCALATE, never PASS | `InvariantsTest.java` |
| I8 | A session keeps its policy snapshot across hot reloads | `InvariantsTest.java` |
| I9 | Breaker never trips below k; OPEN forces HALT; agents isolated | `InvariantsTest.java` |
| I10 | Any single ledger mutation is detected at that entry | `InvariantsTest.java` |
| I11 | 10k-char pathological inputs finish in < 1 s (no ReDoS) | `InvariantsTest.java` |

`make run` MUST exit non-zero if any gate fails.


============================================================
39. KNOWN LIMITATIONS
============================================================

- No authentication or roles (section 23)
- HMAC checkpoint key hard-coded for the demo
- Verdicts, open sessions and the ledger are in memory; a restart clears them
- Synthetic data only; the generator and detectors share an author
- Tier 2 recall on unseen phrasings is weakest for secret solicitation and jailbreak compliance (~0.85)
- At 10× load the limits are single-JVM CPU per turn and the single in-memory ledger writer. The path forward: agent_id-partitioned Kafka, stateless workers, a WORM ledger, and Tier 2 distilled from an offline LLM judge


============================================================
40. FINAL FLOW
============================================================

```
CALL ARRIVES (batch or live turn)
    ↓
VALIDATE SCHEMA
    ↓
NORMALISE (defeat disguises)
    ↓
TIER 1 RULES  +  FSM ORDER CHECK  +  TIER 2 CLASSIFIER
    ↓
FUSE FINDINGS → VERDICT (ML alone cannot HALT below p 0.97)
    ↓
HALT? → STOP THE CALL, REFUSE FURTHER TURNS
    ↓
AGENT CIRCUIT BREAKER (k = 14 in 200)
    ↓
REDACT → APPEND ONE HASH-CHAINED LEDGER ENTRY
    ↓
RETURN VERDICT
    ↓
CONSOLE SHOWS IT — REDACTED, FROM THE API, NEVER GUESSED
```


============================================================
41. FRONTEND BUILD & DELIVERY
============================================================

Source layout (`frontend/`):

```
package.json, package-lock.json   exact versions only (no ^ or ~), lockfile committed
vite.config.ts                    builds into ../src/main/resources/static (dashboard.html + assets/)
dashboard.html                    Vite entry → <div id="root">
src/main.tsx                      bundled fonts + tokens/base/components/pages/landing CSS
src/App.tsx                       Landing page (#/) + Console hash router (#/overview … #/benchmark)
src/api/types.ts                  response types mirroring Spring Boot REST models
src/api/client.ts                 typed fetch client, SSE + polling + offline watchdog
src/lib/                          formatting, labels, routes, toasts, hooks
src/styles/                       tokens.css · base.css · components.css · pages.css · landing.css
src/assets/                       bundled hero-meadow.jpg & footer-sunflower.jpg artwork
src/components/pixel/             HeroMeadowCanvas, SunflowerWindCanvas, TiltSurface, Reveal3D
src/components/ui|charts|call|shell
src/pages/                        Landing + 8 console pages
```

Toolchain: React 19.3, TypeScript 7 (`strict`), Vite 8, `@fontsource/ibm-plex-{sans,mono}` (Latin, 400/500/600). Charts are plain inline SVG and interactive meadow wind effects use crisp HTML5 Canvas + SVG.

Commands:

```
make ui       npm ci → tsc --noEmit (strict) → vite build → src/main/resources/static/
              then fails if static/ references any external URL
make ui-dev   Vite on :5173, proxying /v1 and /healthz to make serve on :8000
make serve    Spring Boot on :8000 serves the committed build + the REST/SSE API
```

Delivery:

- The build output (`src/main/resources/static/dashboard.html` and the hashed files in `assets/`) is committed. After any change under `frontend/`, run `make ui` and commit `src/main/resources/static/`.
- `make run`, `docker build` and `docker run` never invoke Node. `.dockerignore` excludes `frontend/`; the image builds `pom.xml` + `src/` in a Maven JDK 17 stage and copies the fat JAR + static bundle into a Temurin 17 JRE runtime.
- `GET /` returns the SPA shell with `Cache-Control: no-cache`. Asset names are content-hashed, so a rebuild is picked up cleanly on load.
- `/ui`, `/ui/`, `/dashboard` and `/dashboard.html` 308-redirect to `/`.

How the rules are checked (`src/test/java/com/yubi/auditor/ApiUiConsoleTest.java`):

- `GET /` serves the React shell, and every referenced asset, artwork image, and bundled font returns 200.
- Legacy UI routes 308-redirect to `/`.
- Spring Boot serves the bundled React SPA alongside REST/SSE endpoints without any server-side HTML template engine.
- The committed build contains no external HTTP URL (`testStaticBundleMakesNoExternalRequests`). Only internal XML/SVG namespaces (`http://www.w3.org/`) and React's bundled error reference appear in compiled bundles; nothing is fetched externally at runtime.

The no-invented-data rule (section 36) is upheld in review: every number on
screen is traced to a field of an API response. The console has no
fixtures, no mock module and no fallback values.
