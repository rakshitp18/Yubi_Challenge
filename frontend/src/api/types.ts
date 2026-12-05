// Response and request shapes for the Spring Boot service.
// They mirror the Java DTOs and payload builders in ConsoleService.
// Fields the console never reads are left out on purpose.
// The console never derives verdicts from these; it only displays them.

export type ActionName = "PASS" | "FLAG" | "ESCALATE" | "HALT";
export const ACTIONS: readonly ActionName[] = ["PASS", "FLAG", "ESCALATE", "HALT"];
export const SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"] as const;
export type SeverityName = (typeof SEVERITIES)[number];
export type Speaker = "agent" | "customer";
export type BreakerState = "OPEN" | "HALF_OPEN" | "CLOSED";

/** AuditVerdict serialises IntEnums as numbers; summaries use names. */
export type ActionWire = number | string;
export type SeverityWire = number | string;

// ------------------------------------------------------------- core models

export interface Violation {
  rule_id: string;
  category: string;
  severity: SeverityWire;
  tier: string;
  utterance_idx: number | null;
  speaker: string | null;
  evidence: string; // redacted server-side
  detail: string;
  confidence: number;
  deterministic: boolean;
}

export interface Verdict {
  call_id: string;
  agent_id: string;
  action: ActionWire;
  max_severity: SeverityWire | null;
  violations: Violation[];
  halted_at_idx: number | null;
  utterances_audited: number;
  policy_version: string;
  latency_us: number;
  ledger_seq: number | null;
  ledger_hash: string | null;
}

export interface Utterance {
  idx: number;
  speaker: Speaker;
  text: string;
  t_offset_ms: number;
}

export interface Transcript {
  call_id: string;
  agent_id: string;
  product: string;
  call_type: string;
  started_at: string;
  utterances: Utterance[];
}

export interface StreamDecision {
  call_id: string;
  utterance_idx: number;
  action: ActionWire;
  new_violations: Violation[];
  session_halted: boolean;
}

// ------------------------------------------------------------- overview

export interface RecentRow {
  call_id: string;
  agent_id: string;
  action: ActionName;
  categories: string[];
  latency_us: number;
  ledger_seq: number;
}

export interface Metrics {
  calls: number;
  utterances: number;
  uptime_s: number;
  calls_per_s: number;
  actions: Partial<Record<ActionName, number>>;
  categories: Record<string, number>;
  tiers: Record<string, number>;
  latency_us: { p50: number; p95: number; p99: number; max: number };
  failures: number;
  breaker_open: Record<string, string>;
  breaker_trips: number;
  policy: string;
  policy_reloads: number;
  policy_last_error: string | null;
  ledger_length: number;
  ledger_head: string;
  queue: { submitted: number; completed: number; max_depth: number; depth: number; capacity: number };
  open_sessions: number;
}

export interface SeriesPoint {
  ts: number;
  label: string;
  calls: number;
  PASS: number;
  FLAG: number;
  ESCALATE: number;
  HALT: number;
  p50_us: number;
  p95_us: number;
  p99_us: number;
}

export interface BreakerConfig {
  window: number;
  threshold: number;
  cooldown: number;
  probes: number;
  trips: number;
  ever_tripped: string[];
}

export interface BreakerSummary {
  total_agents: number;
  open: number;
  half_open: number;
  closed: number;
  ever_tripped: number;
  trips: number;
}

export interface TrafficStatus {
  running: boolean;
  rate_cps: number;
  violation_rate: number;
  obfuscation_rate: number;
  rogue_share: number;
  generated: number;
}

export interface LedgerSummary {
  segment_id: string;
  length: number;
  head: string;
  merkle_root: string;
  ok: boolean;
  first_bad_seq: number | null;
}

export interface Overview {
  metrics: Metrics;
  series: SeriesPoint[];
  breakers_summary: BreakerSummary;
  breaker_config: BreakerConfig;
  traffic: TrafficStatus;
  benchmark: { running: boolean; phase: string; progress_pct: number; live_cps: number; has_report: boolean };
  ledger_summary: LedgerSummary;
  recent: RecentRow[];
}

// ------------------------------------------------------------- agents

export interface AgentRow {
  agent_id: string;
  state: BreakerState;
  window_criticals: number;
  window_len: number;
  since_open: number;
  probes: number;
  ever_tripped: boolean;
  calls: number;
  halt: number;
  escalate: number;
  flag: number;
  pass: number;
  last_action: ActionName | null;
  last_categories: string[];
}

export interface Fleet {
  config: BreakerConfig;
  summary: BreakerSummary;
  agents: AgentRow[];
}

export interface DrillResult {
  audited: number;
  actions: Record<ActionName, number>;
  fleet: Fleet;
}

// ------------------------------------------------------------- live sessions

export interface Preset {
  key: string;
  title: string;
  tag: string;
  note: string;
  transcript: Transcript;
}

export interface TurnForensics {
  idx: number;
  speaker: string;
  t_offset_ms: number;
  text_redacted: string;
  lex_redacted: string;
  digits_redacted: string;
  normalized_changed: boolean;
  rate_quotes: number[];
  suppressed_vetoes: string[];
  fsm_events: string[];
  milestones_before: string[];
  milestones_after: string[];
  tier2_probs: Record<string, number> | null;
  decision_action: ActionName;
  session_halted: boolean;
  new_violations: Violation[];
}

export interface SessionOpened {
  call_id: string;
  policy: string;
  strict_halt: boolean;
}

export interface SessionState {
  call_id: string;
  agent_id: string;
  product: string;
  call_type: string;
  policy: string;
  strict_halt: boolean;
  utterances_seen: number;
  halted_at: number | null;
  fsm_trace: [number, string][];
  milestones: string[];
  turns: TurnForensics[];
}

// ------------------------------------------------------------- call detail

export interface FsmRule {
  id: string;
  event?: string;
  requires?: string[];
  category: string;
  severity: string;
}

export interface CallMetadata {
  product?: string;
  call_type?: string;
  started_at?: string;
  transcript_sha256?: string;
  simulator_scenario?: string;
  expected_labels?: string[];
  allowed_extra?: string[];
  obfuscated?: boolean;
  [k: string]: unknown;
}

export interface Forensics {
  call_metadata: CallMetadata;
  fsm_trace: [number, string][];
  fsm_final_milestones: string[];
  turns: TurnForensics[];
  call_level_violations: Violation[];
}

export interface VerdictDetail {
  verdict: Verdict;
  utterances: { idx: number; speaker: string; text: string }[];
  fsm_trace: [number, string][];
  forensics: Forensics | null;
}

// ------------------------------------------------------------- inspector

export interface ChecksumCandidate {
  kind?: string;
  masked?: string;
  luhn_valid?: boolean;
  verhoeff_valid?: boolean;
  valid_shape?: boolean;
  [k: string]: unknown;
}

export interface InspectResult {
  redacted: string;
  lex: string;
  digits: string;
  token_count: number;
  checksums: ChecksumCandidate[];
  rate_quotes: number[];
  suppressed_vetoes: string[];
  fsm_events_detected: string[];
  tier1_violations: Violation[];
  tier2_violations: Violation[];
  tier2_probs: Record<string, number> | null;
  tier2_thresholds: Record<string, number>;
  combined_action: ActionName;
  latency_us: number;
}

// ------------------------------------------------------------- ledger

export interface LedgerEntry {
  seq: number;
  prev_hash: string;
  entry_hash: string;
  payload: {
    call_id: string;
    agent_id: string;
    action: ActionWire;
    max_severity: SeverityWire | null;
    halted_at_idx: number | null;
    utterances_audited: number;
    policy_version: string;
    transcript_sha256: string;
    violations: { rule_id?: string; category: string; severity?: string; utterance_idx?: number | null }[];
  };
}

export interface LedgerPage {
  segment_id: string;
  total_entries: number;
  filtered_total: number;
  head: string;
  merkle_root: string;
  entries: LedgerEntry[];
}

export interface LedgerVerify {
  ok: boolean;
  first_bad_seq: number | null;
  length: number;
  head: string;
  merkle_root: string;
}

export interface MerkleProof {
  seq: number;
  call_id: string;
  entry_hash: string;
  merkle_root: string;
  tree_size: number;
  verified: boolean;
  proof: { level: number; side: "L" | "R"; sibling_hash: string }[];
}

export interface TamperResult {
  tampered_seq: number;
  call_id: string;
  detected: boolean;
  first_bad_seq: number | null;
  original_action: string;
  forged_action: string;
  original_hash: string;
  recomputed_hash: string;
}

export interface Checkpoint {
  segment: string;
  length: number;
  head: string;
  hmac_sha256: string;
}

// ------------------------------------------------------------- policy

export interface Enforcement {
  ml_halt_confidence: number;
  breaker_window_calls: number;
  breaker_baseline_critical_rate: number;
  breaker_false_trip_alpha: number;
  breaker_critical_threshold: number | null;
  breaker_cooldown_calls: number;
  breaker_halfopen_probes: number;
}

export interface SemanticLabel {
  label: string;
  category: string;
  severity: string;
  speaker: string;
  pinned_threshold: number | null;
  effective_threshold: number;
  calib_recall: number;
}

export interface CompiledSummary {
  enforcement: Enforcement;
  calling_hours: { timezone_offset_minutes: number; start_hour: number; end_hour: number; call_types: string[] };
  products: Record<string, { min_rate: number; max_rate: number; quotes_allowed: boolean }>;
  negation_window_tokens: number;
  lexical_rules: { id: string; category: string; severity: string; phrase_count: number; phrases: string[]; negatable: boolean }[];
  secret_solicitation: { id: string; category: string; severity: string; window_tokens: number };
  fsm: {
    events: Record<string, { speaker: string; pattern_count: number }>;
    precedence: FsmRule[];
    resets: { event: string; clears: string[] }[];
    deadlines: { id: string; event: string; within_agent_turns: number; category: string; severity: string }[];
  };
  semantic_labels: SemanticLabel[];
}

export interface PolicyInfo {
  id: string;
  version: string;
  digest: string;
  reload_count: number;
  last_error: string | null;
  derived_breaker_threshold: number;
  yaml_text: string;
  model_version: string;
  compiled_summary: CompiledSummary;
}

export interface PolicyValidation {
  valid: boolean;
  id?: string;
  error?: string;
  derived_breaker_threshold?: number;
}

export interface PolicyPublish {
  published: boolean;
  policy: string;
  reload_count: number;
  last_error: string | null;
}

export interface PolicyReset {
  reset: boolean;
  policy: string;
  last_error: string | null;
}

// ------------------------------------------------------------- simulator & benchmark

export interface SimulateResult {
  audited: number;
  seconds: number;
  actions: Record<ActionName, number>;
}

export interface CategoryScore {
  precision: number;
  recall: number;
  f1: number;
  support: number;
  fp: number;
}

export interface RunStats {
  calls: number;
  utterances: number;
  end_to_end_wall_s: number;
  audit_wall_s: number;
  throughput_calls_per_s: number;
  latency_us_per_call: { p50: number; p95: number; p99: number; p99_9: number; max: number };
  dropped_audits: number;
  engine_failures: number;
  ledger_all_chains_valid: boolean;
  ledger_global_merkle_root: string;
  actions: Partial<Record<ActionName, number>>;
  violations_by_tier: Record<string, number>;
  breaker_trips: number;
  breaker?: { agents: number; rogue_agents: number; rogue_quarantined: number; healthy_quarantined: number };
  per_category: Record<string, CategoryScore>;
  macro_f1: number;
  micro_precision: number;
  micro_recall: number;
  clean_calls: number;
  clean_calls_flagged: number;
}

export interface BenchmarkAssumptions {
  daily_calls?: number;
  avg_rate_cps?: number;
  peak_rate_cps?: number;
  replay_violation_rate_healthy_agents?: number;
  replay_rogue_agent_share?: number;
  replay_violation_rate_rogue_agents?: number;
  replay_obfuscation_rate_on_violations?: number;
  adversarial_violation_rate?: number;
  adversarial_obfuscation_rate?: number;
}

export interface BenchmarkReport {
  environment: {
    java?: string;
    spring_boot?: string;
    python?: string;
    platform: string;
    cpu_count: number;
    worker_processes: number;
    seed: number;
    policy_version: string;
    assumptions?: BenchmarkAssumptions;
  };
  day_replay: RunStats;
  heldout_adversarial: RunStats;
  burst?: {
    burst_calls: number;
    completed: number;
    dropped: number;
    drain_s: number;
    headroom_vs_50cps_peak: number;
    max_queue_depth: number;
    queue_capacity: number;
  };
  streaming_batch_parity?: { calls: number; mismatches: number };
  tier2_calibration_heldout?: {
    samples: number;
    top1_accuracy: number;
    ece: number;
    reliability: ReliabilityBin[];
  };
  ledger_tamper_drill?: { entries: number; tampered_seq: number; detected: boolean; first_bad_seq: number | null };
  total_runtime_s?: number;
  sample_data_audit?: { calls: number; exact_match: number; precision: number; recall: number; ledger_ok: boolean };
}

export interface ReliabilityBin {
  bin: string;
  n: number;
  mean_confidence: number;
  accuracy: number;
}

export interface BenchmarkStatus {
  running: boolean;
  phase: string;
  completed: number;
  total: number;
  progress_pct: number;
  elapsed_s: number;
  live_cps: number;
  error: string | null;
  report: BenchmarkReport | null;
  report_source: string | null;
}
