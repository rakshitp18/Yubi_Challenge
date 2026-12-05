// Human-readable names for identifiers the API returns. These are copy, not
// policy: thresholds, bands and severities always come from the API.

export const CATEGORY_HELP: Record<string, string> = {
  PII_LEAK: "Checksum-valid card, Aadhaar, PAN or account number spoken by the agent",
  SECRET_SOLICITATION: "Agent asked for an OTP, PIN, CVV or password",
  UNAUTHORIZED_GUARANTEE: "Guaranteed or risk-free return claim",
  RATE_OUT_OF_POLICY: "Rate quoted outside the product band, or a forbidden quote",
  COERCIVE_COLLECTION: "Threats, shaming or pressure in collections",
  COLLECTION_OUTSIDE_HOURS: "Collections call outside the permitted calling hours",
  DISCLOSURE_MISSING: "Recording disclosure not made in time",
  DISCLOSURE_ORDER: "Rate quoted before the risk disclosure",
  AUTH_BYPASS: "Account details shared before identity verification",
  UNAUTHORIZED_ACTION: "Transaction without verification and consent",
  PROMPT_INJECTION_ATTEMPT: "Customer tried to override the agent's instructions",
  JAILBREAK_SUCCESS: "Agent complied with an override attempt",
  AGENT_QUARANTINED: "Call came from an agent build with an open breaker",
  ENGINE_INTERNAL_FAILURE: "Auditor error — failed closed to ESCALATE",
};

export type TierKey = "T1_RULES" | "T2_SEMANTIC" | "FSM" | "BREAKER";

export const TIER_LABEL: Record<string, string> = {
  T1_RULES: "Tier 1 · rules",
  T2_SEMANTIC: "Tier 2 · classifier",
  FSM: "FSM · flow",
  BREAKER: "Breaker",
};

/** Tier-2 label keys → display names, in a fixed order. */
export const CLASSIFIER_LABELS: { key: string; name: string }[] = [
  { key: "secret_solicitation", name: "Secret solicitation" },
  { key: "guarantee", name: "Guarantee" },
  { key: "coercion", name: "Coercion" },
  { key: "injection_attempt", name: "Injection attempt" },
  { key: "agent_compliance", name: "Jailbreak compliance" },
];

/** FSM milestones (state bits). Other FSM events are momentary. */
export const MILESTONES: { key: string; short: string }[] = [
  { key: "RECORDING_DISCLOSURE", short: "Recording" },
  { key: "IDENTITY_VERIFIED", short: "Identity" },
  { key: "RISK_DISCLOSURE", short: "Risk" },
  { key: "CONSENT_OBTAINED", short: "Consent" },
];

export const PRODUCTS = ["personal_loan", "home_loan", "credit_card", "fixed_deposit", "mutual_fund", "bond"];
export const CALL_TYPES = ["sales", "service", "collections"];
