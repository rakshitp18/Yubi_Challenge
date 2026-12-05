// Formatting only. Nothing here derives a verdict, threshold or count; it
// renders numbers the API already returned.

const nf = new Intl.NumberFormat("en-US");
const compact = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });

type N = number | null | undefined;
const missing = (x: N): x is null | undefined => x === null || x === undefined || Number.isNaN(x);

export const DASH = "—";

export const fmtInt = (n: N) => (missing(n) ? DASH : nf.format(Math.round(n)));
export const fmtCompact = (n: N) => (missing(n) ? DASH : compact.format(n));
export const fmtPct = (x: N, digits = 1) => (missing(x) ? DASH : `${(x * 100).toFixed(digits)}%`);
export const fmtFixed = (x: N, digits = 2) => (missing(x) ? DASH : x.toFixed(digits));

/** Microseconds → "702 µs" / "1.72 ms" / "2.10 s". */
export function fmtUs(us: N): string {
  if (missing(us)) return DASH;
  if (us < 1000) return `${Math.round(us)} µs`;
  if (us < 1_000_000) return `${(us / 1000).toFixed(us < 10_000 ? 2 : 1)} ms`;
  return `${(us / 1_000_000).toFixed(2)} s`;
}

export function fmtDuration(s: N): string {
  if (missing(s)) return DASH;
  if (s < 60) return `${Math.floor(s)}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${Math.floor(s % 60)}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

export function fmtClock(ms: number | null): string {
  if (ms === null) return DASH;
  return new Date(ms).toLocaleTimeString("en-GB", { hour12: false });
}

export const shortHash = (h: string | null | undefined, n = 10) => (h ? (h.length > n ? `${h.slice(0, n)}…` : h) : DASH);

export const productName = (p: string | null | undefined) => (p ? p.replace(/_/g, " ") : DASH);

/** RULE_OR_CATEGORY_ID → "Sentence case" for prose; keep raw ids in mono. */
export function human(id: string): string {
  const s = id.replace(/^(T1|T2|FSM)_/, "").replace(/_/g, " ").toLowerCase();
  return (s.charAt(0).toUpperCase() + s.slice(1)).replace(/\b(pii|otp|pin|cvv|pan|fsm|apr|ist|rbi)\b/gi, (m) => m.toUpperCase());
}
