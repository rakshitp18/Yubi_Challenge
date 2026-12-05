import type { ReactNode } from "react";
import { actionName, severityName } from "../../api/client";
import type { BreakerState } from "../../api/types";
import { TIER_LABEL } from "../../lib/labels";

/** ■ WORD on a 10 % tint. Status colour never appears without its word. */
export function VerdictBadge({ action, size = "md", label }: { action: number | string | null | undefined; size?: "md" | "lg"; label?: string }) {
  const a = actionName(action);
  return (
    <span className={`badge v-${a} ${size === "lg" ? "lg" : ""}`}>
      <span className="badge-sq" aria-hidden="true" />
      {label ?? a}
    </span>
  );
}

/** A neutral badge in the same shape (e.g. OPEN for a blank scenario). */
export function NeutralBadge({ children }: { children: ReactNode }) {
  return (
    <span className="badge neutral">
      <span className="badge-sq" aria-hidden="true" />
      {children}
    </span>
  );
}

/** PASS / FAIL for invariant checks, shaped like a verdict badge with the word. */
export function CheckBadge({ ok }: { ok: boolean }) {
  return <VerdictBadge action={ok ? "PASS" : "HALT"} label={ok ? "PASS" : "FAIL"} />;
}

/** Severity uses weight and fill on the ink scale, never status colour. */
export function SeverityTag({ severity }: { severity: number | string | null | undefined }) {
  const s = severityName(severity);
  if (!s) return <span className="ink-3">—</span>;
  return <span className={`sev s-${s}`}>{s}</span>;
}

const TIER_GLYPH: Record<string, string> = { T1_RULES: "T1", T2_SEMANTIC: "T2", FSM: "FSM", BREAKER: "BRK" };

export function TierTag({ tier }: { tier: string }) {
  const name = TIER_LABEL[tier] ?? tier;
  return (
    <span className="tier" title={name}>
      <span className="tier-glyph" aria-hidden="true">{TIER_GLYPH[tier] ?? "·"}</span>
      <span>{name.replace(/^(Tier \d|FSM) · /, "")}</span>
      <span className="sr-only">{name}</span>
    </span>
  );
}

const STATE_GLYPH: Record<BreakerState, string> = { OPEN: "●", HALF_OPEN: "◐", CLOSED: "○" };

export function BreakerStateTag({ state }: { state: BreakerState }) {
  return (
    <span className={`state b-${state}`}>
      <span className="state-glyph" aria-hidden="true">{STATE_GLYPH[state]}</span>
      {state === "HALF_OPEN" ? "PROBATION" : state}
    </span>
  );
}

export function Chip({ children, mono, variant, title }: { children: ReactNode; mono?: boolean; variant?: "outline" | "strong"; title?: string }) {
  return (
    <span className={`chip ${mono ? "mono" : ""} ${variant ?? ""}`} title={title}>
      {children}
    </span>
  );
}
