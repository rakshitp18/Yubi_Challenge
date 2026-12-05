import type { ReactNode } from "react";
import { ACTIONS, type ActionName } from "../../api/types";

export const STATUS_COLOR: Record<ActionName, string> = {
  PASS: "var(--pass)",
  FLAG: "var(--flag)",
  ESCALATE: "var(--escalate)",
  HALT: "var(--halt)",
};

/** Categorical series slots, assigned in order and never cycled (tokens.css). */
export const SERIES = ["var(--s1)", "var(--s2)", "var(--s3)", "var(--s4)", "var(--s5)", "var(--s6)", "var(--s7)"] as const;

export { ACTIONS };

export function niceMax(v: number): number {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  const m = v / p;
  return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p;
}

/** Floating tooltip positioned inside a chart box, flipped near the right edge. */
export function ChartTip({ x, y, width, title, children }: { x: number; y: number; width: number; title: ReactNode; children: ReactNode }) {
  const left = x > width - 190 ? Math.max(0, x - 176) : x + 14;
  return (
    <div className="chart-tip" style={{ left, top: Math.max(0, y) }} role="status">
      <div className="chart-tip-title">{title}</div>
      {children}
    </div>
  );
}

export function TipRow({ swatch, label, value, kind = "box" }: { swatch?: string; label: ReactNode; value: ReactNode; kind?: "box" | "line" | "dot" }) {
  return (
    <div className="chart-tip-row">
      <span>
        {swatch && <i className={`key ${kind === "box" ? "" : kind}`} style={{ background: swatch }} />}
        {label}
      </span>
      <b>{value}</b>
    </div>
  );
}

export interface LegendItem {
  key: string;
  label: ReactNode;
  color?: string;
  kind?: "box" | "line" | "dot" | "dash";
  value?: ReactNode;
  pct?: ReactNode;
}

export function Legend({ items, label }: { items: LegendItem[]; label: string }) {
  return (
    <ul className="legend" aria-label={label}>
      {items.map((i) => (
        <li key={i.key} className="legend-item">
          <i className={`key ${i.kind && i.kind !== "box" ? i.kind : ""}`} style={i.kind === "dash" ? undefined : { background: i.color }} aria-hidden="true" />
          <span>{i.label}</span>
          {i.value !== undefined && <span className="num">{i.value}</span>}
          {i.pct !== undefined && <span className="num pct">{i.pct}</span>}
        </li>
      ))}
    </ul>
  );
}
