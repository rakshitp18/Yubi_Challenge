import { useState } from "react";
import { fmtInt, fmtPct } from "../../lib/format";
import { SERIES } from "./parts";

export interface BarRow {
  key: string;
  label: string;
  value: number;
  hint?: string;
}

/**
 * Horizontal bar list, a single series (so no legend; the card title names
 * it). Each row has a hover tooltip with count, share and description.
 */
export function BarList({ rows, color = SERIES[0], label }: { rows: BarRow[]; color?: string; label: string }) {
  const [hover, setHover] = useState<string | null>(null);
  const max = Math.max(1, ...rows.map((r) => r.value));
  const total = rows.reduce((s, r) => s + r.value, 0);
  return (
    <ul className="barlist" aria-label={label}>
      {rows.map((r) => (
        <li
          key={r.key}
          className="barlist-row"
          onMouseEnter={() => setHover(r.key)}
          onMouseLeave={() => setHover(null)}
          aria-label={`${r.label}: ${fmtInt(r.value)}`}
        >
          <span className="label">{r.label}</span>
          <div className="barlist-track">
            <div className="barlist-fill" style={{ width: `${(100 * r.value) / max}%`, background: color }} />
          </div>
          <span className="value">{fmtInt(r.value)}</span>
          {hover === r.key && (
            <div className="chart-tip barlist-tip" role="status">
              <div className="chart-tip-title">{r.label}</div>
              <div className="chart-tip-row">
                <span>Count</span>
                <b>{fmtInt(r.value)}</b>
              </div>
              <div className="chart-tip-row">
                <span>Share</span>
                <b>{total ? fmtPct(r.value / total) : "—"}</b>
              </div>
              {r.hint && <div className="chart-tip-note">{r.hint}</div>}
            </div>
          )}
        </li>
      ))}
    </ul>
  );
}
