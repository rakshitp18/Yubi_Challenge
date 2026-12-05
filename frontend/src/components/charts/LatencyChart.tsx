import { useState } from "react";
import type { SeriesPoint } from "../../api/types";
import { fmtUs } from "../../lib/format";
import { useWidth } from "../../lib/hooks";
import { ChartTip, Legend, niceMax, SERIES, TipRow } from "./parts";

const LINES = [
  { key: "p50_us" as const, name: "p50", color: SERIES[0] },
  { key: "p99_us" as const, name: "p99", color: SERIES[1] },
];

/** p50 / p99 per-call audit latency per second. One axis; crosshair + tooltip. */
export function LatencyChart({ series, height = 168 }: { series: SeriesPoint[]; height?: number }) {
  const [ref, W] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const pad = { l: 50, r: 8, t: 8, b: 22 };
  const iw = Math.max(1, W - pad.l - pad.r);
  const ih = height - pad.t - pad.b;
  const n = Math.max(1, series.length - 1);
  const max = niceMax(Math.max(500, ...series.map((p) => p.p99_us)));
  const x = (i: number) => pad.l + (i / n) * iw;
  const y = (v: number) => pad.t + ih - (v / max) * ih;

  // Seconds without calls have no latency: the line breaks instead of dropping to 0.
  const path = (k: "p50_us" | "p99_us") => {
    let d = "";
    let pen = false;
    series.forEach((p, i) => {
      if (!p.calls) {
        pen = false;
        return;
      }
      d += `${pen ? "L" : "M"}${x(i).toFixed(1)},${y(p[k]).toFixed(1)}`;
      pen = true;
    });
    return d;
  };
  // A second with calls but none on either side has no segment to draw: mark it with a dot.
  const isolated = series.map((p, i) => p.calls > 0 && !series[i - 1]?.calls && !series[i + 1]?.calls);
  const hp = hover !== null ? series[hover] : null;

  return (
    <div className="stack g-3">
      <div ref={ref} className="chart-box">
        <svg
          className="chart"
          width={W}
          height={height}
          role="img"
          aria-label="Audit latency per call, p50 and p99"
          onMouseMove={(e) => {
            const r = e.currentTarget.getBoundingClientRect();
            const i = Math.round(((e.clientX - r.left - pad.l) / iw) * n);
            setHover(i >= 0 && i <= n ? i : null);
          }}
          onMouseLeave={() => setHover(null)}
        >
          {[0, max / 2, max].map((t) => (
            <g key={t}>
              <line className="grid-line" x1={pad.l} x2={W - pad.r} y1={y(t)} y2={y(t)} />
              <text x={pad.l - 8} y={y(t) + 3.5} textAnchor="end">
                {fmtUs(t)}
              </text>
            </g>
          ))}
          <line className="axis-line" x1={pad.l} x2={W - pad.r} y1={pad.t + ih} y2={pad.t + ih} />
          {LINES.map((l) => (
            <path key={l.key} d={path(l.key)} fill="none" stroke={l.color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
          ))}
          {LINES.map((l) =>
            series.map((p, i) => (isolated[i] ? <circle key={`${l.key}-${i}`} cx={x(i)} cy={y(p[l.key])} r={3} fill={l.color} /> : null)),
          )}
          {series.length > 0 &&
            [0, Math.floor(n / 2), n].map((i) => (
              <text key={i} x={x(i)} y={height - 6} textAnchor={i === 0 ? "start" : i === n ? "end" : "middle"}>
                {series[i]?.label}
              </text>
            ))}
          {hp && hover !== null && (
            <g>
              <line x1={x(hover)} x2={x(hover)} y1={pad.t} y2={pad.t + ih} stroke="var(--ink-3)" strokeDasharray="2 3" />
              {hp.calls > 0 &&
                LINES.map((l) => <circle key={l.key} cx={x(hover)} cy={y(hp[l.key])} r={4} fill={l.color} stroke="var(--surface)" strokeWidth={2} />)}
            </g>
          )}
        </svg>
        {hp && hover !== null && (
          <ChartTip x={x(hover)} y={pad.t} width={W} title={hp.label}>
            {hp.calls === 0 ? (
              <TipRow label="No calls this second" value="" />
            ) : (
              LINES.map((l) => <TipRow key={l.key} kind="line" swatch={l.color} label={l.name} value={fmtUs(hp[l.key])} />)
            )}
          </ChartTip>
        )}
      </div>
      <Legend label="Latency series" items={LINES.map((l) => ({ key: l.key, label: l.name, color: l.color, kind: "line" }))} />
    </div>
  );
}
