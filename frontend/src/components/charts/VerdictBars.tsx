import { useState } from "react";
import type { SeriesPoint } from "../../api/types";
import { fmtInt } from "../../lib/format";
import { useWidth } from "../../lib/hooks";
import { ACTIONS, ChartTip, niceMax, STATUS_COLOR, TipRow } from "./parts";

/**
 * Verdicts per second over the last minute, stacked PASS → HALT. Every bucket
 * is the server's own count; the chart only stacks them.
 */
export function VerdictBars({ series, height = 188 }: { series: SeriesPoint[]; height?: number }) {
  const [ref, W] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const pad = { l: 36, r: 4, t: 8, b: 22 };
  const iw = Math.max(1, W - pad.l - pad.r);
  const ih = height - pad.t - pad.b;
  const n = Math.max(1, series.length);
  const max = niceMax(Math.max(1, ...series.map((p) => p.calls)));
  const bw = iw / n;
  const y = (v: number) => pad.t + ih - (v / max) * ih;
  const hp = hover !== null ? series[hover] : null;

  return (
    <div ref={ref} className="chart-box">
      <svg
        className="chart"
        width={W}
        height={height}
        role="img"
        aria-label={`Verdicts per second, last ${series.length} seconds`}
        onMouseLeave={() => setHover(null)}
      >
        {[0, max / 2, max].map((t) => (
          <g key={t}>
            <line className="grid-line" x1={pad.l} x2={W - pad.r} y1={y(t)} y2={y(t)} />
            <text x={pad.l - 8} y={y(t) + 3.5} textAnchor="end">
              {t >= 1000 ? `${t / 1000}k` : t}
            </text>
          </g>
        ))}
        {series.map((p, i) => {
          let acc = 0;
          const x = pad.l + i * bw + 1;
          const w = Math.max(1, bw - 2);
          return (
            <g key={p.ts} opacity={hover === null || hover === i ? 1 : 0.5}>
              {ACTIONS.map((a) => {
                const v = p[a];
                if (!v) return null;
                const y0 = y(acc);
                acc += v;
                const y1 = y(acc);
                return <rect key={a} x={x} y={y1} width={w} height={Math.max(1, y0 - y1 - 1)} fill={STATUS_COLOR[a]} />;
              })}
            </g>
          );
        })}
        <line className="axis-line" x1={pad.l} x2={W - pad.r} y1={pad.t + ih} y2={pad.t + ih} />
        {series.length > 0 &&
          [0, Math.floor((n - 1) / 2), n - 1].map((i) => (
            <text key={i} x={pad.l + i * bw + bw / 2} y={height - 6} textAnchor={i === 0 ? "start" : i === n - 1 ? "end" : "middle"}>
              {series[i]?.label}
            </text>
          ))}
        {series.map((p, i) => (
          <rect key={`h${p.ts}`} x={pad.l + i * bw} y={pad.t} width={bw} height={ih} fill="transparent" onMouseEnter={() => setHover(i)} />
        ))}
      </svg>
      {hp && hover !== null && (
        <ChartTip x={pad.l + hover * bw + bw / 2} y={pad.t} width={W} title={hp.label}>
          <TipRow label="Audited" value={fmtInt(hp.calls)} />
          {[...ACTIONS].reverse().map((a) => (
            <TipRow key={a} swatch={STATUS_COLOR[a]} label={a} value={fmtInt(hp[a])} />
          ))}
        </ChartTip>
      )}
    </div>
  );
}
