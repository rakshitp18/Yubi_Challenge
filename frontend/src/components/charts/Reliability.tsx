import { useState } from "react";
import type { ReliabilityBin } from "../../api/types";
import { fmtInt } from "../../lib/format";
import { useWidth } from "../../lib/hooks";
import { ChartTip, Legend, SERIES, TipRow } from "./parts";

/** Calibration reliability diagram: mean confidence vs accuracy per bin, dot area ∝ n. */
export function Reliability({ bins, height = 248 }: { bins: ReliabilityBin[]; height?: number }) {
  const [ref, W] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const pad = { l: 56, r: 16, t: 16, b: 36 };
  const side = Math.min(W - pad.l - pad.r, height - pad.t - pad.b);
  const x = (v: number) => pad.l + v * side;
  const y = (v: number) => pad.t + side - v * side;
  const maxN = Math.max(1, ...bins.map((b) => b.n));
  const ticks = [0, 0.25, 0.5, 0.75, 1];
  const hb = hover !== null ? bins[hover] : null;

  return (
    <div className="stack g-3">
      <div ref={ref} className="chart-box">
        <svg className="chart" width={W} height={pad.t + side + pad.b} role="img" aria-label="Classifier calibration reliability diagram" onMouseLeave={() => setHover(null)}>
          {ticks.map((t) => (
            <g key={t}>
              <line className="grid-line" x1={x(0)} x2={x(1)} y1={y(t)} y2={y(t)} />
              <text x={pad.l - 8} y={y(t) + 3.5} textAnchor="end">
                {t}
              </text>
              <text x={x(t)} y={pad.t + side + 16} textAnchor="middle">
                {t}
              </text>
            </g>
          ))}
          <text x={x(0.5)} y={pad.t + side + 31} textAnchor="middle">
            mean confidence →
          </text>
          <text x={10} y={y(0.5)} textAnchor="middle" transform={`rotate(-90 10 ${y(0.5)})`}>
            accuracy →
          </text>
          <line className="axis-line" x1={x(0)} x2={x(1)} y1={y(0)} y2={y(0)} />
          <line x1={x(0)} y1={y(0)} x2={x(1)} y2={y(1)} stroke="var(--ink-3)" strokeWidth={1.5} strokeDasharray="4 4" />
          {bins.map((b, i) => (
            <circle
              key={b.bin}
              cx={x(b.mean_confidence)}
              cy={y(b.accuracy)}
              r={4 + 8 * Math.sqrt(b.n / maxN)}
              fill={SERIES[0]}
              fillOpacity={hover === null || hover === i ? 0.9 : 0.4}
              stroke="var(--surface)"
              strokeWidth={2}
              onMouseEnter={() => setHover(i)}
            />
          ))}
        </svg>
        {hb && hover !== null && (
          <ChartTip x={x(hb.mean_confidence)} y={Math.max(0, y(hb.accuracy) - 30)} width={W} title={`bin ${hb.bin}`}>
            <TipRow label="Samples" value={fmtInt(hb.n)} />
            <TipRow label="Mean confidence" value={hb.mean_confidence.toFixed(3)} />
            <TipRow label="Accuracy" value={hb.accuracy.toFixed(3)} />
          </ChartTip>
        )}
      </div>
      <Legend
        label="Reliability legend"
        items={[
          { key: "bins", label: "confidence bin (dot size = samples)", color: SERIES[0], kind: "dot" },
          { key: "diag", label: "perfect calibration", kind: "dash" },
        ]}
      />
    </div>
  );
}
