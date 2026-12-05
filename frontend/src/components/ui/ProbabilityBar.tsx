/**
 * Classifier probability with its threshold tick. Both numbers come from the
 * API; "over" is marked in text as well as weight, never colour alone.
 */
export function ProbabilityBar({ label, p, threshold }: { label: string; p: number | null | undefined; threshold?: number | null }) {
  const v = typeof p === "number" ? Math.max(0, Math.min(1, p)) : null;
  const over = v !== null && typeof threshold === "number" && v >= threshold;
  return (
    <div className={`prob ${over ? "over" : ""}`}>
      <span className="prob-label" title={label}>
        {label}
      </span>
      <div
        className="prob-track"
        role="meter"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={1}
        aria-valuenow={v ?? undefined}
        aria-valuetext={v === null ? "not scored" : `${v.toFixed(2)}${typeof threshold === "number" ? `, threshold ${threshold.toFixed(2)}${over ? ", over threshold" : ""}` : ""}`}
      >
        {v !== null && <div className="prob-fill" style={{ width: `${v * 100}%` }} />}
        {typeof threshold === "number" && <div className="prob-tick" style={{ left: `${threshold * 100}%` }} title={`threshold ${threshold.toFixed(2)}`} />}
      </div>
      <span className="prob-v">
        {v === null ? "—" : v.toFixed(2)}
        {over && <span className="prob-over-mark" aria-hidden="true">▲</span>}
      </span>
    </div>
  );
}
