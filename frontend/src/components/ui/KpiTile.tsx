import type { CSSProperties, ReactNode } from "react";
import { Skeleton } from "./States";

export function KpiRow({ cols, children, label }: { cols: number; children: ReactNode; label?: string }) {
  return (
    <div className={`kpi-row cols-${cols}`} role="group" aria-label={label ?? "Key figures"} style={{ "--kpi-cols": cols } as CSSProperties}>
      {children}
    </div>
  );
}

export interface KpiTileProps {
  label: string;
  value: ReactNode;
  unit?: ReactNode;
  sub?: ReactNode;
  delta?: ReactNode;
  /** "text" for words (Intact), "hash" for long hex. Default renders mono numbers. */
  kind?: "number" | "text" | "hash";
  loading?: boolean;
  /** Last value from a dead connection: rendered greyed, never as live. */
  stale?: boolean;
  title?: string;
}

export function KpiTile({ label, value, unit, sub, delta, kind = "number", loading, stale, title }: KpiTileProps) {
  return (
    <div className={`kpi ${stale ? "is-stale" : ""}`} title={title}>
      <div className="micro">{label}</div>
      {loading ? (
        <>
          <Skeleton w="60%" h={26} />
          <Skeleton w="80%" h={12} />
        </>
      ) : (
        <>
          <div className={`kpi-value ${kind === "number" ? "" : kind}`}>
            <span className="trunc">{value}</span>
            {unit && <span className="unit">{unit}</span>}
            {delta && <span className="kpi-delta">{delta}</span>}
          </div>
          {sub !== undefined && <div className="kpi-sub">{sub}</div>}
        </>
      )}
    </div>
  );
}
