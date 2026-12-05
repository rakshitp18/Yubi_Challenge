// Loading, empty, error and stale states. None of them ever fills a gap with
// guessed data (DESIGN.md §35, §36).

import type { CSSProperties, ReactNode } from "react";
import { fmtClock } from "../../lib/format";
import { IconAlert, IconInbox, IconOffline } from "./Icons";

export function Skeleton({ w = "100%", h = 12, style }: { w?: number | string; h?: number; style?: CSSProperties }) {
  return <span className="skeleton" aria-hidden="true" style={{ width: w, height: h, ...style }} />;
}

/** Placeholder rows for a list or table while the first response is pending. */
export function SkeletonRows({ rows = 6, label = "Loading" }: { rows?: number; label?: string }) {
  return (
    <div className="skeleton-stack" role="status" aria-label={label}>
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} w={`${92 - ((i * 17) % 30)}%`} h={14} />
      ))}
    </div>
  );
}

export function EmptyState({ title, children, center }: { title: string; children?: ReactNode; center?: boolean }) {
  return (
    <div className={`state-box ${center ? "center" : ""}`}>
      <span className="state-icon">
        <IconInbox />
      </span>
      <span className="title">{title}</span>
      {children && <span className="hint">{children}</span>}
    </div>
  );
}

export function ErrorState({ title = "Could not load this", detail, onRetry }: { title?: string; detail: string; onRetry?: () => void }) {
  return (
    <div className="state-box error" role="alert">
      <span className="state-icon">
        <IconAlert />
      </span>
      <span className="title">{title}</span>
      <span className="hint mono t-12">{detail}</span>
      {onRetry && (
        <button type="button" className="btn sm" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

export function Callout({ tone = "info", mark, children }: { tone?: "info" | "good" | "bad" | "error"; mark?: ReactNode; children: ReactNode }) {
  return (
    <div className={`callout ${tone}`} role={tone === "error" ? "alert" : undefined}>
      {mark && <span className="mark" aria-hidden="true">{mark}</span>}
      <div className="grow">{children}</div>
    </div>
  );
}

/**
 * Shown when a refresh fails but earlier data is still on screen: the data is
 * labelled as frozen at a time, never presented as current.
 */
export function StaleNote({ error, updatedAt }: { error: string | null; updatedAt: number | null }) {
  if (!error) return null;
  return (
    <div className="callout error" role="status">
      <span className="mark" aria-hidden="true">
        <IconOffline />
      </span>
      <div className="grow">
        <b>Refresh failed.</b> {error}.{" "}
        {updatedAt ? <>Showing data from {fmtClock(updatedAt)}; it is not live.</> : <>No data has been received yet.</>}
      </div>
    </div>
  );
}
