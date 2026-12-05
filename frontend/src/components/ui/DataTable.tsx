import type { CSSProperties, KeyboardEvent, ReactNode } from "react";
import { EmptyState, ErrorState, SkeletonRows } from "./States";

export interface Column<T> {
  key: string;
  header: ReactNode;
  render: (row: T) => ReactNode;
  align?: "left" | "right";
  /** Mono + tabular figures (ids, numbers, hashes). Right-aligned columns get it automatically. */
  mono?: boolean;
  width?: number | string;
  /** Truncate overflowing content with an ellipsis. */
  truncate?: boolean;
  className?: string;
}

export interface DataTableProps<T> {
  rows: T[] | null;
  columns: Column<T>[];
  rowKey: (row: T) => string;
  caption: string;
  onRowClick?: (row: T) => void;
  rowLabel?: (row: T) => string;
  selectedKey?: string | null;
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  empty?: { title: string; hint?: ReactNode };
  dense?: boolean;
  maxHeight?: number | string;
  minWidth?: number;
}

/**
 * Real <table> semantics, sticky header, right-aligned tabular numbers,
 * hover + keyboard row focus (↑/↓ to move, Enter to open), and explicit
 * loading / error / empty states.
 */
export function DataTable<T>({
  rows,
  columns,
  rowKey,
  caption,
  onRowClick,
  rowLabel,
  selectedKey,
  loading,
  error,
  onRetry,
  empty,
  dense,
  maxHeight,
  minWidth,
}: DataTableProps<T>) {
  if (rows === null) {
    if (error) return <ErrorState detail={error} onRetry={onRetry} />;
    if (loading !== false) return <SkeletonRows label={`Loading ${caption}`} />;
  }
  const list = rows ?? [];

  const onKey = (e: KeyboardEvent<HTMLTableRowElement>, row: T) => {
    if ((e.key === "Enter" || e.key === " ") && onRowClick) {
      e.preventDefault();
      onRowClick(row);
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const sib = (e.key === "ArrowDown" ? e.currentTarget.nextElementSibling : e.currentTarget.previousElementSibling) as HTMLElement | null;
      sib?.focus();
    }
  };

  const wrapStyle: CSSProperties | undefined = maxHeight !== undefined ? { maxHeight } : undefined;

  return (
    <div className="table-wrap" style={wrapStyle}>
      <table className={`table fixed ${dense ? "dense" : ""}`} style={minWidth ? { minWidth } : undefined}>
        <caption className="sr-only">{caption}</caption>
        <colgroup>
          {columns.map((c) => (
            <col key={c.key} style={c.width !== undefined ? { width: c.width } : undefined} />
          ))}
        </colgroup>
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.key} scope="col" className={c.align === "right" ? "r" : undefined}>
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {list.map((row) => {
            const k = rowKey(row);
            const clickable = !!onRowClick;
            return (
              <tr
                key={k}
                className={`${clickable ? "clickable" : ""} ${selectedKey === k ? "selected" : ""}`}
                tabIndex={clickable ? 0 : undefined}
                aria-label={clickable && rowLabel ? rowLabel(row) : undefined}
                aria-selected={selectedKey !== undefined ? selectedKey === k : undefined}
                onClick={clickable ? () => onRowClick(row) : undefined}
                onKeyDown={clickable ? (e) => onKey(e, row) : undefined}
              >
                {columns.map((c) => {
                  const cls = [c.align === "right" ? "r" : "", c.mono ? "mono" : "", c.truncate ? "cell-trunc" : "", c.className ?? ""].filter(Boolean).join(" ");
                  return (
                    <td key={c.key} className={cls || undefined}>
                      {c.render(row)}
                    </td>
                  );
                })}
              </tr>
            );
          })}
        </tbody>
      </table>
      {list.length === 0 && <EmptyState title={empty?.title ?? "Nothing to show"}>{empty?.hint}</EmptyState>}
    </div>
  );
}
