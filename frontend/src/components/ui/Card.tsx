import type { ReactNode } from "react";

export interface CardProps {
  title?: ReactNode;
  sub?: ReactNode;
  actions?: ReactNode;
  footer?: ReactNode;
  children?: ReactNode;
  /** Body without padding (tables, lists that run edge to edge). */
  flush?: boolean;
  className?: string;
  /** id for aria-labelledby on the section. */
  id?: string;
}

export function Card({ title, sub, actions, footer, children, flush, className, id }: CardProps) {
  const headingId = id ? `${id}-h` : undefined;
  return (
    <section className={`card ${className ?? ""}`} aria-labelledby={title !== undefined ? headingId : undefined} id={id}>
      {title !== undefined && (
        <header className="card-h">
          <h2 id={headingId}>{title}</h2>
          {sub !== undefined && sub !== null && sub !== "" && <span className="sub">{sub}</span>}
          {actions && <div className="actions">{actions}</div>}
        </header>
      )}
      {children !== undefined && <div className={`card-b ${flush ? "flush" : ""}`}>{children}</div>}
      {footer && <footer className="card-f">{footer}</footer>}
    </section>
  );
}
