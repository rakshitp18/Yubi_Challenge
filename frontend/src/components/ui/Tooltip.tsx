import { useId, type ReactNode } from "react";

/**
 * Hover / focus tooltip. The trigger must be focusable (a button or link) for
 * keyboard users; the bubble is linked with aria-describedby.
 */
export function Tooltip({
  content,
  children,
  align = "center",
  below,
  mono,
}: {
  content: ReactNode;
  children: ReactNode;
  align?: "center" | "start" | "end";
  below?: boolean;
  mono?: boolean;
}) {
  const id = useId();
  return (
    <span className={`tt ${align !== "center" ? `align-${align}` : ""} ${below ? "below" : ""}`} aria-describedby={id}>
      {children}
      <span role="tooltip" id={id} className={`tt-bubble ${mono ? "mono" : ""}`}>
        {content}
      </span>
    </span>
  );
}
