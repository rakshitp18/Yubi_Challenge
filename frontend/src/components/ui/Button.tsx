import type { ButtonHTMLAttributes, ReactNode } from "react";

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: "md" | "sm";
  loading?: boolean;
  icon?: ReactNode;
  /** Icon-only button: children are ignored, `label` becomes aria-label. */
  iconOnly?: boolean;
  label?: string;
}

export function Button({
  variant = "secondary",
  size = "md",
  loading = false,
  icon,
  iconOnly = false,
  label,
  className,
  children,
  disabled,
  type = "button",
  ...rest
}: ButtonProps) {
  const cls = [
    "btn",
    variant !== "secondary" ? variant : "",
    size === "sm" ? "sm" : "",
    iconOnly ? "icon" : "",
    className ?? "",
  ]
    .filter(Boolean)
    .join(" ");
  return (
    <button
      {...rest}
      type={type}
      className={cls}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      aria-label={iconOnly ? label : rest["aria-label"]}
      title={iconOnly ? label : rest.title}
    >
      {loading ? <span className="spinner" aria-hidden="true" /> : icon}
      {!iconOnly && children}
    </button>
  );
}

/** Inline text button styled as a link (for in-sentence actions). */
export function LinkButton({ children, className, ...rest }: ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button type="button" className={`link-btn ${className ?? ""}`} {...rest}>
      {children}
    </button>
  );
}
