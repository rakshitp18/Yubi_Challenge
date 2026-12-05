import { useId, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from "react";
import { IconSearch } from "./Icons";

export function Field({ label, hint, value, children }: { label: string; hint?: ReactNode; value?: ReactNode; children: ReactNode }) {
  return (
    <label className="field">
      <span className="field-label">
        <span>{label}</span>
        {value !== undefined && <span className="num ink-1">{value}</span>}
      </span>
      {children}
      {hint && <span className="field-hint">{hint}</span>}
    </label>
  );
}

export function Input({ mono, className, ...rest }: InputHTMLAttributes<HTMLInputElement> & { mono?: boolean }) {
  return <input className={`input ${mono ? "mono" : ""} ${className ?? ""}`} {...rest} />;
}

export function SearchInput({ value, onChange, placeholder, label, width }: { value: string; onChange: (v: string) => void; placeholder: string; label: string; width?: number }) {
  return (
    <span className="search" style={width ? { width } : undefined}>
      <IconSearch size={13} />
      <input
        className="input"
        type="search"
        value={value}
        placeholder={placeholder}
        aria-label={label}
        onChange={(e) => onChange(e.target.value)}
      />
    </span>
  );
}

export function Select({ options, className, ...rest }: SelectHTMLAttributes<HTMLSelectElement> & { options: { value: string; label: string }[] }) {
  return (
    <select className={`select ${className ?? ""}`} {...rest}>
      {options.map((o) => (
        <option key={o.value} value={o.value}>
          {o.label}
        </option>
      ))}
    </select>
  );
}

export function Textarea({ mono, className, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement> & { mono?: boolean }) {
  return <textarea className={`textarea ${mono ? "mono" : ""} ${className ?? ""}`} {...rest} />;
}

export function Toggle({ checked, onChange, label, disabled, title }: { checked: boolean; onChange: (v: boolean) => void; label: ReactNode; disabled?: boolean; title?: string }) {
  return (
    <label className={`toggle ${disabled ? "is-disabled" : ""}`} title={title}>
      <input type="checkbox" role="switch" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span className="toggle-track" aria-hidden="true" />
      <span>{label}</span>
    </label>
  );
}

export function Slider({
  label,
  value,
  min,
  max,
  step,
  onChange,
  format,
  hint,
  disabled,
}: {
  label: string;
  value: number;
  min: number;
  max: number;
  step: number;
  onChange: (v: number) => void;
  format?: (v: number) => string;
  hint?: ReactNode;
  disabled?: boolean;
}) {
  const id = useId();
  const shown = format ? format(value) : String(value);
  return (
    <div className="field">
      <span className="field-label">
        <label htmlFor={id}>{label}</label>
      </span>
      <div className="slider">
        <input
          id={id}
          type="range"
          min={min}
          max={max}
          step={step}
          value={value}
          disabled={disabled}
          aria-valuetext={shown}
          onChange={(e) => onChange(Number(e.target.value))}
        />
        <span className="slider-value">{shown}</span>
      </div>
      {hint && <span className="field-hint">{hint}</span>}
    </div>
  );
}
