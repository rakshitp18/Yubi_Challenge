import { useState } from "react";
import { toast } from "../../lib/toast";
import { IconCheck, IconCopy } from "./Icons";
import { Tooltip } from "./Tooltip";

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // Clipboard API needs a secure context; fall back to a hidden textarea.
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  }
}

/**
 * A long id or hash: truncated mono text, full value on hover/focus, and a copy
 * button. `chars` limits the visible prefix; omit it to let CSS ellipsis decide.
 */
export function HashText({
  value,
  chars,
  label = "value",
  copy = true,
  align = "end",
}: {
  value: string | null | undefined;
  chars?: number;
  label?: string;
  copy?: boolean;
  align?: "start" | "center" | "end";
}) {
  const [done, setDone] = useState(false);
  if (!value) return <span className="hash-v ink-3">—</span>;
  const shown = chars && value.length > chars ? `${value.slice(0, chars)}…` : value;
  return (
    <span className="hash">
      <Tooltip content={value} mono align={align}>
        <span className="hash-v" tabIndex={copy ? -1 : 0} aria-label={`${label} ${value}`}>
          {shown}
        </span>
      </Tooltip>
      {copy && (
        <button
          type="button"
          className="hash-copy"
          aria-label={`Copy ${label}`}
          title={`Copy ${label}`}
          onClick={async (e) => {
            e.stopPropagation();
            const ok = await copyText(value);
            if (ok) {
              setDone(true);
              window.setTimeout(() => setDone(false), 1200);
            } else toast("Copy failed — select the text manually", "error");
          }}
        >
          {done ? <IconCheck size={12} /> : <IconCopy size={12} />}
        </button>
      )}
    </span>
  );
}
