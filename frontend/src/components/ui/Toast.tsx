import { dismissToast, useToasts } from "../../lib/toast";
import { IconClose } from "./Icons";

export function ToastViewport() {
  const list = useToasts();
  return (
    <div className="toasts" aria-live="polite" aria-relevant="additions">
      {list.map((t) => (
        <div key={t.id} className={`toast ${t.kind === "error" ? "err" : ""}`} role={t.kind === "error" ? "alert" : "status"}>
          <div className="grow">
            {t.kind === "error" && <div className="toast-kind">Error</div>}
            <div className="break">{t.text}</div>
          </div>
          <button type="button" className="btn ghost sm icon" aria-label="Dismiss" onClick={() => dismissToast(t.id)}>
            <IconClose size={12} />
          </button>
        </div>
      ))}
    </div>
  );
}
