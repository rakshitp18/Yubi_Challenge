import { useEffect, useState } from "react";

export type ToastKind = "info" | "error";
export interface ToastMsg {
  id: number;
  text: string;
  kind: ToastKind;
}

type Listener = (list: ToastMsg[]) => void;

let items: ToastMsg[] = [];
let listeners: Listener[] = [];
let seq = 0;

const emit = () => listeners.forEach((l) => l(items));

export function dismissToast(id: number) {
  items = items.filter((t) => t.id !== id);
  emit();
}

/** Queue a toast. Errors stay longer and render in the error style. */
export function toast(text: string, kind: ToastKind = "info") {
  const m: ToastMsg = { id: ++seq, text, kind };
  items = [...items.slice(-3), m];
  emit();
  window.setTimeout(() => dismissToast(m.id), kind === "error" ? 7000 : 3800);
}

export function useToasts(): ToastMsg[] {
  const [list, setList] = useState<ToastMsg[]>(items);
  useEffect(() => {
    listeners.push(setList);
    return () => {
      listeners = listeners.filter((l) => l !== setList);
    };
  }, []);
  return list;
}
