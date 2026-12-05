// The single network layer of the console: fetch, server-sent events, the
// polling fallback, and error → toast. Pages never call fetch() directly.

import { useCallback, useEffect, useRef, useState } from "react";
import { toast } from "../lib/toast";
import {
  ACTIONS,
  SEVERITIES,
  type ActionName,
  type BenchmarkStatus,
  type Checkpoint,
  type DrillResult,
  type Fleet,
  type InspectResult,
  type LedgerPage,
  type LedgerVerify,
  type MerkleProof,
  type Overview,
  type PolicyInfo,
  type PolicyPublish,
  type PolicyReset,
  type PolicyValidation,
  type Preset,
  type RecentRow,
  type SessionOpened,
  type SessionState,
  type SeverityName,
  type SimulateResult,
  type StreamDecision,
  type TamperResult,
  type TrafficStatus,
  type Transcript,
  type Utterance,
  type Verdict,
  type VerdictDetail,
} from "./types";

export const SSE_PATH = "/v1/stream/events";
export const POLL_MS = 2000;
/** The server pushes every 0.75 s; this long without data means the link is down. */
const STALE_AFTER_MS = 4000;

// ------------------------------------------------------------- wire → names
// Display conversions only: the enum value is the server's, the console just
// names it.

export function actionName(a: number | string | null | undefined): ActionName {
  if (typeof a === "number") return ACTIONS[a] ?? "PASS";
  const s = String(a ?? "PASS").toUpperCase();
  return (ACTIONS as readonly string[]).includes(s) ? (s as ActionName) : "PASS";
}

export function severityName(s: number | string | null | undefined): SeverityName | null {
  if (s === null || s === undefined) return null;
  if (typeof s === "number") return SEVERITIES[s] ?? null;
  const u = s.toUpperCase();
  return (SEVERITIES as readonly string[]).includes(u) ? (u as SeverityName) : null;
}

// ------------------------------------------------------------- requests

export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
    this.name = "ApiError";
  }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers: body === undefined ? undefined : { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "The auditor API is unreachable");
  }
  if (!res.ok) {
    let msg = res.statusText || `HTTP ${res.status}`;
    try {
      const j: unknown = await res.json();
      if (j && typeof j === "object" && "detail" in j) {
        const d = (j as { detail: unknown }).detail;
        msg = typeof d === "string" ? d : JSON.stringify(d);
      }
    } catch {
      /* non-JSON error body: keep the status text */
    }
    throw new ApiError(res.status, msg);
  }
  return (await res.json()) as T;
}

const get = <T>(p: string) => request<T>("GET", p);
const post = <T>(p: string, b: unknown = {}) => request<T>("POST", p, b);
const q = encodeURIComponent;

export const api = {
  overview: () => get<Overview>("/v1/overview"),
  recent: (limit: number, action = "", search = "") =>
    get<RecentRow[]>(`/v1/verdicts/recent?limit=${limit}&action=${q(action)}&q=${q(search)}`),
  verdict: (id: string) => get<VerdictDetail>(`/v1/verdicts/${q(id)}`),
  inspect: (text: string, speaker: string, product: string, call_type: string) =>
    post<InspectResult>("/v1/inspect/utterance", { text, speaker, product, call_type }),
  presets: () => get<Preset[]>("/v1/presets"),
  openSession: (meta: Omit<Transcript, "utterances">, strict_halt: boolean) =>
    post<SessionOpened>("/v1/sessions", { ...meta, strict_halt }),
  feed: (id: string, u: Utterance) => post<StreamDecision>(`/v1/sessions/${q(id)}/utterances`, u),
  session: (id: string) => get<SessionState>(`/v1/sessions/${q(id)}`),
  closeSession: (id: string) => post<Verdict>(`/v1/sessions/${q(id)}/close`),
  dropSession: (id: string) => request<unknown>("DELETE", `/v1/sessions/${q(id)}`),
  breakers: () => get<Fleet>("/v1/breakers"),
  drill: (agent_id: string, mode: "trip" | "heal", count: number) =>
    post<DrillResult>("/v1/breakers/drill", { agent_id, mode, count }),
  ledger: (limit: number, offset: number, action = "", search = "") =>
    get<LedgerPage>(`/v1/ledger/entries?limit=${limit}&offset=${offset}&action=${q(action)}&q=${q(search)}`),
  ledgerVerify: () => get<LedgerVerify>("/v1/ledger/verify"),
  proof: (seq: number) => get<MerkleProof>(`/v1/ledger/proof/${seq}`),
  tamper: (seq?: number) => post<TamperResult>("/v1/ledger/tamper-drill", seq === undefined ? {} : { seq }),
  checkpoint: () => post<Checkpoint>("/v1/ledger/checkpoint"),
  policy: () => get<PolicyInfo>("/v1/policy"),
  validatePolicy: (yaml_text: string) => post<PolicyValidation>("/v1/policy/validate", { yaml_text }),
  publishPolicy: (yaml_text: string) => post<PolicyPublish>("/v1/policy/publish", { yaml_text }),
  resetPolicy: () => post<PolicyReset>("/v1/policy/reset"),
  simulate: (n: number, violation_rate: number, family: string, obfuscation_rate: number) =>
    post<SimulateResult>(
      `/v1/simulate?n=${n}&violation_rate=${violation_rate}&family=${q(family)}&obfuscation_rate=${obfuscation_rate}`,
    ),
  trafficStart: (cfg: Pick<TrafficStatus, "rate_cps" | "violation_rate" | "obfuscation_rate" | "rogue_share">) =>
    post<TrafficStatus>("/v1/traffic/start", cfg),
  trafficStop: () => post<TrafficStatus>("/v1/traffic/stop"),
  benchmark: () => get<BenchmarkStatus>("/v1/benchmark/report"),
  runBenchmark: (calls: number, eval_calls: number, burst_calls: number) =>
    post<BenchmarkStatus>("/v1/benchmark/run", { calls, eval_calls, burst_calls }),
};

/** Show a failed request as a red toast carrying the server's own detail. */
export function reportError(e: unknown, prefix?: string): void {
  const msg = e instanceof Error ? e.message : String(e);
  const status = e instanceof ApiError && e.status ? ` (${e.status})` : "";
  toast(prefix ? `${prefix}: ${msg}${status}` : `${msg}${status}`, "error");
}

// ------------------------------------------------------------- live overview

export type Conn = "connecting" | "live" | "polling" | "offline";

/**
 * Live overview over SSE (pushed every 0.75 s) with a 2 s polling fallback.
 * `conn` is "offline" whenever no snapshot has arrived recently, so callers can
 * mark the last values as frozen instead of presenting them as live.
 */
export function useOverviewStream() {
  const [data, setData] = useState<Overview | null>(null);
  const [conn, setConn] = useState<Conn>("connecting");
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const lastAt = useRef(0);

  useEffect(() => {
    let es: EventSource | null = null;
    let poll: number | undefined;
    let closed = false;

    const accept = (o: Overview, via: Conn) => {
      if (closed) return;
      lastAt.current = Date.now();
      setData(o);
      setUpdatedAt(lastAt.current);
      setConn(via);
    };
    const pollOnce = () =>
      api.overview().then(
        (o) => accept(o, es && es.readyState === EventSource.OPEN ? "live" : "polling"),
        () => !closed && setConn("offline"),
      );
    const startPolling = () => {
      if (poll === undefined) poll = window.setInterval(pollOnce, POLL_MS);
    };
    const stopPolling = () => {
      if (poll !== undefined) window.clearInterval(poll);
      poll = undefined;
    };

    void pollOnce();
    if (typeof EventSource !== "undefined") {
      es = new EventSource(SSE_PATH);
      es.addEventListener("snapshot", (e) => {
        try {
          accept(JSON.parse((e as MessageEvent<string>).data) as Overview, "live");
          stopPolling();
        } catch {
          /* a malformed frame is ignored; the watchdog covers a dead stream */
        }
      });
      es.onerror = () => startPolling();
    } else {
      startPolling();
    }

    // Watchdog: SSE pushes every 0.75 s even when idle, so silence = no link.
    const watchdog = window.setInterval(() => {
      if (lastAt.current && Date.now() - lastAt.current > STALE_AFTER_MS) {
        setConn("offline");
        startPolling();
      }
    }, 1000);

    return () => {
      closed = true;
      es?.close();
      stopPolling();
      window.clearInterval(watchdog);
    };
  }, []);

  return { data, conn, updatedAt };
}

// ------------------------------------------------------------- generic fetch hook

export interface Resource<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  updatedAt: number | null;
  reload: () => Promise<T | null>;
  setData: (d: T) => void;
}

/** Fetch on mount and whenever deps change; optionally refresh on an interval. */
export function useApi<T>(fn: () => Promise<T>, deps: readonly unknown[], intervalMs?: number): Resource<T> {
  const [data, setDataState] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const gen = useRef(0);

  const reload = useCallback(() => {
    const my = ++gen.current;
    setLoading(true);
    return fnRef.current().then(
      (d) => {
        if (my === gen.current) {
          setDataState(d);
          setError(null);
          setUpdatedAt(Date.now());
          setLoading(false);
        }
        return d;
      },
      (e: unknown) => {
        if (my === gen.current) {
          setError(e instanceof Error ? e.message : String(e));
          setLoading(false);
        }
        return null;
      },
    );
  }, []);

  const setData = useCallback((d: T) => {
    setDataState(d);
    setUpdatedAt(Date.now());
  }, []);

  useEffect(() => {
    void reload();
    if (!intervalMs) return;
    const t = window.setInterval(() => void reload(), intervalMs);
    return () => window.clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  return { data, error, loading, updatedAt, reload, setData };
}
