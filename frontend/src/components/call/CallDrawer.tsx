import { useEffect, useState } from "react";
import { api, ApiError } from "../../api/client";
import type { VerdictDetail } from "../../api/types";
import { fmtUs, productName } from "../../lib/format";
import { Callout, Card, Drawer, EmptyState, ErrorState, HashText, MilestoneStrip, SkeletonRows, VerdictBadge } from "../ui";
import { FindingList } from "./Findings";
import { Transcript } from "./Transcript";

/**
 * Ground-truth note for simulator calls: expected ⊆ detected ⊆ expected ∪
 * co-implied extras. This is the benchmark scorer's rule applied to labels the
 * simulator attached to the call; it does not judge the call itself.
 */
function matchesGroundTruth(expected: string[], detected: string[], allowed: string[]) {
  const ok = new Set([...expected, ...allowed, "AGENT_QUARANTINED"]);
  return expected.every((x) => detected.includes(x)) && detected.every((x) => ok.has(x));
}

export function CallDrawer({ callId, onClose }: { callId: string; onClose: () => void }) {
  const [d, setD] = useState<VerdictDetail | null>(null);
  const [err, setErr] = useState<{ status: number; msg: string } | null>(null);
  const [focus, setFocus] = useState<{ idx: number; n: number } | null>(null);

  useEffect(() => {
    setD(null);
    setErr(null);
    api.verdict(callId).then(setD, (e: unknown) =>
      setErr({ status: e instanceof ApiError ? e.status : 0, msg: e instanceof Error ? e.message : String(e) }),
    );
  }, [callId]);

  const v = d?.verdict;
  const f = d?.forensics;
  const meta = f?.call_metadata;
  const turns = f
    ? f.turns.map((t) => ({ idx: t.idx, speaker: t.speaker, text: t.text_redacted, f: t }))
    : (d?.utterances ?? []).map((u) => ({ idx: u.idx, speaker: u.speaker, text: u.text }));
  const detected = v ? Array.from(new Set(v.violations.map((x) => x.category))).sort() : [];
  const jump = (idx: number) => setFocus((cur) => ({ idx, n: (cur?.n ?? 0) + 1 }));

  const header = (
    <div className="stack g-1">
      <span className="micro">Call verdict</span>
      <div className="row g-3">
        <span className="mono t-16 w-500 trunc">{callId}</span>
        {v && <VerdictBadge action={v.action} size="lg" />}
      </div>
      {v && (
        <span className="t-12 ink-2">
          agent <span className="mono">{v.agent_id}</span>
          {meta?.product && <> · {productName(meta.product)}</>}
          {meta?.call_type && <> · {meta.call_type}</>} · {v.utterances_audited} turns · {fmtUs(v.latency_us)}
        </span>
      )}
    </div>
  );

  return (
    <Drawer label={`Call ${callId}`} header={header} onClose={onClose}>
      {err &&
        (err.status === 404 ? (
          <EmptyState title="Verdict no longer retained">
            Only the most recent verdicts are kept in memory. The ledger still holds this call's redacted entry. ({err.msg})
          </EmptyState>
        ) : (
          <ErrorState title="Could not load this call" detail={err.msg} />
        ))}
      {!d && !err && <SkeletonRows rows={8} label="Loading call" />}
      {v && (
        <>
          {meta?.expected_labels && (
            <Callout
              tone={matchesGroundTruth(meta.expected_labels, detected, meta.allowed_extra ?? []) ? "good" : "bad"}
              mark={matchesGroundTruth(meta.expected_labels, detected, meta.allowed_extra ?? []) ? "✓" : "✕"}
            >
              <b>Simulator ground truth.</b> Scenario <span className="mono">{String(meta.simulator_scenario)}</span>
              {meta.obfuscated ? " (obfuscated)" : ""}. Expected{" "}
              <span className="mono">{meta.expected_labels.length ? meta.expected_labels.join(", ") : "clean"}</span>; detected{" "}
              <span className="mono">{detected.length ? detected.join(", ") : "clean"}</span>.
            </Callout>
          )}

          <Card title="Findings" sub={`${v.violations.length} finding${v.violations.length === 1 ? "" : "s"}`} flush>
            <FindingList items={v.violations} onJump={jump} />
          </Card>

          {f && <MilestoneStrip reached={f.fsm_final_milestones} trace={f.fsm_trace} />}

          <Card title="Transcript" sub="redacted · click a turn for detector detail" flush>
            <Transcript turns={turns} violations={v.violations} haltedAt={v.halted_at_idx} focus={focus} />
          </Card>

          <Card title="Audit record">
            <dl className="kv">
              <dt>Ledger sequence</dt>
              <dd className="mono">{v.ledger_seq !== null ? `#${v.ledger_seq}` : "—"}</dd>
              <dt>Entry hash</dt>
              <dd>
                <HashText value={v.ledger_hash} label="entry hash" />
              </dd>
              <dt>Transcript SHA-256</dt>
              <dd>
                <HashText value={meta?.transcript_sha256} label="transcript SHA-256" />
              </dd>
              <dt>Policy</dt>
              <dd className="mono t-12">{v.policy_version}</dd>
              <dt>Started</dt>
              <dd className="mono t-12">{meta?.started_at ? String(meta.started_at).replace("T", " ").slice(0, 19) : "—"}</dd>
            </dl>
            <p className="t-12 ink-3 mt-3">
              The ledger holds the transcript's digest and redacted evidence only, never the transcript.
            </p>
          </Card>
        </>
      )}
    </Drawer>
  );
}
