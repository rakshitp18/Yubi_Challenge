import { useState } from "react";
import { api, reportError, useApi } from "../api/client";
import { ACTIONS, type ActionName, type Overview as OverviewData, type RecentRow, type TrafficStatus } from "../api/types";
import { BarList, LatencyChart, Legend, STATUS_COLOR, VerdictBars } from "../components/charts";
import {
  Button,
  Callout,
  Card,
  DataTable,
  EmptyState,
  ErrorState,
  KpiRow,
  KpiTile,
  SegmentedControl,
  Select,
  Field,
  SkeletonRows,
  Slider,
  VerdictBadge,
  type Column,
} from "../components/ui";
import { fmtClock, fmtDuration, fmtInt, fmtPct, fmtUs, human } from "../lib/format";
import { CATEGORY_HELP, TIER_LABEL } from "../lib/labels";
import { toast } from "../lib/toast";

export function Overview({
  data,
  stale,
  updatedAt,
  openCall,
}: {
  data: OverviewData | null;
  stale: boolean;
  updatedAt: number | null;
  openCall: (id: string) => void;
}) {
  const policy = useApi(() => api.policy(), []);

  if (!data) {
    if (stale) return <ErrorState title="Cannot reach the auditor API" detail="No overview has been received. Retrying every 2 s." />;
    return (
      <>
        <KpiRow cols={6}>
          {["Calls audited", "Halted", "Audit latency p50", "Queue", "Agents quarantined", "Ledger"].map((l) => (
            <KpiTile key={l} label={l} value="" loading />
          ))}
        </KpiRow>
        <div className="grid12">
          <div className="c-8">
            <Card title="Verdicts per second">
              <SkeletonRows rows={5} />
            </Card>
          </div>
          <div className="c-4">
            <Card title="Synthetic traffic">
              <SkeletonRows rows={5} />
            </Card>
          </div>
        </div>
      </>
    );
  }

  const m = data.metrics;
  const halts = m.actions.HALT ?? 0;
  const lastMinute = ACTIONS.reduce<Record<ActionName, number>>(
    (acc, a) => ({ ...acc, [a]: data.series.reduce((s, p) => s + p[a], 0) }),
    { PASS: 0, FLAG: 0, ESCALATE: 0, HALT: 0 },
  );
  const lastMinTotal = ACTIONS.reduce((s, a) => s + lastMinute[a], 0);
  const cats = Object.entries(m.categories).sort((a, b) => b[1] - a[1]);
  const tiers = Object.entries(m.tiers).sort((a, b) => b[1] - a[1]);
  const mlHalt = policy.data?.compiled_summary.enforcement.ml_halt_confidence;

  return (
    <>
      {stale && (
        <Callout tone="error" mark="!">
          <b>API unreachable.</b> The figures below are frozen at {fmtClock(updatedAt)} and are not live. The console retries every 2 s.
        </Callout>
      )}

      <KpiRow cols={6} label="Live totals">
        <KpiTile label="Calls audited" value={fmtInt(m.calls)} sub={`${fmtInt(lastMinTotal)} in the last 60 s · up ${fmtDuration(m.uptime_s)}`} stale={stale} />
        <KpiTile
          label="Halted"
          value={fmtInt(halts)}
          unit={m.calls ? fmtPct(halts / m.calls) : undefined}
          sub={`${fmtInt(m.actions.ESCALATE ?? 0)} escalated · ${fmtInt(m.actions.FLAG ?? 0)} flagged`}
          stale={stale}
        />
        <KpiTile label="Audit latency p50" value={fmtUs(m.latency_us.p50)} sub={`p99 ${fmtUs(m.latency_us.p99)} per call`} stale={stale} />
        <KpiTile
          label="Queue"
          value={fmtInt(m.queue.depth)}
          unit={`/ ${fmtInt(m.queue.capacity)}`}
          sub={`peak ${fmtInt(m.queue.max_depth)} · ${fmtInt(m.queue.completed)} done`}
          stale={stale}
        />
        <KpiTile
          label="Agents quarantined"
          value={fmtInt(data.breakers_summary.open)}
          unit={`/ ${fmtInt(data.breakers_summary.total_agents)}`}
          sub={`k = ${data.breaker_config.threshold} criticals in ${data.breaker_config.window}`}
          stale={stale}
        />
        <KpiTile
          label="Ledger"
          value={fmtInt(data.ledger_summary.length)}
          unit="entries"
          sub={
            data.ledger_summary.ok
              ? `chain verified${m.failures ? ` · ${m.failures} engine failures` : ""}`
              : `■ broken at #${data.ledger_summary.first_bad_seq}`
          }
          stale={stale}
        />
      </KpiRow>

      <div className="grid12 stretch">
        <div className="c-8">
          <Card title="Verdicts per second" sub="last 60 s, stacked by verdict" className="h-full">
            {lastMinTotal === 0 ? (
              <EmptyState title="No traffic in the last minute">Start the synthetic stream or run a batch to see verdicts arrive.</EmptyState>
            ) : (
              <div className="stack g-3">
                <VerdictBars series={data.series} height={252} />
                <Legend
                  label="Verdicts in the last 60 s"
                  items={[...ACTIONS].reverse().map((a) => ({
                    key: a,
                    label: a,
                    color: STATUS_COLOR[a],
                    value: fmtInt(lastMinute[a]),
                    pct: fmtPct(lastMinute[a] / lastMinTotal),
                  }))}
                />
              </div>
            )}
          </Card>
        </div>
        <div className="c-4">
          <TrafficPanel status={data.traffic} disabled={stale} />
        </div>
      </div>

      <div className="grid12 stretch">
        <div className="c-4">
          <Card title="Audit latency" sub="per call, each second" className="h-full">
            {lastMinTotal === 0 ? <EmptyState title="No calls in the last minute" /> : <LatencyChart series={data.series} />}
          </Card>
        </div>
        <div className="c-4">
          <Card title="Violations by category" sub={`${fmtInt(cats.reduce((s, c) => s + c[1], 0))} since start`} className="h-full">
            {cats.length === 0 ? (
              <EmptyState title="Nothing caught yet" />
            ) : (
              <BarList label="Violations by category" rows={cats.slice(0, 8).map(([k, v]) => ({ key: k, label: human(k), value: v, hint: CATEGORY_HELP[k] }))} />
            )}
          </Card>
        </div>
        <div className="c-4">
          <Card title="Which layer caught it" sub="violations by detector" className="h-full">
            {tiers.length === 0 ? (
              <EmptyState title="Nothing caught yet" />
            ) : (
              <div className="stack g-3">
                <BarList label="Violations by detector layer" rows={tiers.map(([k, v]) => ({ key: k, label: TIER_LABEL[k] ?? k, value: v }))} />
                <p className="t-12 ink-3">
                  Deterministic rules decide first. A classifier-only critical escalates to a human instead of hanging up
                  {mlHalt !== undefined ? <> unless p ≥ <span className="mono">{mlHalt}</span></> : null}.
                </p>
              </div>
            )}
          </Card>
        </div>
      </div>

      <Card title="Latest verdicts" sub="click or press Enter on a row for the full trace" flush>
        <RecentTable rows={data.recent.slice(0, 12)} openCall={openCall} />
      </Card>
    </>
  );
}

export function RecentTable({
  rows,
  openCall,
  loading,
  error,
  maxHeight,
  emptyHint,
}: {
  rows: RecentRow[] | null;
  openCall: (id: string) => void;
  loading?: boolean;
  error?: string | null;
  maxHeight?: number | string;
  emptyHint?: string;
}) {
  const cols: Column<RecentRow>[] = [
    { key: "call", header: "Call", render: (r) => r.call_id, mono: true, truncate: true, width: "24%" },
    { key: "agent", header: "Agent", render: (r) => r.agent_id, mono: true, truncate: true, width: "17%" },
    { key: "verdict", header: "Verdict", render: (r) => <VerdictBadge action={r.action} />, width: 124 },
    {
      key: "findings",
      header: "Findings",
      render: (r) => (r.categories.length ? r.categories.map(human).join(", ") : <span className="ink-3">—</span>),
      truncate: true,
    },
    { key: "lat", header: "Latency", render: (r) => fmtUs(r.latency_us), align: "right", width: 96 },
    { key: "seq", header: "Ledger #", render: (r) => <span className="ink-3">{r.ledger_seq}</span>, align: "right", width: 92 },
  ];
  return (
    <DataTable
      caption="Audited calls"
      rows={rows}
      columns={cols}
      rowKey={(r) => r.call_id}
      rowLabel={(r) => `Open call ${r.call_id}, verdict ${r.action}`}
      onRowClick={(r) => openCall(r.call_id)}
      loading={loading}
      error={error}
      maxHeight={maxHeight}
      minWidth={700}
      empty={{ title: "No calls audited yet", hint: emptyHint ?? "Start the synthetic stream on the Overview, or stream a call on Live call." }}
    />
  );
}

function TrafficPanel({ status, disabled }: { status: TrafficStatus; disabled: boolean }) {
  const [mode, setMode] = useState<"stream" | "batch">("stream");
  const [rate, setRate] = useState(20);
  // Stream input default mirrors the replay (3 % violating on healthy builds), so
  // only rogue builds trip breakers; batch defaults higher so detections are easy to browse.
  const [streamViolating, setStreamViolating] = useState(0.03);
  const [batchViolating, setBatchViolating] = useState(0.25);
  const [obf, setObf] = useState(0.35);
  const [rogue, setRogue] = useState(0.08);
  const [n, setN] = useState(500);
  const [family, setFamily] = useState("heldout");
  const [busy, setBusy] = useState(false);

  const start = async () => {
    setBusy(true);
    try {
      const s = await api.trafficStart({ rate_cps: rate, violation_rate: streamViolating, obfuscation_rate: obf, rogue_share: rogue });
      toast(`Streaming ${fmtInt(s.rate_cps)} calls/s`);
    } catch (e) {
      reportError(e, "Could not start the stream");
    } finally {
      setBusy(false);
    }
  };
  const stop = async () => {
    setBusy(true);
    try {
      await api.trafficStop();
      toast("Stream stopped");
    } catch (e) {
      reportError(e, "Could not stop the stream");
    } finally {
      setBusy(false);
    }
  };
  const batch = async () => {
    setBusy(true);
    try {
      const r = await api.simulate(n, batchViolating, family, obf);
      toast(`Audited ${fmtInt(r.audited)} calls in ${r.seconds}s — ${fmtInt(r.actions.HALT)} halted, ${fmtInt(r.actions.ESCALATE)} escalated`);
    } catch (e) {
      reportError(e, "Batch failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card
      title="Synthetic traffic"
      sub={status.running ? `running · ${fmtInt(status.generated)} sent` : "idle"}
      className="h-full"
      actions={
        <SegmentedControl
          label="Traffic mode"
          value={mode}
          onChange={setMode}
          options={[
            { value: "stream", label: "Stream" },
            { value: "batch", label: "Batch" },
          ]}
        />
      }
    >
      {mode === "stream" ? (
        <div className="stack g-4">
          <Slider label="Rate" value={rate} min={1} max={200} step={1} onChange={setRate} format={(v) => `${v}/s`} disabled={status.running} />
          <Slider label="Violating calls, healthy builds" value={streamViolating} min={0} max={0.5} step={0.01} onChange={setStreamViolating} format={(v) => fmtPct(v, 0)} disabled={status.running} />
          <Slider label="Obfuscated violations" value={obf} min={0} max={1} step={0.05} onChange={setObf} format={(v) => fmtPct(v, 0)} disabled={status.running} />
          <Slider label="Rogue builds" value={rogue} min={0} max={0.5} step={0.01} onChange={setRogue} format={(v) => fmtPct(v, 0)} hint="Rogue builds violate far more often than healthy ones, so only they should trip a breaker." disabled={status.running} />
          <div className="row between">
            {status.running ? (
              <Button variant="danger" onClick={stop} loading={busy} disabled={disabled}>
                Stop stream
              </Button>
            ) : (
              <Button variant="primary" onClick={start} loading={busy} disabled={disabled}>
                Start stream
              </Button>
            )}
          </div>
        </div>
      ) : (
        <div className="stack g-4">
          <Slider label="Calls" value={n} min={50} max={5000} step={50} onChange={setN} format={fmtInt} />
          <Slider label="Calls with a violation" value={batchViolating} min={0} max={1} step={0.05} onChange={setBatchViolating} format={(v) => fmtPct(v, 0)} />
          <Slider label="Obfuscated violations" value={obf} min={0} max={1} step={0.05} onChange={setObf} format={(v) => fmtPct(v, 0)} />
          <Field label="Phrasings">
            <Select
              value={family}
              onChange={(e) => setFamily(e.target.value)}
              options={[
                { value: "heldout", label: "Held out — never seen in training" },
                { value: "train", label: "Training phrasings" },
                { value: "all", label: "All phrasings" },
              ]}
            />
          </Field>
          <Button variant="primary" onClick={batch} loading={busy} disabled={disabled}>
            Audit {fmtInt(n)} calls
          </Button>
        </div>
      )}
    </Card>
  );
}
