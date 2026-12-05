import { useMemo, useState } from "react";
import { api, reportError, useApi } from "../api/client";
import type { AgentRow } from "../api/types";
import {
  BreakerStateTag,
  Button,
  Card,
  DataTable,
  Field,
  Input,
  KpiRow,
  KpiTile,
  SegmentedControl,
  StaleNote,
  VerdictBadge,
  type Column,
} from "../components/ui";
import { fmtInt, fmtPct, human } from "../lib/format";
import { toast } from "../lib/toast";

const ORDER = { OPEN: 0, HALF_OPEN: 1, CLOSED: 2 } as const;

export function Agents() {
  const fleet = useApi(() => api.breakers(), [], 3000);
  const policy = useApi(() => api.policy(), []);
  const bench = useApi(() => api.benchmark(), []);
  const [filter, setFilter] = useState<"risk" | "all">("risk");
  const [agent, setAgent] = useState("agent-rogue-01");
  const [count, setCount] = useState(20);
  const [busy, setBusy] = useState<"trip" | "heal" | null>(null);

  const cfg = fleet.data?.config;
  const s = fleet.data?.summary;
  const k = cfg?.threshold;

  const rows = useMemo(() => {
    const a = [...(fleet.data?.agents ?? [])].sort(
      (x, y) => ORDER[x.state] - ORDER[y.state] || y.window_criticals - x.window_criticals || y.calls - x.calls,
    );
    return filter === "risk" ? a.filter((r) => r.state !== "CLOSED" || r.window_criticals > 0 || r.ever_tripped) : a;
  }, [fleet.data, filter]);

  const drill = async (mode: "trip" | "heal") => {
    setBusy(mode);
    try {
      const r = await api.drill(agent, mode, count);
      fleet.setData(r.fleet);
      const st = r.fleet.agents.find((a) => a.agent_id === agent)?.state;
      toast(`${fmtInt(r.audited)} ${mode === "trip" ? "violating" : "clean"} calls from ${agent} audited — breaker ${st === "HALF_OPEN" ? "PROBATION" : (st ?? "unknown")}`);
    } catch (e) {
      reportError(e, "Drill failed");
    } finally {
      setBusy(null);
    }
  };

  const cols: Column<AgentRow>[] = [
    { key: "agent", header: "Agent build", render: (r) => r.agent_id, mono: true, truncate: true, width: "22%" },
    { key: "state", header: "Breaker", render: (r) => <BreakerStateTag state={r.state} />, width: 112 },
    {
      key: "crit",
      header: "Criticals in window",
      width: "22%",
      render: (r) => {
        const pct = k ? Math.min(1, r.window_criticals / k) : 0;
        return (
          <div className={`meter b-${r.state}`}>
            <div className="meter-track" aria-hidden="true">
              <div className="meter-fill" style={{ width: `${pct * 100}%` }} />
            </div>
            <span className="num t-12 right">
              {r.window_criticals}/{k ?? "—"}
            </span>
          </div>
        );
      },
    },
    { key: "calls", header: "Calls", render: (r) => fmtInt(r.calls), align: "right", width: 64 },
    { key: "halt", header: "Halted", render: (r) => fmtInt(r.halt), align: "right", width: 64 },
    {
      key: "last",
      header: "Last verdict",
      render: (r) => (
        <span title={r.last_categories.map(human).join(", ") || undefined}>
          {r.last_action ? <VerdictBadge action={r.last_action} /> : <span className="ink-3">—</span>}
        </span>
      ),
      width: 116,
    },
  ];

  const enf = policy.data?.compiled_summary.enforcement;
  const replay = bench.data?.report?.day_replay.breaker;

  return (
    <>
      <KpiRow cols={5} label="Breaker fleet">
        <KpiTile label="Agent builds seen" value={fmtInt(s?.total_agents)} loading={!s && fleet.loading} />
        <KpiTile label="Quarantined" value={fmtInt(s?.open)} sub="every call forced to HALT" loading={!s && fleet.loading} />
        <KpiTile label="On probation" value={fmtInt(s?.half_open)} sub={cfg ? `${cfg.probes} clean calls to close` : undefined} loading={!s && fleet.loading} />
        <KpiTile label="Ever tripped" value={fmtInt(s?.ever_tripped)} sub={s ? `${fmtInt(s.trips)} trips in total` : undefined} loading={!s && fleet.loading} />
        <KpiTile label="Trip threshold" value={k !== undefined ? `k = ${k}` : "—"} kind="text" sub={cfg ? `criticals in ${cfg.window} calls` : undefined} loading={!s && fleet.loading} />
      </KpiRow>

      {fleet.data && <StaleNote error={fleet.error} updatedAt={fleet.updatedAt} />}

      <div className="grid12">
        <div className="c-8">
          <Card
            title="Fleet"
            sub={fleet.data ? `${rows.length} of ${fleet.data.agents.length} builds · click a row to drill it` : undefined}
            flush
            actions={
              <SegmentedControl
                label="Agent filter"
                value={filter}
                onChange={setFilter}
                options={[
                  { value: "risk", label: "At risk" },
                  { value: "all", label: "All" },
                ]}
              />
            }
          >
            <DataTable
              caption="Agent builds and breaker state"
              rows={fleet.data ? rows : null}
              columns={cols}
              rowKey={(r) => r.agent_id}
              rowLabel={(r) => `Use ${r.agent_id} in the drill`}
              onRowClick={(r) => setAgent(r.agent_id)}
              selectedKey={agent}
              loading={fleet.loading}
              error={fleet.error}
              onRetry={() => void fleet.reload()}
              maxHeight="calc(100vh - 300px)"
              minWidth={640}
              empty={{
                title: filter === "risk" ? "No build is at risk" : "No agent has made a call yet",
                hint: filter === "risk" ? "Every build is closed with zero criticals in its window. Run the drill to watch a breaker trip." : "Start traffic on the Overview.",
              }}
            />
          </Card>
        </div>

        <div className="c-4 stack g-gap">
          <Card title="Breaker drill" sub="sends real calls through the pipeline">
            <div className="stack g-3">
              <Field label="Agent build">
                <Input mono value={agent} onChange={(e) => setAgent(e.target.value.replace(/[^A-Za-z0-9_\-:.]/g, ""))} />
              </Field>
              <Field label="Calls to send" hint="1–600 per drill">
                <Input mono type="number" min={1} max={600} value={count} onChange={(e) => setCount(Math.max(1, Math.min(600, Number(e.target.value) || 1)))} />
              </Field>
              <div className="row wrap">
                <Button variant="danger" disabled={!agent || busy !== null} loading={busy === "trip"} onClick={() => drill("trip")}>
                  Send violating calls
                </Button>
                <Button disabled={!agent || busy !== null} loading={busy === "heal"} onClick={() => drill("heal")}>
                  Send clean calls
                </Button>
              </div>
              {cfg && (
                <p className="t-12 ink-3">
                  Opens at {cfg.threshold} criticals in {cfg.window} calls. After {fmtInt(cfg.cooldown)} calls it moves to probation; {cfg.probes} clean calls close it, and
                  one critical re-opens it.
                </p>
              )}
            </div>
          </Card>

          <Card title={k !== undefined ? `Why k = ${k}` : "Trip threshold"}>
            {enf ? (
              <div className="stack g-2 t-13">
                <p>
                  A healthy build produces a critical on about <span className="mono">{fmtPct(enf.breaker_baseline_critical_rate, 0)}</span> of calls. Over a{" "}
                  <span className="mono">{enf.breaker_window_calls}</span>-call window the count is Binomial({enf.breaker_window_calls},{" "}
                  {enf.breaker_baseline_critical_rate}). The breaker opens at the smallest k where a healthy build reaches k with probability ≤{" "}
                  <span className="mono">{enf.breaker_false_trip_alpha}</span>
                  {policy.data ? (
                    <>
                      {" "}
                      — that is <span className="mono">k = {policy.data.derived_breaker_threshold}</span>
                    </>
                  ) : null}
                  .
                </p>
                {replay && (
                  <p className="t-12 ink-3">
                    On the last benchmark replay: {replay.rogue_quarantined} of {replay.rogue_agents} rogue builds quarantined, {replay.healthy_quarantined} of{" "}
                    {replay.agents - replay.rogue_agents} healthy builds quarantined.
                  </p>
                )}
              </div>
            ) : policy.error ? (
              <p className="t-12 ink-3">Policy unavailable: {policy.error}</p>
            ) : (
              <p className="t-12 ink-3">Loading policy…</p>
            )}
          </Card>
        </div>
      </div>
    </>
  );
}
