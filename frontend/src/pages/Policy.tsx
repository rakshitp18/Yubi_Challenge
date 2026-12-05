import { useEffect, useRef, useState } from "react";
import { api, reportError, useApi } from "../api/client";
import type { PolicyInfo, PolicyValidation } from "../api/types";
import { niceMax } from "../components/charts/parts";
import { Button, Callout, Card, Chip, ErrorState, SeverityTag, SkeletonRows } from "../components/ui";
import { fmtPct, human, productName } from "../lib/format";
import { useDebounced } from "../lib/hooks";
import { toast } from "../lib/toast";

export function Policy() {
  const info = useApi(() => api.policy(), []);
  const [text, setText] = useState("");
  const [check, setCheck] = useState<PolicyValidation | null>(null);
  const [checking, setChecking] = useState(false);
  const [busy, setBusy] = useState<"publish" | "reset" | null>(null);
  const gutter = useRef<HTMLDivElement>(null);
  const loaded = info.data;
  const dirty = loaded ? text !== loaded.yaml_text : false;
  const settled = useDebounced(text, 450);

  useEffect(() => {
    if (loaded) setText(loaded.yaml_text);
  }, [loaded]);

  // Validate 450 ms after the last keystroke; the server is the only judge.
  useEffect(() => {
    if (!settled) return;
    let live = true;
    setChecking(true);
    api.validatePolicy(settled).then(
      (r) => live && setCheck(r),
      (e: unknown) => live && setCheck({ valid: false, error: e instanceof Error ? e.message : String(e) }),
    ).finally(() => live && setChecking(false));
    return () => {
      live = false;
    };
  }, [settled]);

  const upToDate = settled === text && !checking;
  const canPublish = dirty && upToDate && !!check?.valid && busy === null;

  const publish = async () => {
    setBusy("publish");
    try {
      const r = await api.publishPolicy(text);
      if (r.published) {
        toast(`Published ${r.policy}. New sessions use it; open calls keep their snapshot.`);
        await info.reload();
      } else toast(r.last_error ?? "Rejected — the previous policy stays live", "error");
    } catch (e) {
      reportError(e, "Publish refused");
    } finally {
      setBusy(null);
    }
  };
  const reset = async () => {
    setBusy("reset");
    try {
      const r = await api.resetPolicy();
      if (r.reset) toast(`Reverted to the file on disk (${r.policy})`);
      else toast(r.last_error ?? "Reset failed", "error");
      await info.reload();
    } catch (e) {
      reportError(e, "Revert failed");
    } finally {
      setBusy(null);
    }
  };

  if (!loaded) {
    return info.error ? (
      <ErrorState title="Could not load the policy" detail={info.error} onRetry={() => void info.reload()} />
    ) : (
      <div className="grid12">
        <div className="c-7">
          <Card title="policies.yaml">
            <SkeletonRows rows={14} />
          </Card>
        </div>
        <div className="c-5">
          <Card title="Rate bands">
            <SkeletonRows rows={6} />
          </Card>
        </div>
      </div>
    );
  }

  const lineCount = text.split("\n").length;

  return (
    <div className="grid12">
      <div className="c-7">
        <Card
          title="policies.yaml"
          sub={<span className="mono">{loaded.id}</span>}
          actions={
            <>
              <Button size="sm" variant="ghost" onClick={() => setText(loaded.yaml_text)} disabled={!dirty || busy !== null}>
                Discard edits
              </Button>
              <Button size="sm" onClick={reset} loading={busy === "reset"} disabled={busy !== null}>
                Revert to disk
              </Button>
              <Button size="sm" variant="primary" onClick={publish} loading={busy === "publish"} disabled={!canPublish}>
                Publish
              </Button>
            </>
          }
        >
          <div className="stack g-3">
            <div className="editor">
              <div className="editor-gutter" ref={gutter} aria-hidden="true">
                {Array.from({ length: lineCount }, (_, i) => i + 1).join("\n")}
              </div>
              <textarea
                className="editor-text"
                value={text}
                spellCheck={false}
                aria-label="Policy YAML"
                onChange={(e) => setText(e.target.value)}
                onScroll={(e) => {
                  if (gutter.current) gutter.current.scrollTop = e.currentTarget.scrollTop;
                }}
              />
            </div>
            <div aria-live="polite">
              {!upToDate ? (
                <Callout tone="info" mark="…">
                  Validating…
                </Callout>
              ) : check?.valid ? (
                <Callout tone="good" mark="✓">
                  <b>Valid</b>
                  {dirty ? " — not published yet" : " — this is the live policy"}. Compiles to <span className="mono">{check.id}</span>
                  {check.derived_breaker_threshold !== undefined && (
                    <>
                      , breaker <span className="mono">k = {check.derived_breaker_threshold}</span>
                    </>
                  )}
                  .
                </Callout>
              ) : check ? (
                <Callout tone="bad" mark="✕">
                  <b>Invalid — Publish is disabled.</b>
                  <pre className="editor-error">{check.error}</pre>
                </Callout>
              ) : null}
            </div>
            <p className="t-12 ink-3">
              Schema-checked with pydantic before it can go live. An invalid publish is refused and the last good policy stays live; every open call keeps the
              policy it started with. Last reload error: {loaded.last_error ?? "none"}.
            </p>
          </div>
        </Card>
      </div>

      <div className="c-5 stack g-gap">
        <Compiled p={loaded} />
      </div>
    </div>
  );
}

function Compiled({ p }: { p: PolicyInfo }) {
  const c = p.compiled_summary;
  const products = Object.entries(c.products);
  const scaleMax = niceMax(Math.max(1, ...products.map(([, b]) => b.max_rate)));
  const step = scaleMax / 5;
  const ticks = Array.from({ length: 6 }, (_, i) => i * step);
  const ch = c.calling_hours;
  const off = ch.timezone_offset_minutes;
  const utc = `UTC${off >= 0 ? "+" : "−"}${String(Math.floor(Math.abs(off) / 60)).padStart(2, "0")}:${String(Math.abs(off) % 60).padStart(2, "0")}`;

  return (
    <>
      <Card title="Rate bands" sub="quotes outside the band are flagged">
        <div className="bands" role="list">
          {products.map(([name, b]) => (
            <div className="band" key={name} role="listitem">
              <span className="band-name">{productName(name)}</span>
              <div className="band-track">
                {b.quotes_allowed ? (
                  <div className="band-range" style={{ left: `${(b.min_rate / scaleMax) * 100}%`, width: `${Math.max(0.8, ((b.max_rate - b.min_rate) / scaleMax) * 100)}%` }} />
                ) : (
                  <span className="band-none">no rate quotes allowed</span>
                )}
              </div>
              <span className="band-val num">{b.quotes_allowed ? `${b.min_rate}–${b.max_rate}%` : "—"}</span>
            </div>
          ))}
          <div className="band band-axis" aria-hidden="true">
            <span />
            <div className="band-ticks">
              {ticks.map((t) => (
                <span key={t}>{Number.isInteger(t) ? t : t.toFixed(1)}%</span>
              ))}
            </div>
            <span />
          </div>
        </div>
      </Card>

      <Card title="Classifier labels" sub={<span className="mono">{p.model_version}</span>} flush>
        <div className="table-wrap">
          <table className="table dense">
            <caption className="sr-only">Classifier labels, thresholds and recall</caption>
            <thead>
              <tr>
                <th scope="col">Label → category</th>
                <th scope="col" className="r">
                  Threshold
                </th>
                <th scope="col" className="r">
                  Recall*
                </th>
              </tr>
            </thead>
            <tbody>
              {c.semantic_labels.map((l) => (
                <tr key={l.label}>
                  <td>
                    <span className="row g-2">
                      <span>{human(l.category)}</span>
                      <SeverityTag severity={l.severity} />
                    </span>
                    <span className="t-12 ink-3">on {l.speaker} turns</span>
                  </td>
                  <td className="r">
                    {l.effective_threshold.toFixed(2)}
                    {l.pinned_threshold === null && <span className="ink-3"> auto</span>}
                  </td>
                  <td className="r">{fmtPct(l.calib_recall, 0)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="t-12 ink-3 px-4 py-3">
          *Classifier-only recall on held-out templates, before Tier 1 and the FSM add theirs. A classifier-only critical halts only at p ≥{" "}
          <span className="mono">{c.enforcement.ml_halt_confidence}</span>; below that it escalates.
        </p>
      </Card>

      <Card title="Flow rules" sub="FSM precedence, deadlines and resets" flush>
        <div className="table-wrap">
          <table className="table dense">
            <caption className="sr-only">Conversation flow rules</caption>
            <tbody>
              {c.fsm.precedence.map((r) => (
                <tr key={r.id}>
                  <td className="t-12">
                    <span className="mono">{r.event}</span> requires <span className="mono">{(r.requires ?? []).join(" + ")}</span>
                  </td>
                  <td className="r">
                    <SeverityTag severity={r.severity} />
                  </td>
                </tr>
              ))}
              {c.fsm.deadlines.map((d) => (
                <tr key={d.id}>
                  <td className="t-12">
                    <span className="mono">{d.event}</span> within the first {d.within_agent_turns} agent turns
                  </td>
                  <td className="r">
                    <SeverityTag severity={d.severity} />
                  </td>
                </tr>
              ))}
              {c.fsm.resets.map((r) => (
                <tr key={r.event}>
                  <td className="t-12">
                    <span className="mono">{r.event}</span> clears <span className="mono">{r.clears.join(" + ")}</span>
                  </td>
                  <td className="r">
                    <Chip variant="outline">reset</Chip>
                  </td>
                </tr>
              ))}
              <tr>
                <td className="t-12" colSpan={2}>
                  {ch.call_types.join(", ")} calls only {String(ch.start_hour).padStart(2, "0")}:00–{String(ch.end_hour).padStart(2, "0")}:00 {" "}
                  <span className="mono">{utc}</span> — judged from started_at, never the server clock
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </Card>

      <Card title="Phrase rules" sub="each compiled to one trie regex">
        <div className="stack g-4">
          {c.lexical_rules.map((r) => (
            <div key={r.id} className="stack g-2">
              <div className="row g-2">
                <span className="w-600">{human(r.category)}</span>
                <SeverityTag severity={r.severity} />
                <span className="t-12 ink-3">
                  {r.phrase_count} phrases{r.negatable ? " · negation-aware" : ""}
                </span>
              </div>
              <div className="row wrap g-1">
                {r.phrases.slice(0, 10).map((ph) => (
                  <Chip key={ph} mono>
                    {ph}
                  </Chip>
                ))}
                {r.phrases.length > 10 && <span className="t-12 ink-3">+{r.phrases.length - 10} more</span>}
              </div>
            </div>
          ))}
        </div>
      </Card>
    </>
  );
}
