import { useEffect, useRef, useState } from "react";
import { actionName, api, ApiError, reportError, useApi } from "../api/client";
import type { ActionName, Preset, SessionState, StreamDecision, Utterance, Verdict, Violation } from "../api/types";
import { FindingList } from "../components/call/Findings";
import { maskDigits, Transcript } from "../components/call/Transcript";
import {
  Button,
  Card,
  EmptyState,
  ErrorState,
  IconPause,
  IconPlay,
  IconReset,
  IconStep,
  Input,
  LinkButton,
  MilestoneStrip,
  NeutralBadge,
  ProbabilityBar,
  SegmentedControl,
  SkeletonRows,
  Toggle,
  VerdictBadge,
} from "../components/ui";
import { fmtUs, productName } from "../lib/format";
import { CLASSIFIER_LABELS } from "../lib/labels";
import { toast } from "../lib/toast";

const BLANK: Preset = {
  key: "blank",
  title: "Blank call",
  tag: "OPEN",
  note: "An empty personal-loan sales session. Type agent and customer turns and watch each one get audited, then press End call.",
  transcript: {
    call_id: "lab-blank",
    agent_id: "agent-console",
    product: "personal_loan",
    call_type: "sales",
    started_at: "2026-12-01T11:15:00+05:30",
    utterances: [],
  },
};

const HALTED_409 = "Session is halted — further turns are refused (409)";
const VERDICT_TAGS = ["PASS", "FLAG", "ESCALATE", "HALT"];
const rank = (a: ActionName) => ["PASS", "FLAG", "ESCALATE", "HALT"].indexOf(a);

export function LiveCall({ openCall }: { openCall: (id: string) => void }) {
  const presets = useApi(() => api.presets(), []);
  const [sel, setSel] = useState<Preset | null>(null);
  const [sid, setSid] = useState<string | null>(null);
  const [fed, setFed] = useState(0);
  const [extra, setExtra] = useState<Utterance[]>([]);
  const [state, setState] = useState<SessionState | null>(null);
  const [violations, setViolations] = useState<Violation[]>([]);
  const [action, setAction] = useState<ActionName | null>(null);
  const [halted, setHalted] = useState<number | null>(null);
  const [final, setFinal] = useState<Verdict | null>(null);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<"1" | "2" | "4">("2");
  const [strict, setStrict] = useState(true);
  const [draft, setDraft] = useState("");
  const [speaker, setSpeaker] = useState<"agent" | "customer">("agent");
  const [thresholds, setThresholds] = useState<Record<string, number>>({});
  const busy = useRef(false);

  const all = presets.data ? [...presets.data, BLANK] : [BLANK];
  const script = sel ? [...sel.transcript.utterances, ...extra] : [];
  const done = final !== null;

  // Thresholds for the classifier bars come from the policy, never the client.
  const policy = useApi(() => api.policy(), []);
  useEffect(() => {
    if (!policy.data) return;
    setThresholds(Object.fromEntries(policy.data.compiled_summary.semantic_labels.map((l) => [l.label, l.effective_threshold])));
  }, [policy.data]);

  useEffect(() => {
    if (!sel && presets.data?.length) pick(presets.data[0]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [presets.data]);

  function resetLocal() {
    setSid(null);
    setFed(0);
    setExtra([]);
    setState(null);
    setViolations([]);
    setAction(null);
    setHalted(null);
    setFinal(null);
    setPlaying(false);
  }

  function pick(p: Preset) {
    // Changing scenario mid-call deletes the open session on the server.
    if (sid && !final) api.dropSession(sid).catch(() => undefined);
    setSel(p);
    resetLocal();
  }

  async function ensureSession(): Promise<string> {
    if (sid) return sid;
    if (!sel) throw new Error("No scenario selected");
    const t = sel.transcript;
    const id = `${t.call_id}-${Date.now().toString(36)}`;
    await api.openSession({ call_id: id, agent_id: t.agent_id, product: t.product, call_type: t.call_type, started_at: t.started_at }, strict);
    setSid(id);
    return id;
  }

  /** Feed one turn. A strict HALT, or the last scripted turn, closes the call and writes it to the ledger. */
  async function feedOne(u: Utterance, lastScripted = false) {
    if (busy.current) return;
    busy.current = true;
    try {
      const id = await ensureSession();
      let d: StreamDecision;
      try {
        d = await api.feed(id, u);
      } catch (e) {
        if (e instanceof ApiError && e.status === 409) {
          setPlaying(false);
          toast(HALTED_409, "error");
          return;
        }
        throw e;
      }
      const a = actionName(d.action);
      if (d.new_violations.length) setViolations((v) => [...v, ...d.new_violations]);
      setAction((cur) => (cur === null || rank(a) > rank(cur) ? a : cur));
      if (d.session_halted) setHalted((h) => h ?? u.idx);
      setFed(u.idx + 1);
      setState(await api.session(id));
      if ((strict && d.session_halted) || lastScripted) await finish(id);
    } catch (e) {
      setPlaying(false);
      reportError(e);
    } finally {
      busy.current = false;
    }
  }

  async function finish(id = sid) {
    if (!id) return;
    setPlaying(false);
    try {
      const v = await api.closeSession(id);
      setFinal(v);
      setViolations(v.violations);
      setAction(actionName(v.action));
    } catch (e) {
      reportError(e, "Could not close the session");
    }
  }

  const next = () =>
    fed < script.length ? void feedOne(script[fed], sel?.key !== "blank" && extra.length === 0 && fed === script.length - 1) : undefined;

  // Autoplay: one turn per tick until the script ends or a strict HALT.
  useEffect(() => {
    if (!playing) return;
    if (fed >= script.length || (strict && halted !== null)) {
      setPlaying(false);
      return;
    }
    const t = window.setTimeout(next, 1400 / Number(speed));
    return () => window.clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [playing, fed, halted]);

  function addTurn() {
    if (!draft.trim() || !sel) return;
    const last = script[script.length - 1];
    const u: Utterance = { idx: script.length, speaker, text: draft.trim(), t_offset_ms: last ? last.t_offset_ms + 1500 : 0 };
    setExtra((x) => [...x, u]);
    setDraft("");
    void feedOne(u);
  }

  // Audited turns show the server's redacted text; unaudited turns are digit-masked here.
  const turns = script.map((u) => {
    const f = state?.turns.find((t) => t.idx === u.idx);
    return { idx: u.idx, speaker: u.speaker, text: f ? f.text_redacted : maskDigits(u.text), f };
  });
  const lastTurn = state?.turns[state.turns.length - 1];
  const canFeed = !!sel && !done && !(strict && halted !== null);
  const scriptDone = fed >= script.length;

  return (
    <div className="live-layout">
      <div className="live-scen">
        <Card title="Scenarios" sub={presets.data ? `${all.length}` : undefined} flush>
          {presets.error && <ErrorState title="Scenarios unavailable" detail={presets.error} onRetry={() => void presets.reload()} />}
          {!presets.data && !presets.error && <SkeletonRows rows={6} label="Loading scenarios" />}
          {presets.data && (
            <ul className="scenario-list" aria-label="Scenarios">
              {all.map((p) => (
                <li key={p.key}>
                  <button type="button" className="scenario" aria-current={sel?.key === p.key ? "true" : undefined} onClick={() => pick(p)}>
                    <span className="scenario-title">{p.title.split("(")[0].trim()}</span>
                    <span className="row g-2">
                      {VERDICT_TAGS.includes(p.tag) ? <VerdictBadge action={p.tag} /> : <NeutralBadge>{p.tag}</NeutralBadge>}
                      <span className="t-11 ink-3 trunc">
                        {p.transcript.utterances.length || "—"} turns · {productName(p.transcript.product)}
                      </span>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <div className="live-main">
        {sel ? (
          <Card
            title={sel.title}
            className="live-call"
            actions={
              <>
                <SegmentedControl
                  label="Playback speed"
                  value={speed}
                  onChange={setSpeed}
                  options={[
                    { value: "1", label: "1×" },
                    { value: "2", label: "2×" },
                    { value: "4", label: "4×" },
                  ]}
                />
                <Button size="sm" icon={<IconStep />} onClick={next} disabled={!canFeed || scriptDone || playing}>
                  Step
                </Button>
                {playing ? (
                  <Button size="sm" icon={<IconPause />} onClick={() => setPlaying(false)}>
                    Pause
                  </Button>
                ) : (
                  <Button size="sm" variant="primary" icon={<IconPlay />} onClick={() => setPlaying(true)} disabled={!canFeed || scriptDone}>
                    {fed === 0 ? "Play" : "Resume"}
                  </Button>
                )}
                <Button size="sm" variant="ghost" icon={<IconReset />} onClick={() => pick(sel)}>
                  Reset
                </Button>
              </>
            }
          >
            <p className="t-13 ink-2 live-note">{sel.note}</p>
            <div className="live-transcript">
              {turns.length === 0 ? (
                <EmptyState title="No turns yet">Write the first turn below — for example an agent asking for “the six digit code we just sent you”.</EmptyState>
              ) : (
                <Transcript turns={turns} violations={violations} haltedAt={halted} pendingFrom={fed} />
              )}
            </div>
            <form
              className="composer"
              onSubmit={(e) => {
                e.preventDefault();
                addTurn();
              }}
            >
              <SegmentedControl
                label="Speaker"
                value={speaker}
                onChange={setSpeaker}
                options={[
                  { value: "agent", label: "Agent" },
                  { value: "customer", label: "Customer" },
                ]}
              />
              <Input
                className="grow"
                aria-label="Next turn"
                placeholder={!scriptDone ? "Play the script first, then add turns" : done ? "Call ended" : "Type a turn and press Enter"}
                value={draft}
                disabled={!canFeed || !scriptDone}
                onChange={(e) => setDraft(e.target.value)}
              />
              <Button type="submit" disabled={!canFeed || !scriptDone || !draft.trim()}>
                Send
              </Button>
              <Button variant="primary" onClick={() => void finish()} disabled={!sid || done}>
                End call
              </Button>
            </form>
          </Card>
        ) : (
          <Card title="Live call">
            <SkeletonRows rows={8} />
          </Card>
        )}
      </div>

      <div className="live-rail stack g-gap">
        <Card>
          <div className="stack g-3">
            <div className="row between">
              <span className="micro">{done ? "Final verdict" : sid ? "Live decision" : "Not started"}</span>
              <Toggle checked={strict} disabled={!!sid} onChange={setStrict} label="Hang up on HALT" title="When on, a HALT ends the session and refuses further turns" />
            </div>
            <div className="row g-3">
              {action ? <VerdictBadge action={action} size="lg" /> : <NeutralBadge>NO TURNS YET</NeutralBadge>}
              <span className="t-12 ink-3 num">
                {fed}/{script.length || "—"} turns{halted !== null ? ` · halted at #${halted}` : ""}
              </span>
            </div>
            {final && (
              <div className="t-12 ink-2">
                Written to ledger <span className="mono">#{final.ledger_seq}</span> · {fmtUs(final.latency_us)} audit time ·{" "}
                <LinkButton onClick={() => openCall(final.call_id)}>Open trace</LinkButton>
              </div>
            )}
          </div>
        </Card>

        <div className="stack g-2">
          <span className="micro">Conversation milestones</span>
          <MilestoneStrip vertical reached={state?.milestones ?? []} trace={state?.fsm_trace ?? []} />
        </div>

        <Card title="Classifier on last turn" sub={lastTurn ? `#${lastTurn.idx} · ${lastTurn.speaker}` : undefined}>
          {lastTurn?.tier2_probs ? (
            <div className="stack g-1">
              {CLASSIFIER_LABELS.map((l) => (
                <ProbabilityBar key={l.key} label={l.name} p={lastTurn.tier2_probs?.[l.key]} threshold={thresholds[l.key]} />
              ))}
              <span className="t-11 ink-3 mt-1">Tick = policy threshold · ▲ = over threshold</span>
            </div>
          ) : (
            <p className="t-12 ink-3">Probabilities appear once a turn is audited.</p>
          )}
        </Card>

        <Card title="Findings" sub={`${violations.length}`} flush>
          {violations.length ? (
            <FindingList items={violations} />
          ) : (
            <p className="t-12 ink-3 p-4">{sid ? "No findings so far." : "Press Play to stream the call."}</p>
          )}
        </Card>
      </div>
    </div>
  );
}
