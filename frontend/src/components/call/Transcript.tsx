import { Fragment, useEffect, useState, type KeyboardEvent } from "react";
import type { TurnForensics, Violation } from "../../api/types";
import { human } from "../../lib/format";
import { Chip, VerdictBadge } from "../ui";

export interface TurnRow {
  idx: number;
  speaker: string;
  /** Always a server-redacted string, or a client digit-masked one for unaudited turns. */
  text: string;
  f?: TurnForensics;
}

function topLabel(p: Record<string, number> | null): { label: string; p: number } | null {
  if (!p) return null;
  const e = Object.entries(p)
    .filter(([k]) => k !== "benign")
    .sort((a, b) => b[1] - a[1])[0];
  return e ? { label: e[0], p: e[1] } : null;
}

/**
 * Redacted transcript. Turns with findings carry a left rule; a HALT inserts
 * the "session halted" divider and later turns are dimmed. Clicking a turn with
 * forensics opens its detector detail.
 */
export function Transcript({
  turns,
  violations,
  haltedAt,
  focus,
  pendingFrom,
}: {
  turns: TurnRow[];
  violations: Violation[];
  haltedAt: number | null;
  focus?: { idx: number; n: number } | null;
  pendingFrom?: number;
}) {
  const [open, setOpen] = useState<number | null>(null);
  const byIdx = new Map<number, Violation[]>();
  for (const v of violations) if (v.utterance_idx !== null) byIdx.set(v.utterance_idx, [...(byIdx.get(v.utterance_idx) ?? []), v]);

  useEffect(() => {
    if (!focus) return;
    document.getElementById(`turn-${focus.idx}`)?.scrollIntoView({ block: "center", behavior: "smooth" });
    setOpen(focus.idx);
  }, [focus]);

  const toggle = (t: TurnRow) => t.f && setOpen(open === t.idx ? null : t.idx);
  const onKey = (e: KeyboardEvent, t: TurnRow) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      toggle(t);
    }
  };

  return (
    <ol className="turns" aria-label="Transcript, redacted">
      {turns.map((t) => {
        const vs = byIdx.get(t.idx) ?? [];
        const after = haltedAt !== null && t.idx > haltedAt;
        const pending = pendingFrom !== undefined && t.idx >= pendingFrom;
        const tl = topLabel(t.f?.tier2_probs ?? null);
        const clickable = !!t.f;
        const cls = ["turn", t.speaker, vs.length ? "has-finding" : "", pending || after ? "dim" : "", clickable ? "clickable" : "", open === t.idx ? "is-open" : ""]
          .filter(Boolean)
          .join(" ");
        return (
          <Fragment key={t.idx}>
            <li
              id={`turn-${t.idx}`}
              className={cls}
              tabIndex={clickable ? 0 : undefined}
              aria-expanded={clickable ? open === t.idx : undefined}
              onClick={() => toggle(t)}
              onKeyDown={clickable ? (e) => onKey(e, t) : undefined}
            >
              <span className="turn-idx">#{t.idx}</span>
              <span className="turn-who">{t.speaker}</span>
              <div className="grow">
                <div className="turn-text">{t.text}</div>
                {(vs.length > 0 || (t.f && t.f.fsm_events.length > 0)) && (
                  <div className="turn-tags">
                    {t.f?.fsm_events.map((e) => (
                      <Chip key={e} variant="outline">
                        {human(e)}
                      </Chip>
                    ))}
                    {vs.map((v, i) => (
                      <Chip key={`${v.rule_id}-${i}`} variant="strong">
                        {human(v.category)}
                      </Chip>
                    ))}
                  </div>
                )}
                {open === t.idx && t.f && (
                  <div className="turn-detail" onClick={(e) => e.stopPropagation()}>
                    <div className="stack g-1">
                      <span className="micro">Canonical form (redacted)</span>
                      <span className="mono t-12 break">{t.f.lex_redacted || "—"}</span>
                      {t.f.normalized_changed && <span className="t-12 ink-3">The normaliser rewrote this turn before matching.</span>}
                    </div>
                    <dl className="kv compact">
                      <dt>Turn decision</dt>
                      <dd>
                        <VerdictBadge action={t.f.decision_action} />
                      </dd>
                      <dt>Top classifier label</dt>
                      <dd className="mono t-12">{tl ? `${tl.label} ${tl.p.toFixed(3)}` : "—"}</dd>
                      <dt>Rates heard</dt>
                      <dd className="mono t-12">{t.f.rate_quotes.length ? t.f.rate_quotes.map((r) => `${r}%`).join(", ") : "—"}</dd>
                      <dt>Negation vetoes</dt>
                      <dd className="mono t-12">{t.f.suppressed_vetoes.length ? t.f.suppressed_vetoes.join(", ") : "—"}</dd>
                    </dl>
                  </div>
                )}
              </div>
            </li>
            {haltedAt === t.idx && (
              <li className="halt-divider" aria-label={`Session halted after turn ${t.idx}`}>
                <span className="badge-sq" aria-hidden="true" />
                SESSION HALTED AFTER TURN {t.idx}
                <span className="note">later turns shown for context only</span>
              </li>
            )}
          </Fragment>
        );
      })}
    </ol>
  );
}

/** Mask digit runs on turns the server has not audited yet (they never left the client). */
export const maskDigits = (t: string) => t.replace(/\d[\d\s-]*\d/g, (m) => (m.replace(/\D/g, "").length >= 2 ? "[NUM]" : m));
