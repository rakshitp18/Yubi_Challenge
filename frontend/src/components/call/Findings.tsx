import type { Violation } from "../../api/types";
import { human } from "../../lib/format";
import { CATEGORY_HELP } from "../../lib/labels";
import { LinkButton, SeverityTag, TierTag } from "../ui";
import { EmptyState } from "../ui/States";

/**
 * Findings exactly as the engine returned them: category, severity, tier,
 * p and threshold detail, redacted evidence, and a jump link to the turn.
 */
export function FindingList({
  items,
  onJump,
  emptyTitle = "No findings",
  emptyHint = "Every rule, flow check and classifier label passed.",
}: {
  items: Violation[];
  onJump?: (idx: number) => void;
  emptyTitle?: string;
  emptyHint?: string;
}) {
  if (!items.length) return <EmptyState title={emptyTitle}>{emptyHint}</EmptyState>;
  return (
    <div>
      {items.map((v, i) => (
        <article className="finding" key={`${v.rule_id}-${v.utterance_idx ?? "call"}-${i}`}>
          <div className="finding-head">
            <span className="finding-title">{human(v.category)}</span>
            <SeverityTag severity={v.severity} />
            <TierTag tier={v.tier} />
            {!v.deterministic && <span className="chip mono">p = {v.confidence.toFixed(3)}</span>}
            <span className="grow" />
            {v.utterance_idx !== null && v.utterance_idx !== undefined ? (
              onJump ? (
                <LinkButton className="t-12 mono" onClick={() => onJump(v.utterance_idx as number)}>
                  turn {v.utterance_idx} →
                </LinkButton>
              ) : (
                <span className="t-12 mono ink-3">turn {v.utterance_idx}</span>
              )
            ) : (
              <span className="t-12 ink-3">call level</span>
            )}
          </div>
          {CATEGORY_HELP[v.category] && <div className="finding-help">{CATEGORY_HELP[v.category]}</div>}
          {v.evidence && <div className="evidence">{v.evidence}</div>}
          <div className="finding-meta">
            <span>{v.rule_id}</span>
            {v.detail && <span className="break">{v.detail}</span>}
          </div>
        </article>
      ))}
    </div>
  );
}
