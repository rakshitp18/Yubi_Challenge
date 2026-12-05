import type { ActionName } from "../../api/types";
import { fmtInt, fmtPct } from "../../lib/format";
import { ACTIONS, Legend, STATUS_COLOR } from "./parts";

/**
 * 100 % bar of verdict counts the server reported, with a legend that carries
 * the word, the count and the share — colour is never the only signal.
 */
export function VerdictMix({ counts, label = "Verdict mix" }: { counts: Partial<Record<ActionName, number>>; label?: string }) {
  const total = ACTIONS.reduce((s, a) => s + (counts[a] ?? 0), 0);
  return (
    <div className="stack g-2">
      <div className="mix-bar" role="img" aria-label={`${label}: ${ACTIONS.map((a) => `${a} ${counts[a] ?? 0}`).join(", ")}`}>
        {total === 0 ? (
          <div className="mix-empty" />
        ) : (
          ACTIONS.map((a) =>
            (counts[a] ?? 0) > 0 ? <div key={a} title={`${a}: ${fmtInt(counts[a])}`} style={{ flex: counts[a], background: STATUS_COLOR[a] }} /> : null,
          )
        )}
      </div>
      <Legend
        label={label}
        items={ACTIONS.map((a) => ({
          key: a,
          label: a,
          color: STATUS_COLOR[a],
          value: fmtInt(counts[a] ?? 0),
          pct: total ? fmtPct((counts[a] ?? 0) / total) : undefined,
        }))}
      />
    </div>
  );
}
