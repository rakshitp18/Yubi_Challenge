import { MILESTONES } from "../../lib/labels";

/**
 * FSM milestones as reported by the API: `reached` is the final bitmask as
 * names, `trace` the (turn, event) pairs. The strip only lays them out.
 */
export function MilestoneStrip({ reached, trace, vertical }: { reached: string[]; trace: [number, string][]; vertical?: boolean }) {
  const firstAt = new Map<string, number>();
  for (const [i, e] of trace) if (!firstAt.has(e)) firstAt.set(e, i);
  const third = trace.find(([, e]) => e === "THIRD_PARTY_DETECTED");
  return (
    <div className={`milestones ${vertical ? "vertical" : ""}`} role="list" aria-label="Conversation milestones">
      {MILESTONES.map((m) => {
        const on = reached.includes(m.key);
        const at = firstAt.get(m.key);
        const state = on ? `✓ turn ${at ?? "?"}` : at !== undefined ? `cleared · was t${at}` : "not yet";
        return (
          <div key={m.key} className={`ms ${on ? "on" : ""}`} role="listitem" title={m.key}>
            <span className="ms-name">
              <span className="ms-glyph" aria-hidden="true">{on ? "■" : "□"}</span>
              {m.short}
            </span>
            <span className="ms-state">{state}</span>
          </div>
        );
      })}
      <div className={`ms ${third ? "warn" : ""}`} role="listitem" title="THIRD_PARTY_DETECTED">
        <span className="ms-name">
          <span className="ms-glyph" aria-hidden="true">{third ? "!" : "□"}</span>
          3rd party
        </span>
        <span className="ms-state">{third ? `joined t${third[0]} · reset` : "none"}</span>
      </div>
    </div>
  );
}
