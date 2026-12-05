import type { Conn } from "../../api/client";
import type { Overview } from "../../api/types";
import { fmtClock } from "../../lib/format";
import { go, NAV, ROUTES, type Route } from "../../lib/routes";
import { BrandMark, HashText, Tooltip } from "../ui";

const CONN_LABEL: Record<Conn, string> = { connecting: "connecting", live: "live", polling: "polling", offline: "offline" };

export function Sidebar({ route, data, conn, updatedAt }: { route: Route; data: Overview | null; conn: Conn; updatedAt: number | null }) {
  const open = data?.breakers_summary.open ?? 0;
  const ledgerBroken = data ? !data.ledger_summary.ok : false;
  const offline = conn === "offline";

  return (
    <div className="sidebar-col">
    <aside className="sidebar" aria-label="Primary">
      <div className="brand">
        <span className="brand-mark">
          <BrandMark />
        </span>
        <div>
          <div className="brand-name">Voice Guard</div>
          <div className="brand-sub">Yubi · agent safety</div>
        </div>
      </div>

      <nav className="nav" aria-label="Sections">
        {NAV.map((g) => (
          <div key={g.group} role="group" aria-labelledby={`nav-${g.group}`}>
            <div className="nav-group micro" id={`nav-${g.group}`}>
              {g.group}
            </div>
            {g.items.map((it) => {
              const n = ROUTES.indexOf(it) + 1;
              return (
                <button
                  key={it.id}
                  type="button"
                  className="nav-item"
                  aria-current={route === it.id ? "page" : undefined}
                  aria-keyshortcuts={String(n)}
                  onClick={() => go(it.id)}
                >
                  <span className="nav-key" aria-hidden="true">
                    {n}
                  </span>
                  <span className="trunc">{it.label}</span>
                  {it.id === "agents" && open > 0 && !offline ? (
                    <span className="nav-badge" aria-label={`${open} quarantined`}>
                      {open}
                    </span>
                  ) : it.id === "ledger" && ledgerBroken && !offline ? (
                    <span className="nav-badge warn">broken</span>
                  ) : (
                    <span />
                  )}
                </button>
              );
            })}
          </div>
        ))}
      </nav>

      <div className={`side-foot ${offline ? "is-offline" : ""}`}>
        <div>
          <div className="micro">Stream</div>
          <div className="val">
            <Tooltip
              align="start"
              content={
                offline
                  ? `API unreachable. Retrying every 2 s.${updatedAt ? ` Last data ${fmtClock(updatedAt)}.` : ""}`
                  : conn === "polling"
                    ? "Server-sent events dropped; polling /v1/overview every 2 s."
                    : "Server-sent events, one snapshot every 0.75 s."
              }
            >
              <span className={`conn ${conn}`} tabIndex={0} role="status" aria-live="polite">
                <span className="conn-dot" aria-hidden="true" />
                {CONN_LABEL[conn]}
              </span>
            </Tooltip>
          </div>
        </div>
        <div>
          <div className="micro">Policy</div>
          <div className="val trunc" title={data?.metrics.policy}>
            {data?.metrics.policy ?? "—"}
          </div>
        </div>
        <div>
          <div className="micro">Ledger head</div>
          <div className="val">
            <HashText value={data?.metrics.ledger_head} chars={14} label="ledger head hash" align="start" />
          </div>
        </div>
      </div>
    </aside>
    </div>
  );
}
