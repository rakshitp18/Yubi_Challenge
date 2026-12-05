import { useEffect, useState } from "react";
import { api, reportError, useApi } from "../api/client";
import type { ActionName, Checkpoint, LedgerEntry, MerkleProof, TamperResult } from "../api/types";
import {
  Button,
  Callout,
  Card,
  CheckBadge,
  DataTable,
  ErrorState,
  HashText,
  KpiRow,
  KpiTile,
  LinkButton,
  SearchInput,
  SkeletonRows,
  StaleNote,
  VerdictBadge,
  VerdictFilter,
  type Column,
} from "../components/ui";
import { fmtInt, human } from "../lib/format";
import { useDebounced } from "../lib/hooks";

const PAGE = 40;

export function Ledger({ openCall }: { openCall: (id: string) => void }) {
  const [offset, setOffset] = useState(0);
  const [action, setAction] = useState<ActionName | "">("");
  const [search, setSearch] = useState("");
  const q = useDebounced(search.trim(), 250);
  const page = useApi(() => api.ledger(PAGE, offset, action, q), [offset, action, q], 4000);
  const verify = useApi(() => api.ledgerVerify(), [], 6000);
  const [selSeq, setSelSeq] = useState<number | null>(null);
  const [proof, setProof] = useState<MerkleProof | null>(null);
  const [proofErr, setProofErr] = useState<string | null>(null);
  const [tamper, setTamper] = useState<TamperResult | null>(null);
  const [ckpt, setCkpt] = useState<Checkpoint | null>(null);
  const [busy, setBusy] = useState<"tamper" | "ckpt" | null>(null);

  useEffect(() => {
    if (selSeq === null) return;
    setProof(null);
    setProofErr(null);
    api.proof(selSeq).then(setProof, (e: unknown) => setProofErr(e instanceof Error ? e.message : String(e)));
  }, [selSeq]);
  useEffect(() => setOffset(0), [action, q]);

  const p = page.data;
  const v = verify.data;
  const total = p?.filtered_total ?? 0;

  const cols: Column<LedgerEntry>[] = [
    { key: "seq", header: "#", render: (e) => e.seq, align: "right", width: 64 },
    {
      key: "call",
      header: "Call",
      render: (e) => (
        <div className="stack g-1">
          <span className="mono t-12 trunc">{e.payload.call_id}</span>
          <span className="mono t-11 ink-3 trunc">{e.payload.agent_id}</span>
        </div>
      ),
      width: "26%",
    },
    { key: "verdict", header: "Verdict", render: (e) => <VerdictBadge action={e.payload.action} />, width: 112 },
    {
      key: "findings",
      header: "Findings",
      render: (e) =>
        e.payload.violations.length ? (
          <span className="t-12 ink-2">{Array.from(new Set(e.payload.violations.map((x) => human(x.category)))).join(", ")}</span>
        ) : (
          <span className="ink-3">—</span>
        ),
      truncate: true,
    },
    {
      key: "chain",
      header: "Prev → hash",
      render: (e) => (
        <span className="row g-1 nowrap">
          <span className="mono t-12 ink-3">{e.prev_hash.slice(0, 8)}</span>
          <span className="ink-3">→</span>
          <span className="mono t-12">{e.entry_hash.slice(0, 8)}</span>
        </span>
      ),
      width: 168,
    },
  ];

  const runTamper = async () => {
    setBusy("tamper");
    try {
      setTamper(await api.tamper(selSeq ?? undefined));
    } catch (e) {
      reportError(e, "Tamper drill failed");
    } finally {
      setBusy(null);
    }
  };
  const runCheckpoint = async () => {
    setBusy("ckpt");
    try {
      setCkpt(await api.checkpoint());
    } catch (e) {
      reportError(e, "Checkpoint failed");
    } finally {
      setBusy(null);
    }
  };

  return (
    <>
      <KpiRow cols={4} label="Ledger state">
        <KpiTile label="Entries" value={fmtInt(v?.length)} sub={p ? `segment ${p.segment_id}` : undefined} loading={!v && verify.loading} />
        <KpiTile
          label="Chain"
          kind="text"
          value={v ? (v.ok ? "Intact" : "Broken") : "—"}
          sub={v ? (v.ok ? "every link re-hashed from genesis" : `■ first bad entry #${v.first_bad_seq}`) : undefined}
          loading={!v && verify.loading}
        />
        <KpiTile label="Head hash" kind="hash" value={<HashText value={v?.head} label="head hash" />} loading={!v && verify.loading} />
        <KpiTile label="Merkle root" kind="hash" value={<HashText value={v?.merkle_root} label="Merkle root" />} loading={!v && verify.loading} />
      </KpiRow>

      {verify.error && !v && <ErrorState title="Could not verify the chain" detail={verify.error} onRetry={() => void verify.reload()} />}
      {p && <StaleNote error={page.error} updatedAt={page.updatedAt} />}

      <div className="grid12">
        <div className="c-8">
          <Card
            title="Entries"
            sub={p ? `${fmtInt(total)} match · newest first · select a row for its inclusion proof` : undefined}
            flush
            footer={
              p && total > 0 ? (
                <>
                  <span className="num">
                    {fmtInt(offset + 1)}–{fmtInt(Math.min(total, offset + PAGE))} of {fmtInt(total)}
                  </span>
                  <span className="grow" />
                  <Button size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
                    Newer
                  </Button>
                  <Button size="sm" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>
                    Older
                  </Button>
                </>
              ) : undefined
            }
          >
            <div className="toolbar in-card">
              <VerdictFilter value={action} onChange={setAction} />
              <span className="grow" />
              <SearchInput value={search} onChange={setSearch} placeholder="Call, agent or category" label="Search ledger" width={230} />
            </div>
            <DataTable
              caption="Ledger entries"
              rows={p ? p.entries : null}
              columns={cols}
              rowKey={(e) => String(e.seq)}
              rowLabel={(e) => `Entry ${e.seq}, call ${e.payload.call_id}`}
              onRowClick={(e) => setSelSeq(e.seq)}
              selectedKey={selSeq !== null ? String(selSeq) : null}
              loading={page.loading}
              error={p ? null : page.error}
              onRetry={() => void page.reload()}
              minWidth={640}
              maxHeight="calc(100vh - 360px)"
              empty={{ title: action || q ? "No entry matches this filter" : "The ledger is empty", hint: "Every audited call appends exactly one entry." }}
            />
          </Card>
        </div>

        <div className="c-4 stack g-gap">
          <Card title="Inclusion proof" sub={selSeq !== null ? `entry #${selSeq}` : "select an entry"}>
            {selSeq === null ? (
              <p className="t-12 ink-3">Pick a row to prove it is part of the current Merkle root without revealing any other entry.</p>
            ) : proofErr ? (
              <ErrorState title="Proof unavailable" detail={proofErr} />
            ) : !proof ? (
              <SkeletonRows rows={5} label="Computing proof" />
            ) : (
              <div className="stack g-3">
                <div className="row between">
                  <CheckBadge ok={proof.verified} />
                  <span className="t-12 ink-2">{proof.verified ? "proof valid" : "proof failed"}</span>
                  <span className="grow" />
                  <LinkButton className="t-12 mono trunc" onClick={() => openCall(proof.call_id)}>
                    {proof.call_id}
                  </LinkButton>
                </div>
                <ol className="proof-tree" aria-label="Merkle path from leaf to root">
                  <li className="leaf">
                    <span className="node" aria-hidden="true" />
                    <span className="micro">leaf</span>
                    <HashText value={proof.entry_hash} chars={20} label="leaf hash" />
                  </li>
                  {proof.proof.map((s) => (
                    <li key={s.level}>
                      <span className="node" aria-hidden="true" />
                      <span className="micro">
                        L{s.level} {s.side === "L" ? "◂" : "▸"}
                      </span>
                      <HashText value={s.sibling_hash} chars={20} label={`level ${s.level} sibling hash`} />
                    </li>
                  ))}
                  <li className="root">
                    <span className="node" aria-hidden="true" />
                    <span className="micro">root</span>
                    <HashText value={proof.merkle_root} chars={20} label="Merkle root" />
                  </li>
                </ol>
                <span className="t-12 ink-3">
                  {proof.proof.length} sibling hashes for a tree of {fmtInt(proof.tree_size)} leaves.
                </span>
              </div>
            )}
          </Card>

          <Card title="Tamper drill" sub="operates on a copy — never the live chain">
            <div className="stack g-3">
              <p className="t-12 ink-2">Flips the verdict on one entry (HALT ↔ PASS) in a copy of the chain, then re-verifies the copy from genesis.</p>
              <Button onClick={runTamper} loading={busy === "tamper"} className="self-start">
                Forge {selSeq !== null ? `entry #${selSeq}` : "a middle entry"} in a copy
              </Button>
              {tamper && (
                <Callout tone={tamper.detected ? "good" : "bad"} mark={tamper.detected ? "✓" : "✕"}>
                  {tamper.detected ? (
                    <>
                      <b>Detected.</b> Entry <span className="mono">#{tamper.tampered_seq}</span> changed {tamper.original_action} → {tamper.forged_action}; the copy fails at{" "}
                      <span className="mono">#{tamper.first_bad_seq}</span>.
                    </>
                  ) : (
                    <>
                      <b>Not detected.</b> This should never happen.
                    </>
                  )}
                  <dl className="kv compact mt-2">
                    <dt>stored</dt>
                    <dd>
                      <HashText value={tamper.original_hash} chars={16} label="stored hash" />
                    </dd>
                    <dt>recomputed</dt>
                    <dd>
                      <HashText value={tamper.recomputed_hash} chars={16} label="recomputed hash" />
                    </dd>
                  </dl>
                </Callout>
              )}
            </div>
          </Card>

          <Card title="External anchor" sub="HMAC checkpoint for WORM storage">
            <div className="stack g-3">
              <Button onClick={runCheckpoint} loading={busy === "ckpt"} className="self-start">
                Create checkpoint
              </Button>
              {ckpt ? (
                <dl className="kv compact">
                  <dt>Segment</dt>
                  <dd className="mono t-12">{ckpt.segment}</dd>
                  <dt>Length</dt>
                  <dd className="mono t-12">{fmtInt(ckpt.length)}</dd>
                  <dt>Head</dt>
                  <dd>
                    <HashText value={ckpt.head} chars={20} label="checkpoint head" />
                  </dd>
                  <dt>HMAC</dt>
                  <dd>
                    <HashText value={ckpt.hmac_sha256} chars={20} label="checkpoint HMAC" />
                  </dd>
                </dl>
              ) : (
                busy === "ckpt" && <SkeletonRows rows={3} />
              )}
            </div>
          </Card>
        </div>
      </div>
    </>
  );
}
