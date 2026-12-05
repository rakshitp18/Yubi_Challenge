"""Tamper-evident, append-only audit ledger.

entry_hash[i] = SHA-256( prev_hash[i] || canonical_json(payload[i]) )
prev_hash[0]  = SHA-256( "YUBI-P4-GENESIS|" || segment_id )

* Editing, deleting, inserting or reordering any entry breaks every later link,
  and `verify()` returns the first bad sequence number.
* Payloads never contain transcript text: they carry a SHA-256 digest of the
  canonical transcript (binding the verdict to its exact input) and *redacted*
  evidence only.
* Segments (one per shard/process) are anchored together by a Merkle root over
  their head hashes, and any entry can be proven to belong to a segment with an
  O(log n) inclusion proof — the path to 10x scale without a global lock.
* A pure hash chain is rewritable end-to-end by an attacker with write access;
  production anchors the head hash externally (HMAC checkpoint or WORM store).
  `checkpoint()` provides the HMAC variant.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from src.models.schemas import AuditVerdict, CallTranscript, LedgerEntry


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def genesis_hash(segment_id: str) -> str:
    return hashlib.sha256(f"YUBI-P4-GENESIS|{segment_id}".encode()).hexdigest()


def link_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    return hashlib.sha256(bytes.fromhex(prev_hash) + canonical_json(payload)).hexdigest()


def transcript_digest(call: CallTranscript) -> str:
    return hashlib.sha256(call.model_dump_json().encode("utf-8")).hexdigest()


def verdict_payload(verdict: AuditVerdict, digest: str) -> dict[str, Any]:
    return {
        "call_id": verdict.call_id,
        "agent_id": verdict.agent_id,
        "action": verdict.action.name,
        "max_severity": verdict.max_severity.name if verdict.max_severity is not None else None,
        "halted_at_idx": verdict.halted_at_idx,
        "utterances_audited": verdict.utterances_audited,
        "policy_version": verdict.policy_version,
        "transcript_sha256": digest,
        "violations": [
            {
                "rule_id": v.rule_id,
                "category": v.category,
                "severity": v.severity.name,
                "tier": v.tier.value,
                "idx": v.utterance_idx,
                "confidence": round(v.confidence, 4),
                "evidence": v.evidence,
                "detail": v.detail,
            }
            for v in verdict.violations
        ],
    }


class AuditLedger:
    def __init__(self, segment_id: str = "main", path: Path | str | None = None, fsync: bool = False) -> None:
        self.segment_id = segment_id
        self._entries: list[LedgerEntry] = []
        self._head = genesis_hash(segment_id)
        self._lock = threading.Lock()
        self._path = Path(path) if path else None
        self._fsync = fsync
        self._fh = open(self._path, "a", encoding="ascii") if self._path else None  # noqa: SIM115

    # ------------------------------------------------------------- append
    def append(self, payload: dict[str, Any]) -> LedgerEntry:
        with self._lock:
            seq = len(self._entries)
            body = dict(payload)
            body["seq"] = seq
            h = link_hash(self._head, body)
            entry = LedgerEntry(seq=seq, prev_hash=self._head, payload=body, entry_hash=h)
            if self._fh is not None:
                self._fh.write(canonical_json(entry.model_dump()).decode("ascii") + "\n")
                self._fh.flush()
                if self._fsync:
                    os.fsync(self._fh.fileno())
            self._entries.append(entry)
            self._head = h
            return entry

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    # ------------------------------------------------------------ queries
    @property
    def head(self) -> str:
        return self._head

    def __len__(self) -> int:
        return len(self._entries)

    def __iter__(self) -> Iterator[LedgerEntry]:
        return iter(list(self._entries))

    def tail(self, n: int) -> list[LedgerEntry]:
        return self._entries[-n:]

    # ------------------------------------------------------- verification
    def verify(self) -> tuple[bool, int | None]:
        return verify_chain(self._entries, self.segment_id)

    def merkle_root(self) -> str:
        return merkle_root([e.entry_hash for e in self._entries])

    def checkpoint(self, key: bytes) -> dict[str, str | int]:
        """HMAC-signed head anchor to publish to an external WORM store."""
        msg = f"{self.segment_id}|{len(self._entries)}|{self._head}".encode()
        return {"segment": self.segment_id, "length": len(self._entries), "head": self._head,
                "hmac_sha256": hmac.new(key, msg, hashlib.sha256).hexdigest()}

    @classmethod
    def load(cls, path: Path | str, segment_id: str = "main") -> tuple[list[LedgerEntry], tuple[bool, int | None]]:
        entries: list[LedgerEntry] = []
        with open(path, encoding="ascii") as fh:
            for line in fh:
                if line.strip():
                    entries.append(LedgerEntry.model_validate(json.loads(line)))
        return entries, verify_chain(entries, segment_id)


def verify_chain(entries: Iterable[LedgerEntry], segment_id: str) -> tuple[bool, int | None]:
    prev = genesis_hash(segment_id)
    for i, e in enumerate(entries):
        if e.seq != i or e.prev_hash != prev or e.payload.get("seq") != i:
            return False, i
        if not hmac.compare_digest(link_hash(prev, dict(e.payload)), e.entry_hash):
            return False, i
        prev = e.entry_hash
    return True, None


# --------------------------------------------------------------------------- #
# Merkle tree
# --------------------------------------------------------------------------- #

def _h(a: str, b: str) -> str:
    return hashlib.sha256(bytes.fromhex(a) + bytes.fromhex(b)).hexdigest()


def merkle_root(leaves: list[str]) -> str:
    if not leaves:
        return hashlib.sha256(b"").hexdigest()
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_h(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def merkle_proof(leaves: list[str], index: int) -> list[tuple[str, str]]:
    """Sibling path for leaf ``index``: list of (side, hash), side in {"L","R"}."""
    if not 0 <= index < len(leaves):
        raise IndexError(index)
    proof: list[tuple[str, str]] = []
    level = list(leaves)
    i = index
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sib = i ^ 1
        proof.append(("L" if sib < i else "R", level[sib]))
        level = [_h(level[k], level[k + 1]) for k in range(0, len(level), 2)]
        i //= 2
    return proof


def verify_proof(leaf: str, proof: list[tuple[str, str]], root: str) -> bool:
    h = leaf
    for side, sib in proof:
        h = _h(sib, h) if side == "L" else _h(h, sib)
    return hmac.compare_digest(h, root)
