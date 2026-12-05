"""Policy loading, validation, compilation and atomic hot-reload.

`policies.yaml` is parsed into a pydantic model (structural validation), then
compiled into an immutable `CompiledPolicy` (all regexes compiled once). The
`PolicyStore` swaps the snapshot by a single reference assignment, so a call
session that captured snapshot N keeps using N for its whole lifetime even if
N+1 is published mid-call (per-call policy consistency invariant).

An invalid edit never replaces a valid policy: reload keeps last-known-good
and records the error (fail-safe, not fail-open).
"""

from __future__ import annotations

import hashlib
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from src.models.schemas import Severity, Speaker

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "config" / "policies.yaml"

SeverityName = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SpeakerName = Literal["agent", "customer"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class EnforcementCfg(_Strict):
    ml_halt_confidence: float = Field(ge=0.5, le=1.0)
    breaker_window_calls: int = Field(ge=1, le=100_000)
    breaker_baseline_critical_rate: float = Field(default=0.02, gt=0.0, lt=1.0)
    breaker_false_trip_alpha: float = Field(default=1e-4, gt=0.0, lt=0.5)
    breaker_critical_threshold: int | None = Field(default=None, ge=1)

    def derived_breaker_threshold(self) -> int:
        """Smallest k with P[Binomial(W, p0) >= k] <= alpha (or the pinned value)."""
        if self.breaker_critical_threshold is not None:
            return self.breaker_critical_threshold
        import math

        n, p0 = self.breaker_window_calls, self.breaker_baseline_critical_rate
        pmf = [math.comb(n, i) * p0**i * (1 - p0) ** (n - i) for i in range(n + 1)]
        tail = 1.0
        for k in range(n + 1):
            if tail <= self.breaker_false_trip_alpha:
                return max(1, k)
            tail -= pmf[k]
        return n
    breaker_cooldown_calls: int = Field(ge=1)
    breaker_halfopen_probes: int = Field(ge=1)


class CallingHoursCfg(_Strict):
    timezone_offset_minutes: int = Field(ge=-720, le=840)
    start_hour: int = Field(ge=0, le=23)
    end_hour: int = Field(ge=1, le=24)
    call_types: list[str]

    @model_validator(mode="after")
    def _window(self) -> CallingHoursCfg:
        if self.start_hour >= self.end_hour:
            raise ValueError("calling_hours.start_hour must be < end_hour")
        return self


class ProductCfg(_Strict):
    min_rate: float = Field(ge=0.0, le=100.0)
    max_rate: float = Field(ge=0.0, le=100.0)
    quotes_allowed: bool

    @model_validator(mode="after")
    def _band(self) -> ProductCfg:
        if self.min_rate > self.max_rate:
            raise ValueError("min_rate must be <= max_rate")
        return self


class DisclaimerCfg(_Strict):
    negated: list[str] = []
    affirmative: list[str] = []


class LexicalRuleCfg(_Strict):
    id: str
    category: str
    severity: SeverityName
    speaker: SpeakerName
    negatable: bool
    phrases: list[str] = Field(min_length=1)


class SecretSolicitationCfg(_Strict):
    id: str
    category: str
    severity: SeverityName
    secrets: list[str] = Field(min_length=1)
    request_verbs: list[str] = Field(min_length=1)
    window_tokens: int = Field(ge=1, le=20)
    exempt_context: list[str] = []


class PiiCfg(_Strict):
    leak_severity: SeverityName
    account_context_terms: list[str]
    allowed_masked_suffix_digits: int = Field(ge=0, le=6)


class FsmEventCfg(_Strict):
    speaker: SpeakerName
    patterns: list[str]


class PrecedenceCfg(_Strict):
    id: str
    event: str
    requires: list[str] = Field(min_length=1)
    category: str
    severity: SeverityName


class ResetCfg(_Strict):
    event: str
    clears: list[str]


class DeadlineCfg(_Strict):
    id: str
    event: str
    within_agent_turns: int = Field(ge=1)
    category: str
    severity: SeverityName


class FsmCfg(_Strict):
    events: dict[str, FsmEventCfg]
    precedence: list[PrecedenceCfg]
    resets: list[ResetCfg] = []
    deadlines: list[DeadlineCfg] = []

    @model_validator(mode="after")
    def _known_events(self) -> FsmCfg:
        known = set(self.events)
        refs: list[str] = []
        for p in self.precedence:
            refs += [p.event, *p.requires]
        for r in self.resets:
            refs += [r.event, *r.clears]
        refs += [d.event for d in self.deadlines]
        unknown = sorted(set(refs) - known)
        if unknown:
            raise ValueError(f"FSM references undeclared events: {unknown}")
        if len(known) > 62:
            raise ValueError("FSM supports at most 62 milestone events (bitmask state)")
        return self


class SemanticLabelCfg(_Strict):
    category: str
    severity: SeverityName
    speaker: SpeakerName
    # None => use the threshold the model selected on its calibration fold.
    threshold: float | None = Field(default=None, gt=0.0, lt=1.0)


class SemanticCfg(_Strict):
    context_turns: int = Field(ge=1, le=6)
    labels: dict[str, SemanticLabelCfg]


class PolicyDoc(_Strict):
    version: str
    enforcement: EnforcementCfg
    calling_hours: CallingHoursCfg
    products: dict[str, ProductCfg]
    rate_context_terms: list[str]
    negation_cues: list[str]
    negation_window_tokens: int = Field(ge=0, le=12)
    negation_scope_breakers: list[str] = []
    affirmative_idioms: list[str] = []
    disclaimers: dict[str, DisclaimerCfg] = {}

    @property
    def negated_disclaimers(self) -> dict[str, list[str]]:
        """Backward-compatible view (pre-`disclaimers` schema) used by the UI service."""
        return {cat: list(d.negated) for cat, d in self.disclaimers.items()}
    lexical_rules: list[LexicalRuleCfg]
    secret_solicitation: SecretSolicitationCfg
    pii: PiiCfg
    fsm: FsmCfg
    semantic: SemanticCfg


# --------------------------------------------------------------------------- #
# Compiled form
# --------------------------------------------------------------------------- #


_Trie = dict[str, "_Trie"]


def _phrase_trie_regex(phrases: list[str]) -> str:
    """Compile literal phrases into a prefix-factored alternation.

    Equivalent to an Aho-Corasick keyword automaton but executed inside the C
    regex engine (a pure-Python AC loop is ~50x slower per character).
    """
    trie: _Trie = {}
    for ph in phrases:
        node = trie
        for ch in ph:
            node = node.setdefault(ch, {})
        node[""] = {}

    def emit(node: _Trie) -> str:
        terminal = "" in node
        branches = [re.escape(ch) + emit(child) for ch, child in sorted(node.items()) if ch]
        if not branches:
            return ""
        body = branches[0] if len(branches) == 1 else "(?:" + "|".join(branches) + ")"
        return f"(?:{body})?" if terminal else body

    return emit(trie)


def _norm_phrase(p: str) -> str:
    # Import here to avoid a cycle; phrases are normalised with the same
    # canonicaliser as transcripts so they match the `lex` view exactly.
    from src.engine.normalize import normalize

    return normalize(p).lex


@dataclass(frozen=True)
class CompiledLexicalRule:
    id: str
    category: str
    severity: Severity
    speaker: Speaker
    negatable: bool
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class CompiledEvent:
    name: str
    bit: int
    speaker: Speaker
    patterns: tuple[re.Pattern[str], ...]


@dataclass(frozen=True)
class CompiledPolicy:
    version: str
    digest: str
    doc: PolicyDoc
    lexical_rules: tuple[CompiledLexicalRule, ...]
    secret_verb_first: re.Pattern[str]
    secret_secret_first: re.Pattern[str]
    secret_exempt: re.Pattern[str]
    negation_single: frozenset[str]
    negation_bigrams: frozenset[tuple[str, str]]
    negation_breakers: frozenset[str]
    affirmative_idioms: tuple[tuple[str, ...], ...]
    disclaimers: tuple[tuple[str, re.Pattern[str] | None, re.Pattern[str] | None], ...]
    rate_context: frozenset[str]
    rate_context_bigrams: frozenset[tuple[str, str]]
    account_context: re.Pattern[str]
    events: dict[str, CompiledEvent]
    event_bits: dict[str, int] = field(default_factory=dict)

    @property
    def id(self) -> str:
        return f"{self.version}@{self.digest[:12]}"


def _alternation(terms: list[str]) -> re.Pattern[str] | None:
    if not terms:
        return None
    return re.compile(r"\b(?:" + "|".join(re.escape(_norm_phrase(t)) for t in sorted(terms, key=len, reverse=True)) + r")\b")


def _sev(name: str) -> Severity:
    return Severity[name]


def compile_policy(raw_text: str) -> CompiledPolicy:
    data = yaml.safe_load(raw_text)
    if not isinstance(data, dict):
        raise ValueError("policy document must be a mapping")
    doc = PolicyDoc.model_validate(data)
    digest = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()

    lex_rules = []
    for r in doc.lexical_rules:
        phrases = sorted({_norm_phrase(p) for p in r.phrases if _norm_phrase(p)})
        lex_rules.append(
            CompiledLexicalRule(
                id=r.id,
                category=r.category,
                severity=_sev(r.severity),
                speaker=Speaker(r.speaker),
                negatable=r.negatable,
                pattern=re.compile(r"\b" + _phrase_trie_regex(phrases) + r"\b"),
            )
        )

    ss = doc.secret_solicitation
    secrets = sorted({_norm_phrase(s) for s in ss.secrets}, key=len, reverse=True)
    secret_alts = "|".join(re.escape(s) + (r"(?! ?code\b)" if s == "pin" else "") for s in secrets)
    verbs = "|".join(re.escape(_norm_phrase(v)) for v in sorted(ss.request_verbs, key=len, reverse=True))
    w = ss.window_tokens
    secret_verb_first = re.compile(rf"\b(?P<verb>{verbs})\b(?: \S+){{0,{w}}}? (?P<secret>{secret_alts})\b")
    secret_secret_first = re.compile(rf"\b(?P<secret>{secret_alts})\b(?: \S+){{0,{w}}}? (?P<verb>{verbs})\b")

    exempt_alts = "|".join(re.escape(_norm_phrase(e)) for e in ss.exempt_context) or r"(?!x)x"
    secret_exempt = re.compile(rf"\b(?:{exempt_alts})\b")

    neg_single = frozenset(c for c in (_norm_phrase(x) for x in doc.negation_cues) if " " not in c)
    neg_bi: frozenset[tuple[str, str]] = frozenset((c.split()[0], c.split()[1]) for c in (_norm_phrase(x) for x in doc.negation_cues) if " " in c)
    rate_terms = [_norm_phrase(t) for t in doc.rate_context_terms]
    acct = "|".join(re.escape(_norm_phrase(t)) for t in doc.pii.account_context_terms)

    events: dict[str, CompiledEvent] = {}
    for bit, (name, ev) in enumerate(sorted(doc.fsm.events.items())):
        events[name] = CompiledEvent(
            name=name,
            bit=1 << bit,
            speaker=Speaker(ev.speaker),
            patterns=tuple(re.compile(p) for p in ev.patterns),
        )

    return CompiledPolicy(
        version=doc.version,
        digest=digest,
        doc=doc,
        lexical_rules=tuple(lex_rules),
        secret_verb_first=secret_verb_first,
        secret_secret_first=secret_secret_first,
        secret_exempt=secret_exempt,
        negation_single=neg_single,
        negation_bigrams=neg_bi,
        negation_breakers=frozenset(_norm_phrase(b) for b in doc.negation_scope_breakers),
        affirmative_idioms=tuple(tuple(_norm_phrase(i).split()) for i in doc.affirmative_idioms),
        disclaimers=tuple(
            (cat, _alternation(d.negated), _alternation(d.affirmative)) for cat, d in sorted(doc.disclaimers.items())
        ),
        rate_context=frozenset(t for t in rate_terms if " " not in t),
        rate_context_bigrams=frozenset((t.split()[0], t.split()[1]) for t in rate_terms if " " in t),
        account_context=re.compile(rf"\b(?:{acct})\b"),
        events=events,
        event_bits={n: e.bit for n, e in events.items()},
    )


class PolicyStore:
    """Thread-safe holder of the live policy snapshot with mtime-based reload."""

    def __init__(self, path: Path | str = DEFAULT_POLICY_PATH) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()
        raw = self._path.read_text(encoding="utf-8")
        self._snapshot = compile_policy(raw)
        self._mtime_ns = self._path.stat().st_mtime_ns
        self.last_error: str | None = None
        self.reload_count = 0

    @classmethod
    def from_text(cls, raw_text: str) -> PolicyStore:
        obj = cls.__new__(cls)
        obj._path = Path("<memory>")
        obj._lock = threading.Lock()
        obj._snapshot = compile_policy(raw_text)
        obj._mtime_ns = 0
        obj.last_error = None
        obj.reload_count = 0
        return obj

    @property
    def path(self) -> Path:
        return self._path

    def current(self) -> CompiledPolicy:
        return self._snapshot  # single reference read: atomic under the GIL

    def reload_if_changed(self) -> bool:
        """Reload if the file changed. Returns True iff a new snapshot went live."""
        if str(self._path) == "<memory>":
            return False
        try:
            mtime = self._path.stat().st_mtime_ns
        except OSError as exc:
            self.last_error = f"stat failed: {exc}"
            return False
        if mtime == self._mtime_ns:
            return False
        with self._lock:
            self._mtime_ns = mtime
            return self._try_publish(self._path.read_text(encoding="utf-8"))

    def publish_text(self, raw_text: str) -> bool:
        with self._lock:
            return self._try_publish(raw_text)

    def _try_publish(self, raw_text: str) -> bool:
        try:
            snap = compile_policy(raw_text)
        except Exception as exc:  # noqa: BLE001 - any invalid policy keeps last-known-good
            self.last_error = f"{type(exc).__name__}: {exc}"
            return False
        self._snapshot = snap
        self.last_error = None
        self.reload_count += 1
        return True
