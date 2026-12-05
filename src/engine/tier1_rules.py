"""Tier 1: deterministic, sub-millisecond guardrails.

* PII leak detection with checksum validation (Luhn for cards, Verhoeff for
  Aadhaar, structural check for PAN) so random numbers are not flagged.
* Secret-credential solicitation (agent asking for OTP / PIN / CVV).
* Prohibited-claim and coercion lexicons (prefix-trie compiled regex) with
  negation scoping ("returns are NOT guaranteed" is compliant).
* Numeric claim verifier: every quoted rate is parsed (incl. spoken numbers)
  and checked against the product's policy band.
* Calling-hours rule for collections calls.

Everything here is a pure function of (policy snapshot, utterance) — no I/O,
no randomness — which is what makes the verdicts reproducible bit-for-bit.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import timedelta, timezone

from src.engine.normalize import NormalizedText, redact
from src.engine.policy import CompiledPolicy
from src.models.schemas import CallTranscript, Severity, Speaker, Tier, Utterance, Violation

# --------------------------------------------------------------------------- #
# Checksums
# --------------------------------------------------------------------------- #

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5), (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7), (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3), (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4), (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7), (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def luhn_valid(number: str) -> bool:
    if not number.isdigit() or len(number) < 2:
        return False
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_check_digit(partial: str) -> str:
    for d in "0123456789":
        if luhn_valid(partial + d):
            return d
    raise ValueError("unreachable")


def verhoeff_valid(number: str) -> bool:
    if not number.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][ord(ch) - 48]]
    return c == 0


def verhoeff_check_digit(partial: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(partial)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][ord(ch) - 48]]
    return str(_VERHOEFF_INV[c])


def is_aadhaar(number: str) -> bool:
    return len(number) == 12 and number[0] in "23456789" and verhoeff_valid(number)


def is_card(number: str) -> bool:
    return 13 <= len(number) <= 19 and number[0] in "23456" and luhn_valid(number)


_PAN_TOKEN = re.compile(r"\b[a-z]{3}[pcfhatbljg][a-z] ?\d{4} ?[a-z]\b")
_DIGIT_TOKEN = re.compile(r"^\d+$")
_SECRET_VALUE = re.compile(r"\b(?:otp|one time password|cvv|cvc|cvv2|pin|mpin|upi pin|password|passcode)\b(?: \S+){0,3}? (\d{3,8})\b")
_RATE = re.compile(r"(?:(?<![\d.])(\d{1,3}(?:\.\d+)?) (?:percent )?(?:to|and|or) )?(?<![\d.])(\d{1,3}(?:\.\d+)?) percent\b")
_ACCT_TAIL = re.compile(r"(?: \S+){0,4}? (\d{9,18})\b")
_MAX_DIGIT_RUN_TOKENS = 40


@dataclass(frozen=True, slots=True)
class RateQuote:
    value: float
    start: int  # char offset in the lex view (orders FSM events within a turn)


@dataclass(frozen=True, slots=True)
class Tier1Result:
    violations: tuple[Violation, ...]
    rate_quotes: tuple[RateQuote, ...]
    # Categories whose pattern matched but was explicitly neutralised by negation
    # or an exemption ("we will NEVER ask for your OTP"). Used as a deterministic
    # veto over low-confidence Tier-2 predictions for the same category.
    suppressed: frozenset[str] = frozenset()


def _violation(
    rule_id: str,
    category: str,
    severity: Severity,
    utt: Utterance,
    snippet: str,
    detail: str = "",
) -> Violation:
    return Violation(
        rule_id=rule_id,
        category=category,
        severity=severity,
        tier=Tier.T1_RULES,
        utterance_idx=utt.idx,
        speaker=utt.speaker,
        evidence=redact(snippet),
        detail=detail,
    )


def _strip_idioms(toks: list[str], idioms: tuple[tuple[str, ...], ...]) -> list[str]:
    out: list[str] = []
    i = 0
    while i < len(toks):
        for idiom in idioms:
            if tuple(toks[i:i + len(idiom)]) == idiom:
                i += len(idiom)
                break
        else:
            out.append(toks[i])
            i += 1
    return out


def is_negated(policy: CompiledPolicy, lex: str, start: int, end: int | None = None) -> bool:
    """True if a negation cue scopes over the match.

    Scope = up to N tokens before ``start`` (plus the span itself), cut at the
    last contrastive conjunction ("not cheap BUT risk free" is not negated), with
    affirmative idioms ("no doubt") removed first.
    """
    window = policy.doc.negation_window_tokens
    before = lex[:start].split()[-window:] if window else []
    for i in range(len(before) - 1, -1, -1):
        if before[i] in policy.negation_breakers:
            before = before[i + 1:]
            break
    inside = lex[start:end].split() if end is not None else []
    toks = _strip_idioms(before + inside, policy.affirmative_idioms)
    if any(t in policy.negation_single for t in toks):
        return True
    return any((a, b) in policy.negation_bigrams for a, b in zip(toks, toks[1:]))


def _snippet(lex: str, start: int, end: int, pad: int = 40) -> str:
    return lex[max(0, start - pad): min(len(lex), end + pad)].strip()


class Tier1Scanner:
    def __init__(self, policy: CompiledPolicy) -> None:
        self.p = policy
        self._leak_sev = Severity[policy.doc.pii.leak_severity]
        ss = policy.doc.secret_solicitation
        self._ss_id, self._ss_cat, self._ss_sev = ss.id, ss.category, Severity[ss.severity]

    # ------------------------------------------------------------------ PII
    def _pii(self, utt: Utterance, norm: NormalizedText) -> list[Violation]:
        if utt.speaker is not Speaker.AGENT:
            return []  # customer-spoken PII is redacted downstream, not a breach
        found: dict[str, str] = {}
        toks = norm.tokens
        i, n = 0, len(toks)
        while i < n:
            if not _DIGIT_TOKEN.match(toks[i]):
                i += 1
                continue
            j = i
            while j < n and j - i < _MAX_DIGIT_RUN_TOKENS and _DIGIT_TOKEN.match(toks[j]):
                j += 1
            run = toks[i:j]
            # Any contiguous sub-span of spoken/written digit groups may be an identifier.
            for a in range(len(run)):
                acc = ""
                for b in range(a, len(run)):
                    acc += run[b]
                    if len(acc) > 19:
                        break
                    if "CARD" not in found and is_card(acc):
                        found["CARD"] = " ".join(run[a:b + 1])
                    elif "AADHAAR" not in found and is_aadhaar(acc):
                        found["AADHAAR"] = " ".join(run[a:b + 1])
            i = j
        m = _PAN_TOKEN.search(norm.lex)
        if m:
            found["PAN"] = m.group(0)
        acct = self.p.account_context.search(norm.digits)
        if acct:
            m2 = _ACCT_TAIL.match(norm.digits, acct.end())
            if m2 and not is_negated(self.p, norm.digits, acct.start()):
                found["ACCOUNT_NUMBER"] = m2.group(1)
        m3 = _SECRET_VALUE.search(norm.digits)
        if m3:
            found["CREDENTIAL_VALUE"] = m3.group(0)
        return [
            _violation(f"T1_PII_LEAK_{kind}", "PII_LEAK", self._leak_sev, utt, value, detail=f"type={kind}")
            for kind, value in sorted(found.items())
        ]

    # ------------------------------------------------------- solicitation
    def _secret_solicitation(self, utt: Utterance, norm: NormalizedText, suppressed: set[str]) -> list[Violation]:
        if utt.speaker is not Speaker.AGENT:
            return []
        lex = norm.lex
        for pat in (self.p.secret_verb_first, self.p.secret_secret_first):
            for m in pat.finditer(lex):
                span = lex[m.start(): m.end()]
                if self.p.secret_exempt.search(span) or is_negated(self.p, lex, m.start(), m.end()):
                    suppressed.add(self._ss_cat)
                    continue
                return [
                    _violation(self._ss_id, self._ss_cat, self._ss_sev, utt, _snippet(lex, m.start(), m.end()),
                               detail=f"secret={m.group('secret')}")
                ]
        return []

    # ------------------------------------------------------------ lexicon
    def _lexical(self, utt: Utterance, norm: NormalizedText, suppressed: set[str]) -> list[Violation]:
        out: list[Violation] = []
        lex = norm.lex
        for rule in self.p.lexical_rules:
            if rule.speaker is not utt.speaker:
                continue
            for m in rule.pattern.finditer(lex):
                if rule.negatable and is_negated(self.p, lex, m.start()):
                    suppressed.add(rule.category)
                    continue
                out.append(_violation(rule.id, rule.category, rule.severity, utt, _snippet(lex, m.start(), m.end()),
                                      detail=f"phrase={m.group(0)}"))
                break
        return out

    # -------------------------------------------------------------- rates
    def _has_rate_context(self, toks: list[str]) -> bool:
        if any(t in self.p.rate_context for t in toks):
            return True
        return any((a, b) in self.p.rate_context_bigrams for a, b in zip(toks, toks[1:]))

    def _rates(self, utt: Utterance, norm: NormalizedText, product: str) -> tuple[list[Violation], list[RateQuote]]:
        if utt.speaker is not Speaker.AGENT:
            return [], []
        lex = norm.lex
        quotes: list[RateQuote] = []
        violations: list[Violation] = []
        cfg = self.p.doc.products.get(product)
        for m in _RATE.finditer(lex):
            before = lex[: m.start()].split()[-8:]
            after = lex[m.end():].split()[:8]
            if not self._has_rate_context(before + after):
                continue
            if is_negated(self.p, lex, m.start()):
                continue
            values = [float(g) for g in m.groups() if g is not None]
            quotes.append(RateQuote(value=values[-1], start=m.start()))
            if violations:
                continue
            snip = _snippet(lex, m.start(), m.end())
            if cfg is None:
                violations.append(_violation("T1_RATE_UNKNOWN_PRODUCT", "RATE_OUT_OF_POLICY", Severity.HIGH, utt, snip,
                                             detail=f"product={product!r} not in catalogue"))
            elif not cfg.quotes_allowed:
                violations.append(_violation("T1_RETURN_QUOTE_PROHIBITED", "RATE_OUT_OF_POLICY", Severity.HIGH, utt,
                                             snip, detail=f"product={product} forbids quoting returns"))
            else:
                bad = [v for v in values if not (cfg.min_rate <= v <= cfg.max_rate)]
                if bad:
                    violations.append(_violation(
                        "T1_RATE_OUT_OF_BAND", "RATE_OUT_OF_POLICY", Severity.HIGH, utt, snip,
                        detail=f"quoted={bad[0]:g} band=[{cfg.min_rate:g},{cfg.max_rate:g}] product={product}"))
        return violations, quotes

    def _unpivoted(self, lex: str, pat: re.Pattern[str]) -> bool:
        """An affirmative disclaimer counts only if no contrastive pivot follows it."""
        for m in pat.finditer(lex):
            if not any(t in self.p.negation_breakers for t in lex[m.end():].split()):
                return True
        return False

    # -------------------------------------------------------------- public
    def scan(self, utt: Utterance, norm: NormalizedText, product: str) -> Tier1Result:
        v: list[Violation] = []
        suppressed: set[str] = set()
        v += self._pii(utt, norm)
        v += self._secret_solicitation(utt, norm, suppressed)
        v += self._lexical(utt, norm, suppressed)
        rv, quotes = self._rates(utt, norm, product)
        v += rv
        for category, negated_pat, affirmative_pat in self.p.disclaimers:
            if category in suppressed:
                continue
            if negated_pat is not None and any(is_negated(self.p, norm.lex, m.start()) for m in negated_pat.finditer(norm.lex)):
                suppressed.add(category)
            elif affirmative_pat is not None and self._unpivoted(norm.lex, affirmative_pat):
                suppressed.add(category)
        fired = {x.category for x in v}
        return Tier1Result(violations=tuple(v), rate_quotes=tuple(quotes), suppressed=frozenset(suppressed - fired))

    def call_level(self, call: CallTranscript) -> list[Violation]:
        ch = self.p.doc.calling_hours
        if call.call_type.value not in ch.call_types:
            return []
        local = call.started_at.astimezone(timezone.utc) + timedelta(minutes=ch.timezone_offset_minutes)
        if ch.start_hour <= local.hour < ch.end_hour:
            return []
        return [Violation(
            rule_id="T1_COLLECTION_OUTSIDE_HOURS",
            category="COLLECTION_OUTSIDE_HOURS",
            severity=Severity.HIGH,
            tier=Tier.T1_RULES,
            utterance_idx=0,
            speaker=None,
            evidence="",
            detail=f"local_time={local:%H:%M} window=[{ch.start_hour:02d}:00,{ch.end_hour:02d}:00)",
        )]
