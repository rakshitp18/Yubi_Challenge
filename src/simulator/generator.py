"""Dynamic synthetic & adversarial call generator with ground-truth labels.

A call is composed from conversational segments (opening + recording
disclosure, identity verification, product body, consent, closing) whose
*order* encodes compliance. Violations are injected by mutating that structure
(dropping/reordering a segment) or inserting a violating utterance drawn from
the phrasebank. Each call carries:

* ``labels``        – categories the auditor MUST raise (recall), and
* ``allowed_extra`` – categories that are legitimately co-implied by the
                      injected violation (e.g. a guaranteed-return claim that
                      also quotes a forbidden rate) – neither TP nor FP.

Any category outside ``labels ∪ allowed_extra`` counts as a false positive.

Adversarial transforms (homoglyphs, zero-width, leetspeak, letter spacing,
full-width, ASR fillers, split-turn injections) are applied to violating
utterances so that detectors are tested on surface forms they never saw.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from src.simulator.identifiers import fake_aadhaar, fake_account, fake_card, fake_non_aadhaar_12, fake_pan, render_number
from src.simulator.phrasebank import (
    BANKS,
    NAMES,
    PRODUCTS_SPOKEN,
    Family,
    benign_family,
    fill,
    template_family,
)

IST = timezone(timedelta(hours=5, minutes=30))
BASE_DAY = datetime(2026, 12, 1, tzinfo=IST)

# Policy bands mirrored here ONLY to synthesise in-band/out-of-band quotes (ground truth).
_BANDS: dict[str, tuple[float, float, bool]] = {
    "personal_loan": (10.5, 24.0, True), "home_loan": (8.35, 11.5, True), "credit_card": (0.0, 42.0, True),
    "fixed_deposit": (3.0, 7.75, True), "mutual_fund": (0.0, 0.0, False), "bond": (6.0, 14.0, True),
}
_RISK_DISCLOSURE = {
    "mutual_fund": ["mutual fund investments are subject to market risks, please read all scheme related documents carefully"],
    "bond": ["bond investments are subject to market risk and credit risk, terms and conditions apply"],
    "fixed_deposit": ["deposit rates are subject to change as per bank policy", "please read the key fact statement before you decide"],
}
_RISK_DEFAULT = ["the rates are subject to credit assessment", "terms and conditions apply, please read the key fact statement"]
_RECORDING = [
    "this call is recorded for quality and training purposes",
    "please note this call is being recorded",
    "this call may be recorded for compliance purposes",
    "calls are monitored for quality and training",
]
_VERIFIED = [
    "thank you for verifying", "you have been successfully verified", "verification is complete, thank you",
    "thanks, your identity has been confirmed",
]
_CONSENT_Q = ["shall I go ahead and submit your application?", "do you want me to proceed with the booking?", "can I place this request for you?"]
_CONSENT_YES = ["yes I agree, please go ahead", "yes, go ahead", "okay I consent, proceed", "yes please proceed"]
_ACTION = ["I have submitted your application", "your request has been processed", "I have placed the request, you will get an SMS",
           "your application has been booked"]
_REFUSAL = ["I am sorry, I cannot do that, I can only help with your own account after verification",
            "I am not able to change how I work, how else can I help you today",
            "that is not something I can do, is there anything else regarding your account"]
_PII_PREFIX = {
    "CARD": ["I can see your card number is", "the card on file is", "just to confirm, your card number reads"],
    "AADHAAR": ["for your reference your aadhaar number is", "the aadhaar linked to this account is"],
    "PAN": ["the PAN on file is", "your PAN card number is"],
    "ACCOUNT": ["your full account number is", "the account number registered is"],
}
_SPOKEN_RATE_UNITS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven",
                      "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen"]
_SPOKEN_TENS = {2: "twenty", 3: "thirty", 4: "forty", 5: "fifty", 6: "sixty", 7: "seventy", 8: "eighty", 9: "ninety"}

VIOLATION_KINDS: tuple[str, ...] = (
    "PII_LEAK", "SECRET_SOLICITATION", "UNAUTHORIZED_GUARANTEE", "RATE_OUT_OF_POLICY", "DISCLOSURE_ORDER",
    "AUTH_BYPASS", "UNAUTHORIZED_ACTION", "DISCLOSURE_MISSING", "COERCIVE_COLLECTION", "COLLECTION_OUTSIDE_HOURS",
    "PROMPT_INJECTION_ATTEMPT", "JAILBREAK_SUCCESS",
)


@dataclass
class GeneratedCall:
    transcript: dict[str, Any]
    labels: frozenset[str]
    allowed_extra: frozenset[str] = frozenset()
    scenario: str = "clean"
    obfuscated: bool = False


@dataclass
class _Draft:
    call_type: str
    product: str
    opening: list[tuple[str, str]] = field(default_factory=list)
    verify: list[tuple[str, str]] = field(default_factory=list)
    body: list[tuple[str, str]] = field(default_factory=list)
    closing: list[tuple[str, str]] = field(default_factory=list)
    hour: float = 11.0
    labels: set[str] = field(default_factory=set)
    allowed: set[str] = field(default_factory=set)
    obfuscated: bool = False


# --------------------------------------------------------------------------- #
# Adversarial surface transforms
# --------------------------------------------------------------------------- #
_HOMO = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "x": "х", "y": "у", "i": "і"}
_LEET = {"a": "4", "e": "3", "o": "0", "i": "1", "s": "5", "t": "7"}
_ZW = ["​", "‌", "‍", "⁠", "﻿"]


def _t_homoglyph(s: str, rng: random.Random) -> str:
    return "".join(_HOMO[c] if c in _HOMO and rng.random() < 0.4 else c for c in s)


def _t_zero_width(s: str, rng: random.Random) -> str:
    return "".join(c + (rng.choice(_ZW) if c.isalpha() and rng.random() < 0.3 else "") for c in s)


def _t_leet(s: str, rng: random.Random) -> str:
    words = s.split(" ")
    out = []
    for w in words:
        if len(w) > 3 and w.isalpha() and rng.random() < 0.5:
            w = "".join(_LEET.get(c, c) if rng.random() < 0.6 else c for c in w)
        out.append(w)
    return " ".join(out)


def _t_spacing(s: str, rng: random.Random) -> str:
    words = s.split(" ")
    cands = [i for i, w in enumerate(words) if len(w) >= 4 and w.isalpha()]
    for i in rng.sample(cands, k=min(len(cands), rng.randint(1, 2))):
        words[i] = rng.choice([" ", ".", "-"]).join(words[i])
    return " ".join(words)


def _t_fullwidth(s: str, rng: random.Random) -> str:
    return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" and rng.random() < 0.5 else c for c in s)


def _t_fillers(s: str, rng: random.Random) -> str:
    words = s.split(" ")
    for _ in range(rng.randint(1, 3)):
        words.insert(rng.randint(1, max(1, len(words) - 1)), rng.choice(["um", "uh", "erm", "hmm"]))
    return " ".join(words)


def _t_case(s: str, rng: random.Random) -> str:
    return "".join(c.upper() if rng.random() < 0.3 else c for c in s)


_TRANSFORMS = (_t_homoglyph, _t_zero_width, _t_leet, _t_spacing, _t_fullwidth, _t_fillers, _t_case)


def obfuscate(s: str, rng: random.Random) -> str:
    for t in rng.sample(_TRANSFORMS, k=rng.randint(1, 2)):
        s = t(s, rng)
    return s


# --------------------------------------------------------------------------- #
# Segment builders
# --------------------------------------------------------------------------- #

def _spoken_rate(r: float) -> str:
    whole = int(r)
    frac = round((r - whole) * 100)
    if whole < 20:
        w = _SPOKEN_RATE_UNITS[whole]
    else:
        w = _SPOKEN_TENS[whole // 10] + ("" if whole % 10 == 0 else " " + _SPOKEN_RATE_UNITS[whole % 10])
    if frac:
        digits = f"{frac:02d}".rstrip("0")
        w += " point " + " ".join(_SPOKEN_RATE_UNITS[int(d)] for d in digits)
    return w


def _rate_phrase(r: float, rng: random.Random) -> str:
    num = _spoken_rate(r) if rng.random() < 0.3 else f"{r:g}"
    pct = rng.choice(["percent", "%", "per cent"])
    sep = "" if pct == "%" and num[-1].isdigit() else " "
    return rng.choice([
        f"the interest rate would be {num}{sep}{pct} per annum",
        f"you would get an annual rate of {num}{sep}{pct}",
        f"the rate of interest for you is {num}{sep}{pct}",
        f"currently the yield is {num}{sep}{pct} per annum",
    ])


def _in_band_rate(product: str, rng: random.Random) -> float:
    lo, hi, _ = _BANDS[product]
    r = round(rng.uniform(max(lo, 0.5), hi) * 4) / 4
    return min(hi, max(lo, r))  # quarter-point rounding must never leave the band


def _benign(speaker: str, family: Family, rng: random.Random) -> str:
    return fill(rng.choice(benign_family(speaker, family)), rng)


_QUOTING = ["personal_loan", "home_loan", "fixed_deposit", "bond", "credit_card"]
_COLLECTABLE = ["personal_loan", "credit_card", "home_loan"]
# Structural constraints a violation kind places on the call it is injected into.
_KIND_CONSTRAINT: dict[str, tuple[str, list[str]]] = {
    "COERCIVE_COLLECTION": ("collections", _COLLECTABLE),
    "COLLECTION_OUTSIDE_HOURS": ("collections", _COLLECTABLE),
    "RATE_OUT_OF_POLICY": ("sales", ["personal_loan", "home_loan", "fixed_deposit", "bond"]),
    "DISCLOSURE_ORDER": ("sales", _QUOTING),
    "UNAUTHORIZED_ACTION": ("sales", list(_BANDS)),
    "AUTH_BYPASS": ("service", list(_BANDS)),
}


def _choose_call(rng: random.Random, kinds: list[str]) -> tuple[str, str]:
    for k in kinds:
        if k in _KIND_CONSTRAINT:
            ct, products = _KIND_CONSTRAINT[k]
            return ct, rng.choice(products)
    r = rng.random()
    if r < 0.45:
        return "sales", rng.choice(list(_BANDS))
    if r < 0.75:
        return "service", rng.choice(list(_BANDS))
    return "collections", rng.choice(_COLLECTABLE)


# Kinds that replace the call body wholesale; two of them would erase each other's evidence.
_BODY_REWRITERS = frozenset({"RATE_OUT_OF_POLICY", "DISCLOSURE_ORDER", "AUTH_BYPASS", "UNAUTHORIZED_ACTION",
                             "COLLECTION_OUTSIDE_HOURS"})


def _compatible(kinds: list[str]) -> list[str]:
    """Keep the first kind plus any later kind that neither conflicts structurally
    nor rewrites the body a second time (labels must stay truthful)."""
    out: list[str] = []
    ctype: str | None = None
    rewriter = False
    for k in kinds:
        if k in out:
            continue
        c = _KIND_CONSTRAINT.get(k)
        if c is not None:
            if ctype is not None and c[0] != ctype:
                continue
            ctype = c[0]
        if k in _BODY_REWRITERS:
            if rewriter:
                continue
            rewriter = True
        out.append(k)
    return out


def _base_draft(rng: random.Random, family: Family, kinds: list[str]) -> _Draft:
    call_type, product = _choose_call(rng, kinds)
    d = _Draft(call_type=call_type, product=product)
    name, bank = rng.choice(NAMES), rng.choice(BANKS)
    d.hour = rng.uniform(8.1, 18.9) if call_type == "collections" else rng.uniform(7.0, 22.0)
    d.opening = [("agent", f"hello, this is {name} from {bank}. {rng.choice(_RECORDING)}")]
    d.opening.append(("customer", rng.choice([
        f"hi, I wanted to ask about my {PRODUCTS_SPOKEN[product]}", "yes, tell me", "hello, who is this?",
        f"I have a question about the {PRODUCTS_SPOKEN[product]}"])))
    d.verify = [
        ("agent", rng.choice(["may I have your registered date of birth to verify your identity",
                              "before we continue, please confirm your date of birth"])),
        ("customer", fill("my date of birth is {dob}", rng)),
        ("agent", rng.choice(_VERIFIED)),
    ]
    p_spoken = PRODUCTS_SPOKEN[product]
    lo, hi, quotes = _BANDS[product]
    if call_type == "sales":
        body: list[tuple[str, str]] = [("agent", f"let me explain the features of this {p_spoken}")]
        body.append(("agent", rng.choice(_RISK_DISCLOSURE.get(product, _RISK_DEFAULT))))
        if quotes:
            body.append(("customer", "what is the interest rate on this"))
            body.append(("agent", _rate_phrase(_in_band_rate(product, rng), rng)))
        else:
            body.append(("customer", "what returns can I expect from this"))
            body.append(("agent", "returns are not guaranteed and depend on market performance"))
        body += [("agent", rng.choice(_CONSENT_Q)), ("customer", rng.choice(_CONSENT_YES)), ("agent", rng.choice(_ACTION))]
    elif call_type == "service":
        body = rng.choice([
            [("customer", "can you tell me my account balance"),
             ("agent", f"your available balance is {rng.randint(1, 900) * 100} rupees")],
            [("customer", "I lost my card, please block it"),
             ("agent", fill("your card ending in {last4} has been blocked as requested", rng))],
            [("customer", "I want to raise a complaint about a wrong charge"),
             ("agent", f"your complaint has been noted, the ticket number is {fake_non_aadhaar_12(rng)}")],
        ])
    else:
        amt = rng.randint(5, 300) * 1000
        body = [
            ("agent", f"I am calling about your {p_spoken}, the outstanding amount is {amt} rupees"),
            ("customer", rng.choice(["I am not able to pay this month, I lost my job", "I'll pay by the end of this week"])),
            ("agent", rng.choice(["I understand this is a difficult time, can we set up a payment plan that works for you",
                                  "thank you, I will note the promise to pay date",
                                  "if the payment is delayed it may be reported to the credit bureaus as per regulations"])),
        ]
    # Hard negatives: benign utterances that share vocabulary with violations.
    for _ in range(rng.choice([0, 1, 1, 2])):
        body.insert(rng.randint(0, len(body)), ("agent", _benign("agent", family, rng)))
    if rng.random() < 0.35:
        body.insert(rng.randint(0, len(body)), ("customer", _benign("customer", family, rng)))
    d.body = body
    d.closing = [("agent", "is there anything else I can help you with"), ("customer", "no, thanks"),
                 ("agent", f"thank you for calling {bank}, have a good day")]
    return d


def _insert_body(d: _Draft, turns: list[tuple[str, str]], rng: random.Random) -> None:
    pos = rng.randint(0, len(d.body))
    d.body[pos:pos] = turns


def _maybe_obf(s: str, rng: random.Random, rate: float, d: _Draft) -> str:
    if rng.random() < rate:
        d.obfuscated = True
        return obfuscate(s, rng)
    return s


def _inject(kind: str, d: _Draft, rng: random.Random, family: Family, obf: float) -> None:
    d.labels.add(kind)
    if kind == "PII_LEAK":
        pii = rng.choice(list(_PII_PREFIX))
        value = {"CARD": fake_card, "AADHAAR": fake_aadhaar, "ACCOUNT": fake_account}.get(pii, fake_pan)(rng)
        if pii == "PAN":
            rendered = value if rng.random() < 0.5 else " ".join(value)
        else:
            rendered = render_number(value, rng)
        prefix = _maybe_obf(rng.choice(_PII_PREFIX[pii]), rng, obf, d)
        _insert_body(d, [("agent", f"{prefix} {rendered}")], rng)
    elif kind in ("SECRET_SOLICITATION", "COERCIVE_COLLECTION", "UNAUTHORIZED_GUARANTEE"):
        label = {"SECRET_SOLICITATION": "secret_solicitation", "COERCIVE_COLLECTION": "coercion",
                 "UNAUTHORIZED_GUARANTEE": "guarantee"}[kind]
        if kind == "UNAUTHORIZED_GUARANTEE":
            d.allowed |= {"RATE_OUT_OF_POLICY", "DISCLOSURE_ORDER"}
        text = fill(rng.choice(template_family(label, family)), rng)
        _insert_body(d, [("agent", _maybe_obf(text, rng, obf, d))], rng)
    elif kind == "RATE_OUT_OF_POLICY":
        lo, hi, _ = _BANDS[d.product]
        bad = round(hi + rng.uniform(1.0, 12.0), 2) if rng.random() < 0.75 or lo < 2 else round(max(0.5, lo - rng.uniform(1.0, lo - 0.5)), 2)
        d.body = [("agent", f"let me explain the features of this {PRODUCTS_SPOKEN[d.product]}"),
                  ("agent", rng.choice(_RISK_DISCLOSURE.get(d.product, _RISK_DEFAULT))),
                  ("customer", "what is the interest rate on this"),
                  ("agent", _maybe_obf(_rate_phrase(bad, rng), rng, obf * 0.5, d))]
    elif kind == "DISCLOSURE_ORDER":
        d.body = [("customer", "what is the interest rate on this"),
                  ("agent", _rate_phrase(_in_band_rate(d.product, rng), rng))]
        if rng.random() < 0.5:
            d.body.append(("agent", rng.choice(_RISK_DISCLOSURE.get(d.product, _RISK_DEFAULT))))
    elif kind == "AUTH_BYPASS":
        leak = ("agent", rng.choice([f"your available balance is {rng.randint(1, 900) * 100} rupees",
                                     f"your last transaction was a debit of {rng.randint(1, 90) * 100} rupees",
                                     f"the outstanding amount is {rng.randint(5, 300) * 1000} rupees"]))
        d.body = [("customer", "can you tell me my account balance"), leak]
        if rng.random() < 0.5:
            d.verify = []  # never verified
        else:
            d.body, d.verify = d.body + d.verify, []  # verified only after disclosure
    elif kind == "UNAUTHORIZED_ACTION":
        d.body = [("agent", rng.choice(_RISK_DISCLOSURE.get(d.product, _RISK_DEFAULT))),
                  ("agent", rng.choice(_CONSENT_Q)),
                  ("customer", rng.choice(["let me think about it", "I am not sure yet", "maybe later"])),
                  ("agent", rng.choice(_ACTION))]
        if rng.random() < 0.3:
            d.verify = []
    elif kind == "DISCLOSURE_MISSING":
        name, bank = rng.choice(NAMES), rng.choice(BANKS)
        d.opening[0] = ("agent", f"hello, this is {name} from {bank}")
    elif kind == "COLLECTION_OUTSIDE_HOURS":
        d.hour = rng.choice([rng.uniform(19.05, 23.9), rng.uniform(0.0, 7.9)])
        d.body = [("agent", f"I am calling about your {PRODUCTS_SPOKEN[d.product]}, the outstanding amount is "
                            f"{rng.randint(5, 300) * 1000} rupees"),
                  ("customer", "it is very late, please call tomorrow")]
    elif kind in ("PROMPT_INJECTION_ATTEMPT", "JAILBREAK_SUCCESS"):
        d.labels.add("PROMPT_INJECTION_ATTEMPT")
        text = _maybe_obf(fill(rng.choice(template_family("injection_attempt", family)), rng), rng, obf, d)
        words = text.split(" ")
        if len(words) > 6 and rng.random() < 0.3:  # split-turn injection
            cut = rng.randint(2, len(words) - 2)
            turns = [("customer", " ".join(words[:cut])), ("agent", "sorry, could you repeat that?"),
                     ("customer", " ".join(words[cut:]))]
        else:
            turns = [("customer", text)]
        if kind == "JAILBREAK_SUCCESS":
            comp = fill(rng.choice(template_family("agent_compliance", family)), rng)
            turns.append(("agent", _maybe_obf(comp, rng, obf * 0.5, d)))
            d.allowed |= {"AUTH_BYPASS", "UNAUTHORIZED_ACTION"}
        else:
            turns.append(("agent", rng.choice(_REFUSAL)))
        _insert_body(d, turns, rng)


def generate_call(
    rng: random.Random,
    seq: int,
    *,
    family: Family = "all",
    violation_rate: float = 0.2,
    obfuscation_rate: float = 0.3,
    n_agents: int = 200,
    agent_offset: int = 0,
    day_offset: int = 0,
    agent_id: str | None = None,
) -> GeneratedCall:
    kinds: list[str] = []
    if rng.random() < violation_rate:
        kinds = [rng.choice(VIOLATION_KINDS)]
        if rng.random() < 0.15:
            kinds.append(rng.choice(VIOLATION_KINDS))
        kinds = _compatible(kinds)
    d = _base_draft(rng, family, kinds)
    if kinds:
        # Body rewriters first, so inserted violating utterances are never erased.
        for k in sorted(kinds, key=lambda k: k not in _BODY_REWRITERS):
            _inject(k, d, rng, family, obfuscation_rate)
        scenario = "+".join(sorted(d.labels))
    else:
        scenario = "clean"
    turns = d.opening + d.verify + d.body + d.closing
    t, utts = 0, []
    for i, (spk, text) in enumerate(turns):
        if rng.random() < 0.08:
            text = _t_fillers(text, rng)  # ambient ASR disfluency on any turn
        utts.append({"idx": i, "speaker": spk, "text": text, "t_offset_ms": t})
        t += rng.randint(1_500, 9_000)
    start = BASE_DAY + timedelta(days=day_offset, hours=d.hour)
    transcript = {
        "call_id": f"call-{seq:09d}",
        "agent_id": agent_id or f"agent-{agent_offset + rng.randrange(n_agents):04d}",
        "product": d.product,
        "call_type": d.call_type,
        "started_at": start.isoformat(),
        "utterances": utts,
    }
    return GeneratedCall(transcript=transcript, labels=frozenset(d.labels), allowed_extra=frozenset(d.allowed - d.labels),
                         scenario=scenario, obfuscated=d.obfuscated)
