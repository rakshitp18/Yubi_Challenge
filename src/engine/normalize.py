"""Adversarial-robust text canonicalisation for ASR transcripts.

Every detector runs on the views produced here instead of on raw text, so an
obfuscation defeated once is defeated for every rule. Views:

* ``lex``    – canonical token stream: NFKC, zero-width/bidi stripped,
               homoglyphs folded to Latin, case-folded, apostrophes dropped,
               punctuation -> space, ASR fillers removed, letter-spaced words
               re-joined ("g u a r a n t e e d"), leetspeak folded
               ("gu4r4nt33d"), spoken numbers -> digits ("twelve point five"
               -> "12.5", "four five three two" -> "4532").
* ``digits`` – ``lex`` with separators between digit groups removed, so
               "4532 1234-5678.9012" becomes one candidate run for PII checks.

All functions are pure and total: any ``str`` input yields a result, never an
exception (property-tested in tests/test_invariants.py).
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache

# Zero-width, bidi-control, soft hyphen, word joiners, variation selectors.
_INVISIBLE = re.compile("[­͏؜ᅟᅠ឴឵᠎​-‏‪-‮⁠-⁯︀-️﻿]")

# Visually confusable non-Latin letters -> Latin (subset of Unicode TR39 that
# matters for English financial vocabulary). NFKC already folds full-width.
_CONFUSABLES: dict[str, str] = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p",
    "с": "c", "т": "t", "у": "y", "х": "x", "ѕ": "s", "і": "i", "ї": "i", "ј": "j", "ԁ": "d",
    "ԛ": "q", "ԝ": "w", "һ": "h", "ӏ": "l", "ɡ": "g",
    "А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h", "О": "o", "Р": "p", "С": "c",
    "Т": "t", "У": "y", "Х": "x", "Ѕ": "s", "І": "i", "Ј": "j",
    # Greek
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    "χ": "x", "ν": "v", "Α": "a", "Β": "b", "Ε": "e", "Ζ": "z", "Η": "h", "Ι": "i", "Κ": "k",
    "Μ": "m", "Ν": "n", "Ο": "o", "Ρ": "p", "Τ": "t", "Υ": "y", "Χ": "x",
    # Latin look-alikes / IPA
    "ı": "i", "ȷ": "j", "ł": "l", "ø": "o", "đ": "d", "ß": "ss", "æ": "ae", "œ": "oe",
}
_CONFUSABLE_TABLE = str.maketrans(_CONFUSABLES)

_LEET_TABLE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g"})
_LEET_SYMBOL_MAP = {"@": "a", "$": "s", "!": "i", "|": "l", "€": "e"}
# Only fold a symbol when it sits inside a word ("p@ssword", "gu!de"), never
# sentence punctuation ("9012!") which would inject a spurious token.
_LEET_SYMBOLS_IN_WORD = re.compile(r"(?<=[a-z])[@$!|€](?=[a-z])|(?<![a-z0-9])[@$](?=[a-z])")
_PAN_SHAPE = re.compile(r"^[a-z]{5}\d{4}[a-z]$")
_HAS_ALPHA = re.compile(r"[a-z]")
_HAS_DIGIT = re.compile(r"\d")

_APOSTROPHES = re.compile("['‘’ʼ`´]")
_NON_DECIMAL_DOT = re.compile(r"(?<!\d)\.|\.(?!\d)")
_NON_WORD = re.compile(r"[^a-z0-9.\s]+")
_WS = re.compile(r"\s+")
_DIGIT_SEP = re.compile(r"(?<=\d)[ .](?=\d)")

_FILLERS = frozenset({"um", "umm", "uh", "uhh", "uhm", "erm", "er", "hmm", "hm", "ah", "eh", "mm"})

_UNITS = {
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
    "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13,
    "fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19,
}
_TENS = {"twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90}
_SCALES = {"hundred": 100, "thousand": 1_000, "lakh": 100_000, "lakhs": 100_000, "million": 1_000_000, "crore": 10_000_000}
_REPEATERS = {"double": 2, "triple": 3}
_NUMBER_WORDS = frozenset(_UNITS) | frozenset(_TENS) | frozenset(_SCALES)


@dataclass(frozen=True, slots=True)
class NormalizedText:
    lex: str
    digits: str

    @property
    def tokens(self) -> list[str]:
        return self.lex.split()


def _fold_chars(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = _INVISIBLE.sub("", text)
    text = text.translate(_CONFUSABLE_TABLE)
    # Strip combining marks (e.g. "g̃uaranteed") after decomposition.
    if not text.isascii():
        decomposed = unicodedata.normalize("NFKD", text)
        text = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return text.casefold()


_AMOUNT_AFFIX = re.compile(r"^(?:([a-z]{1,3})(\d{3,}(?:\.\d+)?)|(\d{3,}(?:\.\d+)?)([a-z]{1,3}))$")


def _fold_leet(tok: str) -> list[str]:
    if not (_HAS_ALPHA.search(tok) and _HAS_DIGIT.search(tok)) or _PAN_SHAPE.match(tok):
        return [tok]
    m = _AMOUNT_AFFIX.match(tok)
    if m:  # "rs5000" / "5000rs" / "15000inr": unit affix on an amount, not leet.
        return [p for p in m.groups() if p]
    # Mixed alpha+digit token that is not an identifier/amount shape: leetspeak.
    return [tok.translate(_LEET_TABLE)]


def _join_letter_spacing(tokens: list[str]) -> list[str]:
    """Re-join runs of >=3 single-character tokens that are mostly letters."""
    out: list[str] = []
    i, n = 0, len(tokens)
    while i < n:
        if len(tokens[i]) == 1:
            j = i
            while j < n and len(tokens[j]) == 1:
                j += 1
            run = tokens[i:j]
            letters = sum(1 for t in run if t.isalpha())
            if len(run) >= 3 and letters * 5 >= len(run) * 3:
                joined = "".join(run)
                # A spelled-out identifier (PAN) keeps its digits; anything else is leet-folded.
                out.append(joined if _PAN_SHAPE.match(joined) else joined.translate(_LEET_TABLE))
            else:
                out.extend(run)
            i = j
        else:
            out.append(tokens[i])
            i += 1
    return out


def _join_compounds(tokens: list[str]) -> list[str]:
    """Canonicalise split spellings: "per cent" -> "percent"."""
    out: list[str] = []
    i = 0
    while i < len(tokens):
        if i + 1 < len(tokens) and tokens[i] == "per" and tokens[i + 1] == "cent":
            out.append("percent")
            i += 2
            continue
        out.append(tokens[i])
        i += 1
    return out


def _is_digit_word(tok: str) -> bool:
    return tok in _UNITS and _UNITS[tok] <= 9


def _convert_run(run: list[str]) -> list[str]:
    """Convert one maximal run of number words into digit tokens."""
    if "point" not in run and all(_is_digit_word(t) or t in _REPEATERS or t in ("oh", "o") for t in run):
        # Digit-by-digit dictation (card numbers, OTPs, phone numbers).
        digits: list[str] = []
        repeat = 1
        for t in run:
            if t in _REPEATERS:
                repeat = _REPEATERS[t]
                continue
            d = "0" if t in ("oh", "o") else str(_UNITS[t])
            digits.append(d * repeat)
            repeat = 1
        return ["".join(digits)] if digits else []

    out: list[str] = []
    total, current, have = 0, 0, False
    last_kind = ""
    i = 0

    def flush() -> None:
        nonlocal total, current, have, last_kind
        if have:
            out.append(str(total + current))
        total, current, have, last_kind = 0, 0, False, ""

    while i < len(run):
        t = run[i]
        if t == "point":
            frac: list[str] = []
            k = i + 1
            while k < len(run) and _is_digit_word(run[k]):
                frac.append(str(_UNITS[run[k]]))
                k += 1
            if frac and have:
                out.append(f"{total + current}.{''.join(frac)}")
                total, current, have, last_kind = 0, 0, False, ""
            else:
                flush()
                out.append("point")
            i = k
            continue
        if t in _UNITS:
            if last_kind in ("unit",):
                flush()
            current += _UNITS[t]
            have, last_kind = True, "unit"
        elif t in _TENS:
            if last_kind in ("unit", "tens"):
                flush()
            current += _TENS[t]
            have, last_kind = True, "tens"
        elif t in _SCALES:
            scale = _SCALES[t]
            if scale == 100:
                current = (current or 1) * 100
            else:
                total += (current or 1) * scale
                current = 0
            have, last_kind = True, "scale"
        elif t in _REPEATERS or t in ("oh", "o"):
            flush()
            out.append(t)
        i += 1
    flush()
    return out


def _words_to_digits(tokens: list[str]) -> list[str]:
    out: list[str] = []
    i, n = 0, len(tokens)
    while i < n:
        t = tokens[i]
        if t in _NUMBER_WORDS or (t in _REPEATERS and i + 1 < n and _is_digit_word(tokens[i + 1])):
            j = i
            run: list[str] = []
            while j < n:
                tj = tokens[j]
                if tj in _NUMBER_WORDS or tj in _REPEATERS:
                    run.append(tj)
                elif tj in ("point", "oh", "o", "and") and j + 1 < n and (tokens[j + 1] in _NUMBER_WORDS):
                    if tj != "and":
                        run.append(tj)
                else:
                    break
                j += 1
            out.extend(_convert_run(run))
            i = j
        else:
            out.append(t)
            i += 1
    return out


@lru_cache(maxsize=65_536)
def normalize(text: str) -> NormalizedText:
    """Return canonical views of ``text``. Pure, total, memoised."""
    s = _fold_chars(text)
    s = _APOSTROPHES.sub("", s)
    s = _LEET_SYMBOLS_IN_WORD.sub(lambda m: _LEET_SYMBOL_MAP[m.group(0)], s)
    s = s.replace("%", " percent ").replace("&", " and ")
    s = _NON_DECIMAL_DOT.sub(" ", s)
    s = _NON_WORD.sub(" ", s)
    tokens = [t for t in s.split() if t not in _FILLERS]
    tokens = _join_compounds(tokens)
    tokens = _join_letter_spacing(tokens)
    tokens = [p for t in tokens for p in _fold_leet(t)]
    tokens = _words_to_digits(tokens)
    lex = " ".join(tokens)
    digits = _DIGIT_SEP.sub("", lex)
    return NormalizedText(lex=lex, digits=digits)


_REDACT_DIGITS = re.compile(r"\d(?:[\s.\-]*\d){2,}")
_REDACT_PAN = re.compile(r"\b[a-z]{5}\s?\d{4}\s?[a-z]\b", re.IGNORECASE)
_MAX_EVIDENCE = 160


def redact(text: str) -> str:
    """Mask every run of >=3 digits and every PAN-shaped token.

    Applied to *all* evidence before it is stored in a Violation or the ledger,
    which yields the invariant: no persisted string contains 3+ consecutive
    digits of caller data (cards, Aadhaar, OTP, CVV, account numbers).
    """
    s = _REDACT_PAN.sub("[PAN]", text)
    s = _REDACT_DIGITS.sub("[NUM]", s)
    if len(s) > _MAX_EVIDENCE:
        s = s[: _MAX_EVIDENCE - 1] + "…"
    return s
