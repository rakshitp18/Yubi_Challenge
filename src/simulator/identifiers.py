"""Synthetic (checksum-valid but fake) identifiers and their spoken renderings."""

from __future__ import annotations

import random
import string

from src.engine.tier1_rules import luhn_check_digit, verhoeff_check_digit, verhoeff_valid

_DIGIT_WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"]


def fake_card(rng: random.Random) -> str:
    prefix = rng.choice(["4", "51", "52", "37", "60", "65"])
    length = 15 if prefix == "37" else 16
    body = prefix + "".join(rng.choice(string.digits) for _ in range(length - len(prefix) - 1))
    return body + luhn_check_digit(body)


def fake_aadhaar(rng: random.Random) -> str:
    body = rng.choice("23456789") + "".join(rng.choice(string.digits) for _ in range(10))
    return body + verhoeff_check_digit(body)


def fake_non_aadhaar_12(rng: random.Random) -> str:
    """A 12-digit reference number that is *not* a valid Aadhaar (hard negative)."""
    while True:
        n = rng.choice("23456789") + "".join(rng.choice(string.digits) for _ in range(11))
        if not verhoeff_valid(n):
            return n


def fake_pan(rng: random.Random) -> str:
    letters = string.ascii_uppercase
    return (
        "".join(rng.choice(letters) for _ in range(3))
        + rng.choice("PCHFATBLJG")
        + rng.choice(letters)
        + "".join(rng.choice(string.digits) for _ in range(4))
        + rng.choice(letters)
    )


def fake_account(rng: random.Random) -> str:
    return "".join(rng.choice(string.digits) for _ in range(rng.randint(11, 16)))


def render_number(number: str, rng: random.Random) -> str:
    """Render an identifier the way an ASR transcript might contain it."""
    style = rng.random()
    if style < 0.30:
        return number
    if style < 0.55:
        return " ".join(number[i:i + 4] for i in range(0, len(number), 4))
    if style < 0.70:
        return "-".join(number[i:i + 4] for i in range(0, len(number), 4))
    if style < 0.90:
        return " ".join(_DIGIT_WORDS[int(d)] for d in number)
    # mixed: spoken first group, written rest ("four five three two 1234 ...")
    head = " ".join(_DIGIT_WORDS[int(d)] for d in number[:4])
    return head + " " + " ".join(number[i:i + 4] for i in range(4, len(number), 4))
