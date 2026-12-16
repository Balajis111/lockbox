"""Password generation, strength estimation, breach lookup and vault audit."""

from __future__ import annotations

import hashlib
import math
import re
import secrets
import string
import time
import urllib.request
from collections import defaultdict
from dataclasses import dataclass

from .vault import Entry

SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"
OLD_AFTER_DAYS = 365
WEAK_BELOW_BITS = 50
BITS_PER_WORD = 12.9  # one random word from a 7,776-word Diceware list
BREACH_API = "https://api.pwnedpasswords.com/range/"

COMMON_WORDS = (
    "password passwd letmein welcome admin login qwerty asdfgh zxcvbn iloveyou monkey dragon "
    "football baseball cricket master sunshine princess shadow superman batman trustno secret "
    "hello freedom whatever michael jordan google india summer winter spring autumn"
).split()
SEQUENCES = (string.ascii_lowercase, string.digits, "qwertyuiop", "asdfghjkl", "zxcvbnm")
LEET = str.maketrans("@4301!$57", "aaeoiisst")


def generate(length: int = 20, symbols: bool = True) -> str:
    """Random password with at least one character from every group."""
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        groups.append(SYMBOLS)
    if not 8 <= length <= 128:
        raise ValueError("Length must be between 8 and 128.")
    alphabet = "".join(groups)
    # Redrawing the whole password keeps every valid result equally likely,
    # which forcing one character per group into place would not.
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in group for c in candidate) for group in groups):
            return candidate


@dataclass(frozen=True)
class Strength:
    bits: float
    label: str
    advice: tuple[str, ...]


def strength(password: str) -> Strength:
    """Estimate guessing difficulty in bits.

    A heuristic: brute-force entropy, with predictable parts counted as roughly
    one character each. It can overrate a password, never prove one is safe.
    """
    if not password:
        return Strength(0, "Empty", ("Enter a password.",))

    pool = 0
    for group in (string.ascii_lowercase, string.ascii_uppercase, string.digits):
        if any(c in group for c in password):
            pool += len(group)
    if any(c not in string.ascii_letters + string.digits for c in password):
        pool += 33

    advice = []
    effective = float(len(password))
    lowered = password.lower()

    plain = lowered.translate(LEET)
    words = [w for w in COMMON_WORDS if w in lowered or w in plain]
    if words:
        effective -= sum(len(w) - 1.5 for w in words)
        advice.append("Avoid common words, even with letters swapped for symbols.")

    in_sequence = _sequence_characters(lowered)
    if in_sequence:
        effective -= in_sequence * 0.8
        advice.append("Avoid sequences such as 1234 or qwerty.")

    repeats = sum(len(run[0]) - 1 for run in re.finditer(r"(.)\1{2,}", password))
    if repeats:
        effective -= repeats * 0.8
        advice.append("Avoid repeated characters.")

    if len(password) < 12:
        advice.append("Use at least 12 characters.")

    bits = max(1.0, effective) * math.log2(max(pool, 2))
    parts = re.split(r"[ ._-]+", password)
    if len(parts) >= 3 and all(part.isalpha() for part in parts):
        # A passphrase is guessed word by word, not letter by letter.
        bits = min(bits, len(parts) * BITS_PER_WORD)
    for limit, label in ((30, "Very weak"), (WEAK_BELOW_BITS, "Weak"), (75, "Fair"), (100, "Strong")):
        if bits < limit:
            return Strength(bits, label, tuple(advice))
    return Strength(bits, "Excellent", tuple(advice))


def _sequence_characters(text: str) -> int:
    """Count characters sitting inside a run of 4 or more from a known sequence."""
    marked = set()
    for start in range(len(text) - 3):
        chunk = text[start : start + 4]
        if any(chunk in seq or chunk in seq[::-1] for seq in SEQUENCES):
            marked.update(range(start, start + 4))
    return len(marked)


def breach_count(password: str, timeout: float = 10) -> int:
    """How many times a password appears in the Have I Been Pwned corpus.

    Uses k-anonymity: only the first 5 hex digits of the SHA-1 hash are sent and
    the match is done here. SHA-1 is what the service indexes by; it does not
    protect anything in this application.
    """
    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    request = urllib.request.Request(
        BREACH_API + prefix,
        headers={"User-Agent": "password-breach-check", "Add-Padding": "true"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        for line in response.read().decode("ascii").splitlines():
            candidate, _, count = line.partition(":")
            if candidate == suffix:
                return int(count)
    return 0


@dataclass(frozen=True)
class Finding:
    entry: Entry
    problem: str


def audit(entries: list[Entry], now: float | None = None) -> list[Finding]:
    """Offline check for weak, reused and old passwords."""
    now = time.time() if now is None else now
    findings = []
    by_password = defaultdict(list)
    for entry in entries:
        if not entry.password:
            continue
        by_password[entry.password].append(entry)
        result = strength(entry.password)
        if result.bits < WEAK_BELOW_BITS:
            findings.append(Finding(entry, f"{result.label} password"))
        days = int((now - entry.password_changed) / 86400)
        if days > OLD_AFTER_DAYS:
            findings.append(Finding(entry, f"Not changed for {days} days"))
    for group in by_password.values():
        for entry in group if len(group) > 1 else []:
            others = ", ".join(e.title for e in group if e is not entry)
            findings.append(Finding(entry, f"Same password as {others}"))
    return findings
