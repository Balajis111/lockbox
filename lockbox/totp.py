"""Time-based one-time passwords (RFC 6238, built on HOTP from RFC 4226).

The website and this program share a secret key. Both compute
HMAC(key, number of 30-second steps since 1970) and shorten it to a few digits,
so the codes match without the two ever communicating.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

ALGORITHMS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}


@dataclass(frozen=True)
class Totp:
    key: bytes = field(repr=False)
    digits: int = 6
    period: int = 30
    algorithm: str = "SHA1"

    def code(self, at: float | None = None) -> str:
        at = time.time() if at is None else at
        counter = int(at // self.period).to_bytes(8, "big")
        digest = hmac.digest(self.key, counter, ALGORITHMS[self.algorithm])
        # Dynamic truncation: the last 4 bits choose which 4 bytes to use, and
        # the top bit is dropped so the number is never read as negative.
        offset = digest[-1] & 0x0F
        number = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
        return str(number % 10**self.digits).zfill(self.digits)

    def seconds_left(self, at: float | None = None) -> int:
        at = time.time() if at is None else at
        return self.period - int(at % self.period)


def parse(text: str) -> Totp:
    """Read a key as websites show it: Base32 text or an otpauth:// address."""
    text = text.strip()
    if not text.lower().startswith("otpauth:"):
        return Totp(_decode_key(text))

    address = urlsplit(text)
    if address.netloc.lower() != "totp":
        raise ValueError("Only time-based two-factor codes are supported.")
    options = {name.lower(): values[0] for name, values in parse_qs(address.query).items()}
    algorithm = options.get("algorithm", "SHA1").upper()
    if algorithm not in ALGORITHMS:
        raise ValueError("That two-factor key uses an unsupported algorithm.")
    try:
        digits, period = int(options.get("digits", 6)), int(options.get("period", 30))
    except ValueError:
        raise ValueError("That two-factor address is not valid.") from None
    if not 6 <= digits <= 8 or not 1 <= period <= 300:
        raise ValueError("That two-factor address is not valid.")
    return Totp(_decode_key(options.get("secret", "")), digits, period, algorithm)


def _decode_key(text: str) -> bytes:
    # Websites often show the key in lower case, in groups, and without padding.
    compact = "".join(text.split()).replace("-", "").upper().rstrip("=")
    try:
        key = base64.b32decode(compact + "=" * (-len(compact) % 8))
    except ValueError:
        key = b""
    if not key:
        raise ValueError("That is not a valid two-factor key.")
    return key
