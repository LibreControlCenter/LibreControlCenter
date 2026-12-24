"""The second thing somebody has besides a password: codes from an app (TOTP,
RFC 6238), and ten spare ones on paper for when the phone is gone."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP, DIGITS = 30, 6
SPARE = 10


def new() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def code(secret: str, step: int) -> str:
    h = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    at = h[-1] & 15
    return str((struct.unpack(">I", h[at:at + 4])[0] & 0x7FFFFFFF) % 10 ** DIGITS).zfill(DIGITS)


def fits(secret: str, given: str, last: int, now: float | None = None) -> int | None:
    """The step a code belongs to, one early or late for a clock that is off.
    None if it does not fit, or was used already."""
    at = int((time.time() if now is None else now) // STEP)
    ok = None
    for step in (at - 1, at, at + 1):
        if hmac.compare_digest(code(secret, step).encode(), given.encode()) and step > last:
            ok = step
    return ok


def address(secret: str, who: str) -> str:
    """What the app reads from the picture."""
    return f"otpauth://totp/{quote('LibreControlCenter')}:{quote(who)}?secret={secret}&issuer=LibreControlCenter"


def spare() -> list[str]:
    return ["-".join(secrets.token_hex(2) for _ in range(3)) for _ in range(SPARE)]


def plain(given: str) -> str:
    return "".join(given.lower().split()).replace("-", "")


def digest(one: str) -> str:
    """48 random bits: nothing that a list of passwords would find."""
    return hashlib.sha256(plain(one).encode()).hexdigest()
