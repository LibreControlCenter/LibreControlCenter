"""Signing in with a passkey (WebAuthn) instead of name and password.

The phone or computer keeps a private key for this page and lets nobody use it
without a finger, a face or its own PIN: both factors in one. We keep the public
key. What we ask is signed together with the page's address, so what a false
page is told is of no use here.

The browser hands over the public key ready to read, so nothing has to be taken
apart but the few fixed bytes at the beginning of `authenticatorData`. Who made
the device is not asked (attestation "none").
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import secrets
import threading
import time
from typing import Any
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

WAIT, MOST = 300, 2000                     # seconds a question stands, and how many at once
EACH = 10                                  # passkeys of one account
PRESENT, VERIFIED = 1, 4                   # somebody touched it; it knows that it was them
KINDS = [-8, -7, -257]                     # EdDSA, ES256, RS256


class No(Exception):
    """This passkey does not let anybody in, and why."""


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def raw(text: Any, most: int = 20000) -> bytes:
    if not isinstance(text, str) or len(text) > most:
        raise No("that is not what a passkey answers")
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except ValueError:
        raise No("that is not what a passkey answers") from None


class Asked:
    """The questions that stand open, each good for one answer."""
    def __init__(self) -> None:
        self._open: dict[str, tuple[float, str]] = {}
        self._lock = threading.Lock()

    def new(self, what: str) -> str:
        """`what`: whom it is for, or "" for whoever wants to come in."""
        q, now = b64(secrets.token_bytes(32)), time.time()
        with self._lock:
            self._open = {k: v for k, v in self._open.items() if v[0] > now}
            while len(self._open) >= MOST:
                self._open.pop(next(iter(self._open)))
            self._open[q] = (now + WAIT, what)
        return q

    def take(self, question: Any, what: str) -> None:
        with self._lock:
            had = self._open.pop(question, None) if isinstance(question, str) else None
        if not had or had[0] < time.time() or had[1] != what:
            raise No("that took too long. Try again")


def host_of(origin: str) -> str:
    """The name of the page, which is what a passkey is for."""
    u = urlsplit(origin)
    host = u.hostname or ""
    try:
        ipaddress.ip_address(host)
        host = ""
    except ValueError:
        pass
    if not host or u.scheme != "https" and not (u.scheme == "http" and host == "localhost"):
        raise No("a passkey needs a page with a name and HTTPS")
    return host


def _client(data: bytes, kind: str) -> tuple[str, str]:
    """What the browser says it was asked, and from which page."""
    try:
        d = json.loads(data)
    except ValueError:
        d = None
    if not isinstance(d, dict) or d.get("type") != kind or d.get("crossOrigin") or not isinstance(d.get("origin"), str):
        raise No("that is not what a passkey answers")
    return str(d.get("challenge")), d["origin"]


def _device(data: bytes, host: str) -> int:
    """Checks what the device says for this page, and returns its counter."""
    if len(data) < 37 or not secrets.compare_digest(data[:32], hashlib.sha256(host.encode()).digest()):
        raise No("this passkey is for another page")
    if data[32] & (PRESENT | VERIFIED) != PRESENT | VERIFIED:
        raise No("the device did not ask who you are. It needs a finger, a face or a PIN")
    return int.from_bytes(data[33:37], "big")


def _public(der: bytes) -> Any:
    try:
        key = serialization.load_der_public_key(der)
    except (ValueError, TypeError) as e:
        raise No("this kind of passkey is not known here") from e
    if isinstance(key, ed25519.Ed25519PublicKey) or isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1) \
            or isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048:
        return key
    raise No("this kind of passkey is not known here")


def _signed(der: bytes, signature: bytes, data: bytes) -> bool:
    key = _public(der)
    try:
        if isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, data)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        else:
            key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return False
    return True


def made(asked: Asked, who: str, page: str, answer: dict) -> dict:
    """A new passkey of somebody who is signed in, as it is to be kept.
    `page`: the origin their request came from."""
    question, origin = _client(raw(answer.get("client")), "webauthn.create")
    asked.take(question, who)
    if origin != page:
        raise No("it was made on another page")
    host, data, key, ident = host_of(origin), raw(answer.get("device")), raw(answer.get("key")), raw(answer.get("id"), 2000)
    count = _device(data, host)
    if not data[32] & 0x40 or not ident or data[53:55] != len(ident).to_bytes(2, "big") or data[55:55 + len(ident)] != ident:
        raise No("that is not what a passkey answers")
    _public(key)
    return {"id": b64(ident), "key": b64(key), "origin": origin, "count": count}


def fits(asked: Asked, had: dict, answer: dict) -> int:
    """Whether the answer comes from this passkey. Returns its new counter."""
    said, data = raw(answer.get("client")), raw(answer.get("device"))
    question, origin = _client(said, "webauthn.get")
    asked.take(question, "")
    if origin != had["origin"]:
        raise No("this passkey is for another page")
    count = _device(data, host_of(origin))
    if not _signed(raw(had["key"]), raw(answer.get("signature")), data + hashlib.sha256(said).digest()):
        raise No("this passkey does not fit")
    if (count or had["count"]) and count <= had["count"]:
        raise No("there is a copy of this passkey. Delete it, and make a new one")
    return count
