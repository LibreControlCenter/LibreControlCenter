"""Signing in with the company's own login (OpenID Connect).

The page sends the browser there, it comes back with a code, and the
controller asks with that code who it was. What somebody may do follows from
the groups they are in there, looked at anew with every login. Whether a
second factor was asked for is the company's to say, and can be demanded.

Only what is needed of the standard: the authorization code flow with PKCE,
and a signed ID token. The file given with `--oidc`:

  issuer: https://login.example.com/realms/office
  client_id: librecontrolcenter
  client_secret: ...
  url: https://network.example.com          # where people open this page
  rights:
    network-admins: {"*": everything}
    berlin-it: {berlin: everyday}
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import Field, field_validator
from ruamel.yaml import YAML

from .access import ROLES, Person, address, hello, private
from .model import Strict

COOKIE, WAIT, MANY = "lcc-login", 600, 1000
LEEWAY = 60                            # seconds two clocks may differ
SURE = {"mfa", "otp", "hwk", "swk", "sc", "fido", "phr", "phrh"}        # RFC 8176 and what Entra says: more than a password
HASH = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}
CURVE = {"ES256": ("P-256", ec.SECP256R1, 32), "ES384": ("P-384", ec.SECP384R1, 48)}
ALGS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", *CURVE)


class No(Exception):
    """Nobody comes in this way now, and why, for whoever tried."""


def _web(value: str) -> str:
    u = urlsplit(value)
    if u.scheme != "https" and not (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1")) or not u.hostname or u.fragment:
        raise ValueError(f"{value!r} is not an address that starts with https://")
    return value


def _there(value: str) -> str:
    """An address they gave."""
    try:
        return _web(value)
    except ValueError:
        raise No("it gives an address that does not start with https://") from None


class Settings(Strict):
    issuer: str
    client_id: str
    client_secret: str | None = None       # without one, PKCE alone
    url: str
    rights: dict[str, dict[str, str]] = Field(min_length=1)
    scopes: list[str] = ["openid", "profile", "email"]
    name_claim: str = "preferred_username"
    groups_claim: str = "groups"
    second_factor: bool = False            # only who signed in with more than a password
    acr: list[str] = []                    # what the company calls such a login, if it does not say `amr`
    hours: float = Field(12, gt=0, le=24 * 30)
    ca: str | None = None                  # the company's own certificate authority, a file
    label: str = Field("Company login", min_length=1, max_length=40)

    @field_validator("issuer", "url")
    @classmethod
    def _https(cls, value):
        return _web(value)

    @field_validator("rights")
    @classmethod
    def _roles(cls, value):
        for group, rights in value.items():
            if not rights or any(r not in ROLES for r in rights.values()):
                raise ValueError(f"{group}: needs a role for a site or for all (*): {', '.join(ROLES)}")
        return value


def read(path: str | Path) -> Settings:
    return Settings.model_validate(YAML(typ="safe", pure=True).load(Path(path).read_text()))


# --- the ID token --------------------------------------------------------------

def _b64(text: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise No("its answer is not in the form it should be")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _public(jwk: dict, alg: str) -> Any:
    if alg in CURVE:
        crv, curve, _ = CURVE[alg]
        if jwk.get("kty") != "EC" or jwk.get("crv") != crv:
            raise No("its key does not fit its signature")
        return ec.EllipticCurvePublicNumbers(int.from_bytes(_b64(jwk["x"])), int.from_bytes(_b64(jwk["y"])), curve()).public_key()
    if jwk.get("kty") != "RSA":
        raise No("its key does not fit its signature")
    key = rsa.RSAPublicNumbers(int.from_bytes(_b64(jwk["e"])), int.from_bytes(_b64(jwk["n"]))).public_key()
    if key.key_size < 2048:
        raise No("its key is too short")
    return key


def signed(token: str, keys: list[dict]) -> dict:
    """What it says, if one of these keys signed it. Which algorithm is said by
    the token, so only those are taken that need the private half of a key."""
    parts = token.split(".")
    if len(parts) != 3:
        raise No("its answer is not in the form it should be")
    head = json.loads(_b64(parts[0]))
    alg, kid = head.get("alg"), head.get("kid")
    if alg not in ALGS or "crit" in head:
        raise No(f"it signs in a way that is not taken ({str(alg)[:20]})")
    fit = [k for k in keys if (kid is None or k.get("kid") == kid) and k.get("use", "sig") == "sig" and k.get("alg", alg) == alg
           and k.get("kty") == ("EC" if alg in CURVE else "RSA")]
    if not fit:
        raise KeyError(kid)
    sig, said, h = _b64(parts[2]), f"{parts[0]}.{parts[1]}".encode(), HASH[alg[2:]]()
    for k in fit:
        key = _public(k, alg)
        try:
            if alg in CURVE:
                n = CURVE[alg][2]
                if len(sig) != 2 * n:
                    raise InvalidSignature
                key.verify(utils.encode_dss_signature(int.from_bytes(sig[:n]), int.from_bytes(sig[n:])), said, ec.ECDSA(h))
            else:
                key.verify(sig, said, padding.PKCS1v15() if alg.startswith("RS") else padding.PSS(padding.MGF1(h), h.digest_size), h)
            return json.loads(_b64(parts[1]))
        except InvalidSignature:
            continue
    raise No("the signature of its answer is wrong")


def believed(claims: dict, s: Settings, nonce: str, now: float) -> dict:
    """Whether the token is from them, for us, for this very login, and still good."""
    aud = claims.get("aud")
    aud = aud if isinstance(aud, list) else [aud]
    if claims.get("iss") != s.issuer:
        raise No("its answer is from somebody else")
    if s.client_id not in aud or len(aud) > 1 and claims.get("azp") != s.client_id or claims.get("azp", s.client_id) != s.client_id:
        raise No("its answer is for another program")
    if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] < now - LEEWAY:
        raise No("its answer is too old. Do the clocks of both agree?")
    if not isinstance(claims.get("iat"), (int, float)) or claims["iat"] > now + LEEWAY:
        raise No("its answer is from the future. Do the clocks of both agree?")
    if not hmac.compare_digest(str(claims.get("nonce", "")).encode(), nonce.encode()):
        raise No("its answer belongs to another login")
    if not isinstance(claims.get("sub"), str) or not claims["sub"]:
        raise No("it does not say who you are")
    if s.second_factor:
        amr = claims.get("amr")
        if not (claims.get("acr") in s.acr if s.acr else isinstance(amr, list) and SURE & {str(a) for a in amr}):
            raise No("signing in here needs a second factor, and there was none")
    return claims


def rights(groups: Any, s: Settings) -> dict[str, str]:
    """The most of what the groups give, per site."""
    out: dict[str, str] = {}
    for g in groups if isinstance(groups, list) else [groups] if isinstance(groups, str) else []:
        for site, role in s.rights.get(str(g), {}).items():
            out[site] = max(role, out.get(site, role), key=ROLES.index)
    return out


# --- asking there ----------------------------------------------------------------

class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


class Company:
    def __init__(self, s: Settings):
        self.s = s
        self._opener = urllib.request.build_opener(_Stay, urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=s.ca)))
        self._lock = threading.Lock()
        self._about: tuple[float, dict] | None = None
        self._silent: tuple[float, No] | None = None
        self._keys: tuple[float, list[dict]] | None = None
        self.open: dict[str, dict] = {}              # by cookie: the logins that are under way

    def _ask(self, url: str, form: dict | None = None, headers: dict | None = None) -> dict:
        req = urllib.request.Request(_there(url), urlencode(form).encode() if form is not None else None, {"Accept": "application/json", **(headers or {})})
        try:
            with self._opener.open(req, timeout=10) as r:
                raw = r.read(1_000_001)
        except urllib.error.HTTPError as e:
            said = {}
            try:
                said = json.loads(e.read(10_000))
            except ValueError:
                pass
            raise No(f"it answers {e.code}" + (f": {str(said['error'])[:80]}" if isinstance(said, dict) and said.get("error") else "")) from None
        except (OSError, ValueError) as e:
            raise No(f"it does not answer ({getattr(e, 'reason', e)})") from None
        if len(raw) > 1_000_000:
            raise No("its answer is far too long")
        try:
            got = json.loads(raw)
        except ValueError:
            got = None
        if not isinstance(got, dict):
            raise No("its answer is not in the form it should be")
        return got

    def about(self) -> dict:
        with self._lock:
            if not self._about or time.time() - self._about[0] > 3600:
                # Whoever waits here holds a thread the others need: not each of them asks anew.
                if self._silent and time.time() - self._silent[0] < 10:
                    raise No(str(self._silent[1]))
                try:
                    got = self._ask(self.s.issuer.rstrip("/") + "/.well-known/openid-configuration")
                except No as e:
                    self._silent = (time.time(), e)
                    raise
                if got.get("issuer") != self.s.issuer:
                    raise No(f"it calls itself {str(got.get('issuer'))[:100]!r} and not {self.s.issuer!r}")
                if not all(isinstance(got.get(k), str) for k in ("authorization_endpoint", "token_endpoint", "jwks_uri")):
                    raise No("it does not say where to sign in")
                self._about = (time.time(), got)
            return self._about[1]

    def keys(self, anew: bool = False) -> list[dict]:
        uri = self.about()["jwks_uri"]
        with self._lock:
            old = time.time() - self._keys[0] if self._keys else None
            if old is None or old > 3600 or anew and old > 10:
                got = self._ask(uri).get("keys")
                self._keys = (time.time(), [k for k in got if isinstance(k, dict)] if isinstance(got, list) else [])
            assert self._keys
            return self._keys[1]

    @property
    def back(self) -> str:
        return self.s.url.rstrip("/") + "/api/oidc/back"

    def begin(self) -> tuple[str, str]:
        """Where the browser goes, and the cookie it is known by when it comes back."""
        there = _there(self.about()["authorization_endpoint"])
        mine, now = {k: secrets.token_urlsafe(32) for k in ("state", "nonce", "verifier")}, time.time()
        cookie = secrets.token_urlsafe(32)
        with self._lock:
            self.open = {k: v for k, v in list(self.open.items())[-MANY + 1:] if v["at"] > now - WAIT}
            self.open[cookie] = mine | {"at": now}
        q = {"response_type": "code", "client_id": self.s.client_id, "redirect_uri": self.back, "scope": " ".join(self.s.scopes),
             "state": mine["state"], "nonce": mine["nonce"], "code_challenge_method": "S256",
             "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(mine["verifier"].encode()).digest()).decode().rstrip("=")}
        if self.s.acr:
            q["acr_values"] = " ".join(self.s.acr)
        return there + ("&" if "?" in there else "?") + urlencode(q), cookie

    def take(self, cookie: str) -> dict | None:
        """Each only once."""
        with self._lock:
            got = self.open.pop(cookie, None)
        return got if got and got["at"] > time.time() - WAIT else None

    def who(self, code: str, mine: dict) -> dict:
        """The claims of whoever has just signed in there."""
        about, s = self.about(), self.s
        form, headers = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.back, "code_verifier": mine["verifier"]}, {}
        if s.client_secret and "client_secret_basic" in about.get("token_endpoint_auth_methods_supported", ["client_secret_basic"]):
            headers["Authorization"] = "Basic " + base64.b64encode(f"{quote(s.client_id, safe='')}:{quote(s.client_secret, safe='')}".encode()).decode()
        else:
            form["client_id"] = s.client_id
            if s.client_secret:
                form["client_secret"] = s.client_secret
        got = self._ask(about["token_endpoint"], form, headers)
        token = got.get("id_token")
        if not isinstance(token, str):
            raise No("it does not say who you are")
        try:
            try:
                claims = signed(token, self.keys())
            except KeyError:                               # they changed their key
                claims = signed(token, self.keys(anew=True))
        except KeyError:
            raise No("nobody knows the key its answer is signed with") from None
        except (ValueError, TypeError, AttributeError):
            raise No("its answer is not in the form it should be") from None
        if not isinstance(claims, dict):
            raise No("its answer is not in the form it should be")
        claims = believed(claims, s, mine["nonce"], time.time())
        if s.groups_claim not in claims or s.name_claim not in claims:
            # Some keep the token short and tell the rest only when asked.
            if isinstance(about.get("userinfo_endpoint"), str) and isinstance(got.get("access_token"), str):
                more = self._ask(about["userinfo_endpoint"], None, {"Authorization": f"Bearer {got['access_token']}"})
                if more.get("sub") == claims["sub"]:
                    claims = {k: more[k] for k in (s.groups_claim, s.name_claim) if k in more} | claims
        return claims


def add(app: FastAPI, ctl: Any) -> None:
    acc = ctl.accounts

    @app.get("/api/login/ways")
    def ways() -> dict:
        """How one can come in here: said to everybody, so that the page can ask."""
        co = ctl.company
        return {"company": co.s.label if co else None, "password": not co or any(u["password"] for u in acc.users()),
                "passkey": any(u["passkeys"] for u in acc.users())}

    def _company() -> Company:
        if not ctl.company:
            raise KeyError("there is no company login")
        return ctl.company

    def page(end: str) -> str:
        return _company().s.url.rstrip("/") + "/next/#" + end

    @app.get("/api/oidc/login")
    def begin(request: Request) -> RedirectResponse:
        c = _company()
        try:
            to, cookie = c.begin()
        except No as e:
            return RedirectResponse(page("not-in/" + quote(str(e), safe="")), 303)
        r = RedirectResponse(to, 303)
        r.set_cookie(COOKIE, cookie, max_age=WAIT, httponly=True, samesite="lax", secure=c.s.url.startswith("https:"), path="/")
        return r

    @app.get("/api/oidc/back")
    def back(request: Request, state: str = "", code: str = "", error: str = "") -> RedirectResponse:
        """The browser is back. The token does not go into the address: the page
        fetches it with the cookie."""
        c, cookie = _company(), request.cookies.get(COOKIE, "")
        mine, claims = c.take(cookie), {}
        try:
            if not mine or not hmac.compare_digest(mine["state"].encode(), state.encode()):
                raise No("it took too long, or was begun in another browser. Try again")
            if error or not code:
                raise No(f"it says {error[:80] or 'nothing'}")
            claims = c.who(code, mine)
            name, may = str(claims.get(c.s.name_claim) or ""), rights(claims.get(c.s.groups_claim), c.s)
            if not may:
                raise No(f"none of your groups may do anything here, {name}" if claims.get(c.s.groups_claim) else
                         f"it does not say which groups you are in ({c.s.groups_claim})")
            try:
                acc.company(claims["iss"] + " " + claims["sub"], name, may)
            except ValueError as e:
                raise No(str(e)) from None
        except No as e:
            if acc.room():
                acc.note(str(claims.get(c.s.name_claim, "?"))[:64], address(request), None, "GET /api/oidc/back", {"why": str(e)}, 401)
            r = RedirectResponse(page("not-in/" + quote(str(e), safe="")), 303)
            r.delete_cookie(COOKIE, path="/")
            return r
        with c._lock:
            c.open[cookie] = {"at": time.time(), "in": name}
        return RedirectResponse(page("in"), 303)

    @app.post("/api/oidc/in")
    def come_in(request: Request) -> JSONResponse:
        private(request, ctl.cfg.ingress)
        c = _company()
        got = c.take(request.cookies.get(COOKIE, ""))
        if not got or "in" not in got:
            raise HTTPException(401, "That login is over. Sign in again.")
        who = request.state.user = Person(got["in"], {})   # for the record
        out = acc.company_session(who, c.s.hours)
        hello(ctl, str(who), request)
        r = JSONResponse({k: out[k] for k in ("token", "until")})
        r.delete_cookie(COOKIE, path="/")
        return r
