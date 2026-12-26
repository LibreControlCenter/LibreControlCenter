"""Who may do what, and who did it.

Without accounts everything is as it was: whoever comes in (loopback, the
token, Home Assistant) may do everything. With the first account
(`lcc user add`) everybody needs one, on loopback too.

An account has a role on each site, or on all of them (`*`):

  look        see the site, change nothing
  everyday    devices, groups, bans, logins for people, Wi-Fis on and off and
              their hours; put exactly such changes onto the devices
  everything  the whole site

`everything` on all sites is also the controller itself: accounts, the copy on
the git server, what everybody did.

What a role may do is asked at two places. ROUTES says per route which role it
needs, and one that is not in there is refused. And because the same routes
change a device's name and a firewall rule, `check` looks at what a change
really changes. Accounts, sessions and the record live in the controller's
data folder, never with the sites. The record holds who, when, what and how it
ended, never what was sent along: that may be a password.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from pathlib import Path
from typing import Any, Iterable

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from . import factor, passkey
from .db import prepare

ROLES = ("look", "everyday", "everything")
ALL = "*"
HOME = "home"                                            # of the token only
FINE = "/api/sites/{site}/findings/{number}/fine"
OPEN, SELF, CONTROLLER = "open", "self", "controller"    # no login; any account; everything everywhere

ROUTES = {
    "GET /api/health": OPEN,
    "GET /api/metrics": SELF,                            # of the sites somebody may see
    "GET /api/openapi.json": SELF,
    "POST /api/login": OPEN,
    "GET /api/login/ways": OPEN,
    "POST /api/login/passkey/new": OPEN,
    "POST /api/login/passkey": OPEN,
    "GET /api/oidc/login": OPEN,
    "GET /api/oidc/back": OPEN,
    "POST /api/oidc/in": OPEN,
    "POST /api/partner": OPEN,                            # sealed: second.py
    "GET /api/second": CONTROLLER,
    "POST /api/logout": SELF,
    "GET /api/me": SELF,
    "POST /api/me/password": SELF,
    "POST /api/me/factor": SELF,
    "POST /api/me/factor/confirm": SELF,
    "POST /api/me/factor/off": SELF,
    "GET /api/me/passkeys": SELF,
    "POST /api/me/passkeys/new": SELF,
    "POST /api/me/passkeys": SELF,
    "DELETE /api/me/passkeys/{ident}": SELF,
    "GET /api/tokens": SELF,
    "POST /api/tokens": SELF,
    "DELETE /api/tokens/{token}": SELF,
    "GET /api/users": CONTROLLER,
    "PUT /api/users/{name}": CONTROLLER,
    "DELETE /api/users/{name}": CONTROLLER,
    "DELETE /api/users/{name}/factor": CONTROLLER,
    "GET /api/record": CONTROLLER,
    "GET /api/record/keep": CONTROLLER,
    "PUT /api/record/keep": CONTROLLER,
    "GET /api/agree": CONTROLLER,
    "PUT /api/agree": CONTROLLER,
    "GET /api/sites": SELF,                              # those somebody may see
    "POST /api/sites": CONTROLLER,                       # a new one
    "GET /api/schema": SELF,
    "GET /api/zones": SELF,
    "GET /api/actions": SELF,
    "GET /api/jobs": SELF,                               # of those sites
    "GET /api/jobs/{job}": SELF,

    "GET /api/across": SELF,                             # of those sites; what is new only for who may do everything on both
    "POST /api/across/bring": SELF,                      # likewise
    "GET /api/apps": SELF,                               # what can be chosen, the same for everybody
    "GET /api/findings": SELF,                           # of those sites
    "GET /api/rollouts": SELF,                           # of those sites
    "POST /api/rollouts": SELF,                          # asked again for each site, when its turn comes
    "POST /api/rollouts/{rollout}/stop": SELF,
    "POST /api/rollouts/{rollout}/go-on": SELF,

    "GET /api/sites/{site}": "look",
    "GET /api/sites/{site}/pending": "look",
    "GET /api/sites/{site}/status": "look",
    "GET /api/sites/{site}/live": "look",
    "GET /api/sites/{site}/usage": "look",
    "GET /api/sites/{site}/lately": "look",
    "GET /api/sites/{site}/events": "look",
    "GET /api/sites/{site}/log/firewall": "everyday",    # who wanted to reach what
    "GET /api/sites/{site}/log/devices": "everyday",
    "GET /api/sites/{site}/log/told": "everyday",
    "GET /api/sites/{site}/attacks": "everyday",
    "GET /api/sites/{site}/findings": "everyday",
    "POST /api/sites/{site}/findings/{number}": "everyday",
    "POST /api/sites/{site}/findings": "everyday",
    "POST /api/sites/{site}/findings/{number}/fine": "everything",
    "GET /api/sites/{site}/clients/{who}/history": "look",
    "GET /api/sites/{site}/history": "look",
    "GET /api/sites/{site}/history/{commit}": "look",
    "GET /api/sites/{site}/credentials": "look",
    "GET /api/sites/{site}/credentials/authority": "look",
    "GET /api/sites/{site}/air": "look",
    "GET /api/sites/{site}/firmware": "look",
    "GET /api/sites/{site}/secrets": "look",             # their names
    "GET /api/sites/{site}/{collection}": "look",

    "PUT /api/sites/{site}/sections/{section}": "everyday",      # and what it changes is looked at
    "POST /api/sites/{site}/changes": "everyday",
    "PUT /api/sites/{site}/{collection}/{key}": "everyday",
    "POST /api/sites/{site}/{collection}/{key}/move": "everyday",
    "DELETE /api/sites/{site}/{collection}/{key}": "everyday",
    "POST /api/sites/{site}/discard": "everyday",
    "POST /api/sites/{site}/plan": "everyday",
    "POST /api/sites/{site}/apply": "everyday",
    "POST /api/sites/{site}/agree": "everyday",
    "POST /api/sites/{site}/agree/ask": "everyday",
    "POST /api/sites/{site}/who": "everyday",
    "POST /api/sites/{site}/isolated": "everyday",
    "DELETE /api/sites/{site}/isolated/{mac}": "everyday",
    "POST /api/sites/{site}/moves": "everyday",          # as they may give a client another address
    "POST /api/sites/{site}/more": "everyday",
    "POST /api/sites/{site}/credentials": "everyday",
    "GET /api/sites/{site}/vouchers": "everyday",
    "POST /api/sites/{site}/vouchers": "everyday",
    "DELETE /api/sites/{site}/vouchers/{ident}": "everyday",
    "POST /api/sites/{site}/credentials/{cid}/show": "everyday",
    "POST /api/sites/{site}/credentials/{cid}/renew": "everyday",
    "PATCH /api/sites/{site}/credentials/{cid}": "everyday",
    "DELETE /api/sites/{site}/credentials/{cid}": "everyday",
    "POST /api/sites/{site}/wlans/{wlan}/join": "everyday",
    "POST /api/sites/{site}/wlans/{wlan}/switch": "everyday",
    "POST /api/sites/{site}/devices/{device}/air": "everyday",
    "POST /api/sites/{site}/devices/{device}/do/{action}": "everyday",
    "POST /api/sites/{site}/firmware/ask": "everyday",

    "GET /api/sites/{site}/devices/{device}/files": "everything",
    "GET /api/sites/{site}/devices/{device}/facts": "everything",
    "GET /api/sites/{site}/devices/{device}/inside": "everything",
    "GET /api/sites/{site}/devices/{device}/packages": "everything",
    "GET /api/sites/{site}/devices/{device}/config": "everything",
    "GET /api/sites/{site}/advice": "everything",        # which passwords are weak
    "GET /api/sites/{site}/source": "everything",
    "GET /api/sites/{site}/paper": "everything",
    "GET /api/sites/{site}/report": "everything",
    "GET /api/sites/{site}/findings/report": "everyday",
    "GET /api/sites/{site}/ports": "everyday",
    "POST /api/sites/{site}/ports/{mac}": "everyday",
    "GET /api/sites/{site}/learn": "everything",         # with the names that a device looks up
    "GET /api/sites/{site}/learn/{mac}": "everything",
    "POST /api/sites/{site}/learn": "everything",
    "DELETE /api/sites/{site}/learn/{mac}": "everything",
    "GET /api/sites/{site}/clients/{who}/about": "everything",
    "DELETE /api/sites/{site}/clients/{who}/about": "everything",
    "GET /api/sites/{site}/record": "everything",
    "DELETE /api/sites/{site}/names": "everything",
    "POST /api/sites/{site}/alerts/test": "everything",
    "POST /api/sites/{site}/detection/test": "everything",
    "POST /api/sites/{site}/history/{commit}/restore": "everything",
    "POST /api/sites/{site}/backup": "everything",
    "POST /api/sites/{site}/backup/restore": "everything",
    "PUT /api/sites/{site}/secrets/{name}": "everything",
    "DELETE /api/sites/{site}/secrets/{name}": "everything",
    "POST /api/sites/{site}/vpn": "everything",
    "POST /api/sites/{site}/vpn/peers": "everything",
    "POST /api/sites/{site}/links": "everything",        # and on the other site, looked at there
    "POST /api/sites/{site}/exits": "everything",
    "PUT /api/sites/{site}/links/share": "everything",
    "POST /api/sites/{site}/links/end": "everything",
    "POST /api/sites/{site}/devices/{device}/trust": "everything",
    "GET /api/sites/{site}/devices/{device}/stolen": "everything",
    "POST /api/sites/{site}/devices/{device}/stolen": "everything",
    "POST /api/sites/{site}/firmware": "everything",
    "POST /api/sites/{site}/facts": "everything",
    "POST /api/sites/{site}/adopt": "everything",
    "POST /api/sites/{site}/bootstrap": "everything",

    "POST /api/sites/{site}/copy": CONTROLLER,           # all sites are in one repository
}
ONLY_EVERYTHING = {"reboot", "firmware"}                 # of what a device can be told to do

# What `everyday` may change: of these objects, these fields; None is all of them.
EVERYDAY: dict[str, set[str] | None] = {
    "clients": {"name", "title", "icon", "note", "mac", "macs", "network", "host"},
    "groups": None,
    "banned": None,
    "wlans": {"enabled", "hours"},
}
CHANGED_ONLY = {"wlans"}                                 # not added, not removed

NAME = re.compile(r"[^\W_][\w .@-]{0,63}(?<! )")            # Home Assistant's have spaces and umlauts
HIDDEN = re.compile(r"(?i)^(content|webhook|psk|token|.*password.*|.*secret.*|.*hash|(?!public_).*_key|key)$")
IDLE, LONGEST = 7 * 86400, 30 * 86400                    # a login ends when it is not used, and at some point anyway
STALE = 30 * 86400                                       # who was not seen in the company's login that long is nobody here
TRIES, WAIT = 5, 60                                      # wrong passwords in a row, and the pause after them
STRANGERS = 500                                          # lines an hour in the record about people who did not get in
QUEUE = 10                                               # how many passwords may wait to be looked at
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 3, "maxmem": 2 ** 26}
SCHEMA = """
create table if not exists users (name text primary key, password text, rights text, made int) without rowid;
create table if not exists sessions (hash text primary key, user text, kind text, id text, label text, made int, used int, until int) without rowid;
create table if not exists record (id integer primary key, at int, user text, address text, site text, what text, args text, status int);
create index if not exists record_site on record (site, id);
"""


# What was released stays as it is; a new step goes to the end (db.py).
STEPS = [SCHEMA, """
alter table users add column factor text;
alter table users add column company text;
alter table users add column seen int;
create unique index if not exists users_company on users (company) where company is not null;
create table option (key text primary key, value text not null);
create table second (site text primary key, needs text not null);
create table asked (site text primary key, digest text not null, user text not null, at int not null, note text not null);
create table agreed (site text not null, digest text not null, user text not null, at int not null, yes int not null, note text not null, primary key (site, digest, user));
create table passkeys (id text primary key, user text not null, label text not null, key text not null, origin text not null, count int not null, made int not null, used int);
""", """
create table made (id text primary key, user text not null) without rowid;
"""]
BACK = ["""
drop table passkeys;
drop table agreed;
drop table asked;
drop table second;
drop table option;
drop index users_company;
alter table users drop column seen;
alter table users drop column company;
alter table users drop column factor;
""", """
drop table made;
"""]
PASSKEY = "passkey"                                      # how a session began, where it matters
RECORD = 730                                             # days the record is kept unless somebody says otherwise
WITHOUT = ("/api/me", "/api/me/factor", "/api/me/factor/confirm", "/api/me/password", "/api/logout")      # while the second factor is still to be set up


def folder(sites: Path) -> Path:
    """Where the controller of these sites keeps what is its own."""
    return Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / "lcc" / \
        str(sites.resolve()).strip("/").replace("/", "-")


class Person(str):
    """The name of whoever asks, with what they may do."""
    rights: dict[str, str]
    session: str | None
    login: str | None                      # in Home Assistant, for who comes in through it
    alone = False                          # signed in with a password alone
    program = False                        # came with a token, not with a login
    fine = False                           # may say of a finding that it is meant to be like that

    def __new__(cls, name: str, rights: dict[str, str], session: str | None = None, login: str | None = None) -> Person:
        p = super().__new__(cls, name)
        p.rights, p.session, p.login = rights, session, login
        return p

    def role(self, site: str) -> str | None:
        got = [r for r in (self.rights.get(site), self.rights.get(ALL)) if r]
        return max(got, key=ROLES.index) if got else None

    def may(self, site: str, role: str) -> bool:
        has = self.role(site)
        return has is not None and ROLES.index(has) >= ROLES.index(role)

    @property
    def controller(self) -> bool:
        return self.rights.get(ALL) == "everything"


def anybody(name: str, login: str | None = None) -> Person:
    """Whoever comes in while there are no accounts."""
    return Person(name, {ALL: "everything"}, login=login)


def program(role: str) -> Person:
    """Whoever comes with the controller's own token. `home`: everyday things,
    and answers to findings; what Home Assistant needs, and no more."""
    p = Person("api", {ALL: "everyday" if role == HOME else role})
    p.fine = role == HOME
    return p


# --- what a change changes ---------------------------------------------------

def beyond(changes: list[dict]) -> list[str]:
    """What of it `everyday` may not do."""
    out = []
    for c in changes:
        kind = c.get("collection") or c.get("section") or "secret"
        fields = EVERYDAY.get(kind, set())
        named = f"{kind} {c['key']}" if c.get("key") else f"secret {c['secret']}" if "secret" in c else kind
        if fields is None:
            continue
        if not fields or (kind in CHANGED_ONLY and c["op"] != "changed"):
            out.append(named)
        elif c["op"] in ("changed", "added"):
            other = {f["field"].split(".")[0] for f in c.get("fields", [])} - fields
            if other:
                out.append(f"{named} ({', '.join(sorted(other))})")
    return out


def check(who: str, site: str, changes: list[dict], what: str = "This changes") -> None:
    """Raises if `who` may not make these changes. A plain name is the
    controller itself: it only finishes what somebody was allowed to begin."""
    if isinstance(who, Person) and not who.may(site, "everything") and (no := beyond(changes)):
        raise PermissionError(f"{what} {', '.join(no[:4])}{' and more' if len(no) > 4 else ''}. "
                              "Somebody who may do everything on this site has to do that.")


def hide(node: Any, name: str = "") -> Any:
    """A site for those who may not see everything: what somebody wrote into
    it in clear, although it is a password."""
    if isinstance(node, dict):
        if set(node) == {"$secret"}:
            return node
        if "op" in node:                                 # a change: its key and its secret are names
            return node | {"fields": hide(node["fields"])} if "fields" in node else node
        if {"field", "old", "new"} <= set(node):         # of a change
            last = str(node["field"]).split(".")[-1]
            return node | {"old": hide(node["old"], last), "new": hide(node["new"], last)}
        return {k: hide(v, str(k)) for k, v in node.items()}
    if isinstance(node, list):
        return [hide(v, name) for v in node]
    return "(hidden)" if isinstance(node, str) and node and HIDDEN.match(name) else node


# --- accounts ----------------------------------------------------------------

def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def pack(password: str) -> str:
    salt = secrets.token_bytes(16)
    return salt.hex() + ":" + hashlib.scrypt(password.encode(), salt=salt, **SCRYPT).hex()


def fits(password: str, packed: str) -> bool:
    salt, want = packed.split(":")
    return hmac.compare_digest(hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), **SCRYPT).hex(), want)


def good(password: str) -> str:
    if not 12 <= len(password) <= 200:
        raise ValueError("a password has at least 12 characters")
    return password


class Tries:
    """What went wrong lately when somebody wanted to come in. Not in the database."""
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.slow, self.waiting = threading.Semaphore(2), 0      # each try takes 32 MB; how many want to
        self.wrong: dict[tuple[str, str], list[float]] = {}
        self.codes: dict[str, tuple[int, float]] = {}    # wrong codes since the last right one, and when it was
        self.failed: dict[str, list[float]] = {}
        self.told: dict[str, float] = {}
        self.strangers = (0, 0)                          # in this hour, how many lines about people who did not get in


class Accounts:
    def __init__(self, path: Path | None, tries: Tries | None = None):
        """`path` None: in memory, for the demo. `tries`: for who opens them anew each time."""
        self.path, self.lock = path, threading.RLock()
        self._db: sqlite3.Connection | None = None
        self.tries = tries or Tries()
        self._swept = 0                                  # the day on which the record was last shortened
        self.asked = passkey.Asked()
        self.by_company = False                          # they come from the company's login (oidc.py)
        self._nobody = pack(secrets.token_hex())         # so that a name nobody has takes as long

    @property
    def db(self) -> sqlite3.Connection:
        with self.lock:
            if self._db is None:
                if self.path:
                    self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
                db = sqlite3.connect(str(self.path or ":memory:"), check_same_thread=False, timeout=5)
                prepare(db, self.path, STEPS)
                self._db = db
            return self._db

    def _all(self, sql: str, *args: Any) -> list[tuple]:
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def _do(self, sql: str, *args: Any) -> int:
        with self.lock, self.db:
            return self.db.execute(sql, args).rowcount

    def used(self) -> bool:
        """Whether there are accounts at all."""
        if self.by_company:
            return True
        if self._db is None and not (self.path and self.path.exists()):
            return False
        return bool(self._all("select 1 from users limit 1"))

    def users(self) -> list[dict]:
        return [{"name": n, "rights": json.loads(r), "password": bool(p), "made": m, "factor": bool(f) and json.loads(f)["on"], "company": bool(c), "seen": s, "passkeys": k}
                for n, p, r, m, f, c, s, k in self._all("select name, password, rights, made, factor, company, seen, (select count(*) from passkeys where user = name) from users order by name")]

    def put(self, name: str, rights: dict[str, str] | None = None, password: str | None = None, own: bool = False) -> bool:
        """Makes or changes one. Returns True if it is new. Without a password
        it only comes in through Home Assistant, under the same name."""
        if not NAME.fullmatch(name) or not name.isprintable():
            raise ValueError("a name is letters, digits, spaces and . _ @ -")
        if rights is not None and (not rights or any(r not in ROLES or not isinstance(s, str) for s, r in rights.items())):
            raise ValueError("needs a role for a site or for all (*): " + ", ".join(ROLES))
        with self.lock:
            old = next((u for u in self.users() if u["name"] == name), None)
            if old and old["company"]:
                raise ValueError(f"{name} comes from the company's login. What they may do is set there")
            if old is None and rights is None:
                raise ValueError("a new account needs a role")
            full = lambda r: (r or {}).get(ALL) == "everything"   # noqa: E731
            others = [u for u in self.users() if u["name"] != name and full(u["rights"])]
            if not others and not full(rights if rights is not None else old["rights"]):
                raise ValueError("somebody has to be left who may do everything on all sites")
            packed = pack(good(password)) if password else None
            if old is None:
                self._do("insert into users (name, password, rights, made) values (?, ?, ?, ?)", name, packed, json.dumps(rights), int(time.time()))
                return True
            if rights is not None:
                self._do("update users set rights = ? where name = ?", json.dumps(rights), name)
            if packed:
                self._do("update users set password = ? where name = ?", packed, name)
                self._do("delete from sessions where user = ? and kind = 'login'", name)
                if not own:
                    # Somebody else gives it a new one because the old one is lost or in
                    # other hands: then nothing that was made with it may go on.
                    self._do("delete from sessions where user = ?", name)
                    self._do("delete from passkeys where user = ?", name)
            return False

    def drop(self, name: str) -> None:
        with self.lock:
            left = [u for u in self.users() if u["name"] != name]
            if len(left) == len(self.users()):
                raise KeyError(f"no account {name!r}")
            gone = next(u for u in self.users() if u["name"] == name)
            if left and not gone["company"] and not any(u["rights"].get(ALL) == "everything" for u in left):
                raise ValueError("somebody has to be left who may do everything on all sites")
            self._do("delete from sessions where user = ?", name)
            self._do("delete from passkeys where user = ?", name)
            self._do("delete from users where name = ?", name)

    def person(self, name: str, session: str | None = None) -> Person | None:
        got = self._all("select rights, password, factor, company, seen from users where name = ?", name)
        if not got or got[0][3] and (got[0][4] or 0) < time.time() - STALE:
            return None
        p = Person(name, json.loads(got[0][0]), session)
        p.alone = bool(got[0][1]) and not (got[0][2] and json.loads(got[0][2])["on"])
        return p

    # --- from the company's login

    def company(self, sub: str, name: str, rights: dict[str, str]) -> None:
        """Somebody the company vouches for, with what they may do from now on.
        Known by what never changes there: a name can be given to somebody else."""
        if not NAME.fullmatch(name) or not name.isprintable():
            raise ValueError(f"{name[:40]!r} cannot be a name here")
        with self.lock:
            had = self._all("select company from users where name = ?", name)
            if had and had[0][0] != sub:
                raise ValueError(f"there is another account called {name} here. Somebody has to delete that first")
            was = self._all("select name from users where company = ?", sub)
            if was and was[0][0] != name:
                self.end_all(was[0][0])
                self._do("delete from users where company = ?", sub)
            now = int(time.time())
            if not self._do("update users set rights = ?, seen = ? where company = ?", json.dumps(rights), now, sub):
                self._do("insert into users (name, rights, made, company, seen) values (?, ?, ?, ?, ?)", name, json.dumps(rights), now, sub, now)

    def is_company(self, name: str) -> bool:
        return bool(self._all("select 1 from users where name = ? and company is not null", name))

    def has_password(self, name: str) -> bool:
        return bool(self._all("select 1 from users where name = ? and password is not null", name))

    def company_session(self, name: str, hours: float) -> dict:
        return self._session(str(name), "login", "", int(time.time() + hours * 3600))

    def end_all(self, name: str) -> None:
        self._do("delete from sessions where user = ?", name)

    # --- the second factor

    def _factor(self, name: str) -> dict | None:
        got = self._all("select factor from users where name = ? and password is not null", name)
        return json.loads(got[0][0]) if got and got[0][0] else None

    def factor_new(self, name: str) -> str:
        """Its secret. It counts once a code from it was given."""
        if not self._all("select 1 from users where name = ? and password is not null", name):
            raise ValueError("only an account with a password has a second factor here")
        if (f := self._factor(name)) and f["on"]:
            raise ValueError("there is one already. Switch it off first")
        secret = factor.new()
        self._do("update users set factor = ? where name = ?", json.dumps({"secret": secret, "on": False, "last": 0, "spare": []}), name)
        return secret

    def factor_on(self, name: str, code: str) -> list[str]:
        with self.lock:
            f = self._factor(name)
            step = f and not f["on"] and factor.fits(f["secret"], factor.plain(code), f["last"])
            if not step:
                raise ValueError("that is not the code the app shows now")
            spare = factor.spare()
            self._do("update users set factor = ? where name = ?",
                     json.dumps(f | {"on": True, "last": step, "spare": [factor.digest(x) for x in spare]}), name)
            return spare

    def factor_off(self, name: str) -> bool:
        return bool(self._do("update users set factor = null where name = ? and factor is not null", name))

    def _second(self, name: str, code: str | None) -> bool | None:
        """Whether the second factor fits; None if there is one and no code came."""
        with self.lock:
            f = self._factor(name)
            if not f or not f["on"]:
                return True
            if not code:
                return None
            if step := factor.fits(f["secret"], factor.plain(code), f["last"]):
                f["last"] = step
            elif (d := factor.digest(code)) in f["spare"]:
                f["spare"].remove(d)                     # each once
            else:
                return False
            self._do("update users set factor = ? where name = ?", json.dumps(f), name)
            return True

    def factor_lost(self, name: str) -> bool:
        """The phone is gone, and the passkeys were on it."""
        with self.lock:
            keys = self._do("delete from passkeys where user = ?", name)
            return self.factor_off(name) or bool(keys)

    # --- passkeys

    def passkeys(self, name: str) -> list[dict]:
        return [dict(zip(("id", "label", "origin", "made", "used"), r)) for r in
                self._all("select id, label, origin, made, used from passkeys where user = ? order by made", name)]

    def passkey_new(self, name: str, label: str, page: str, answer: dict) -> None:
        got = passkey.made(self.asked, name, page, answer)
        with self.lock:
            if len(self.passkeys(name)) >= passkey.EACH:
                raise ValueError(f"{passkey.EACH} passkeys are the most")
            try:
                self._do("insert into passkeys (id, user, label, key, origin, count, made) values (?, ?, ?, ?, ?, ?, ?)",
                         got["id"], name, " ".join(label.split())[:60] or "Passkey", got["key"], got["origin"], got["count"], int(time.time()))
            except sqlite3.IntegrityError:
                raise ValueError("this passkey is known already") from None

    def passkey_drop(self, name: str, ident: str) -> bool:
        return bool(self._do("delete from passkeys where user = ? and id = ?", name, ident))

    def passkey_login(self, answer: dict) -> tuple[str, dict]:
        with self.lock:
            got = self._all("select user, key, origin, count from passkeys where id = ?", str(answer.get("id"))[:2000])
            if not got or self.person(got[0][0]) is None:
                raise passkey.No("this passkey is not known here")
            name, key, origin, count = got[0]
            now = passkey.fits(self.asked, {"key": key, "origin": origin, "count": count}, answer)
            self._do("update passkeys set count = ?, used = ? where id = ?", now, int(time.time()), answer["id"])
        return name, self._session(name, "login", PASSKEY, int(time.time()) + LONGEST)

    # --- coming in

    def login(self, name: str, password: str, address: str, code: str | None = None) -> dict | None:
        """A session, or None when the password is right and a code is missing."""
        self.right(name, password, address)
        # Counted wherever they come from: whoever gets here has the password.
        # Each pause is twice as long as the one before, up to an hour, or six
        # digits would be found within some weeks.
        t, now = self.tries, time.time()
        with t.lock:
            wrong, last = t.codes.get(name, (0, 0.0))
            pause = min(WAIT * 2 ** (wrong // TRIES - 1), 3600) if wrong and not wrong % TRIES else 0
            if code and now < last + pause:
                raise HTTPException(429, f"Too many wrong codes. Try again in {max(1, round((last + pause - now) / 60))} min.")
            ok = self._second(name, code)
            if ok is None:
                return None
            if not ok:
                t.codes[name] = (wrong + 1, now)
                raise HTTPException(401, "That is not the code the app shows now.")
            t.codes.pop(name, None)
        return self._session(name, "login", "", int(now) + LONGEST)

    def right(self, name: str, password: str, address: str) -> None:
        """Raises unless this is the password."""
        t, key, now = self.tries, (whence(address), name), time.time()
        with t.lock:
            t.wrong = {k: v for k, v in t.wrong.items() if v[-1] > now - WAIT}
            if len(t.wrong.get(key, [])) >= TRIES:
                raise HTTPException(429, "Too many wrong passwords. Try again in a minute.")
        got = self._all("select password from users where name = ?", name)
        with t.lock:
            if t.waiting >= QUEUE:                   # each of them holds a thread that others need
                raise HTTPException(429, "Too many are signing in at once. Try again in a moment.")
            t.waiting += 1
        try:
            with t.slow:
                ok = fits(password, (got and got[0][0]) or self._nobody)
        finally:
            with t.lock:
                t.waiting -= 1
        if not ok or not got or not got[0][0]:
            with t.lock:
                t.wrong.setdefault(key, []).append(now)
            raise HTTPException(401, "The name or the password is wrong.")
        with t.lock:
            t.wrong.pop(key, None)

    def guessing(self, address: str) -> bool:
        """One more failed login from there. True when they are many, once an hour."""
        t, address, now = self.tries, whence(address), time.time()
        with t.lock:
            t.failed = {k: v for k, v in t.failed.items() if v[-1] > now - 600}
            t.told = {k: v for k, v in t.told.items() if v > now - 3600}
            tries = t.failed[address] = [x for x in t.failed.get(address, []) if x > now - 600] + [now]
            if len(tries) < 5 or address in t.told:
                return False
            t.told[address] = now
            return True

    def _session(self, name: str, kind: str, label: str, until: int) -> dict:
        token, sid, now = secrets.token_urlsafe(32), secrets.token_hex(6), int(time.time())
        with self.lock:
            self._do("delete from sessions where (until > 0 and until < ?) or (kind = 'login' and used < ?)", now, now - IDLE)
            self._do("insert into sessions values (?, ?, ?, ?, ?, ?, ?, ?)", _digest(token), name, kind, sid, label, now, now, until)
        return {"token": token, "id": sid, "until": until or None}

    def token(self, who: Person, label: str, days: int) -> dict:
        """For a program, with the rights of whoever makes it."""
        return self._session(who, "token", " ".join(label.split())[:60], int(time.time()) + days * 86400 if days else 0)

    def tokens(self, name: str) -> list[dict]:
        return [dict(zip(("id", "label", "made", "used", "until"), r)) for r in
                self._all("select id, label, made, used, until from sessions where user = ? and kind = 'token' order by made", name)]

    def end(self, name: str, sid: str | None, kind: str | None = None) -> bool:
        return bool(sid and self._do("delete from sessions where user = ? and id = ? and kind = coalesce(?, kind)", name, sid, kind))

    def who(self, token: str) -> Person | None:
        now = int(time.time())
        got = self._all("select user, id, kind, used, until, case kind when 'login' then label end from sessions where hash = ?", _digest(token))
        if not got:
            return None
        user, sid, kind, used, until, how = got[0]
        if (until and until < now) or (kind == "login" and used < now - IDLE):
            return None
        if used < now - 3600:
            self._do("update sessions set used = ? where hash = ?", now, _digest(token))
        p = self.person(user, sid)
        if p is not None:
            p.program = kind == "token"
            p.alone = p.alone and how != PASSKEY         # that is two factors in one
        return p

    # --- the commits made here

    def made(self, commits: dict[str, str]) -> None:
        """Commit → who made it here, "" for the controller itself. In git
        anybody can write any name onto one, so only what is in here counts."""
        try:
            with self.lock, self.db:
                self.db.executemany("replace into made (id, user) values (?, ?)", [(c, str(u)) for c, u in commits.items()])
        except sqlite3.Error as e:                       # then nobody knows whose it is, and two have to agree
            print(f"who made {', '.join(commits)}: {e}", file=sys.stderr)

    def makers(self, commits: Iterable[str]) -> dict[str, str]:
        """Those of them that were made here."""
        return {c: u for x in commits for c, u in self._all("select id, user from made where id = ?", x)}

    # --- the record

    def note(self, user: str, address: str, site: str | None, what: str, args: dict, status: int) -> None:
        try:
            self._do("insert into record (at, user, address, site, what, args, status) values (?, ?, ?, ?, ?, ?, ?)",
                     (now := int(time.time())), str(user), address, site, what, json.dumps(args), status)
            if now // 86400 != self._swept:
                self._swept = now // 86400
                if days := self.keep_record():
                    self._do("delete from record where at < ?", now - days * 86400)
        except sqlite3.Error as e:                       # a full disk stops nobody from repairing something
            print(f"the record: {e}", file=sys.stderr)

    def from_new(self, name: str, address: str) -> bool:
        """Whether this person signed in before, but never from there. The record
        knows; behind a proxy it has the proxy's address, and this says nothing."""
        had = {whence(a) for a, in self._all("select distinct address from record where user = ? and status < 300 and "
                                             "what in ('POST /api/login', 'POST /api/login/passkey', 'POST /api/oidc/in')", name)}
        return bool(had) and whence(address) not in had

    def room(self) -> bool:
        """Whether one more line fits about somebody who did not get in. Anybody
        who reaches the page can cause them, and must not fill the disk."""
        t, hour = self.tries, int(time.time()) // 3600
        with t.lock:
            t.strangers = (hour, t.strangers[1] + 1 if t.strangers[0] == hour else 1)
            return t.strangers[1] <= STRANGERS

    def keep_record(self, days: int | None = None) -> int:
        """For how many days, 0 for ever."""
        if days is not None:
            self._do("replace into option (key, value) values ('record', ?)", str(days))
            self._swept = 0                              # with the next line
        got = self._all("select value from option where key = 'record'")
        return int(got[0][0]) if got else RECORD

    COLS = ("id", "at", "user", "address", "site", "what", "args", "status")

    def newest(self) -> int:
        return self._all("select coalesce(max(id), 0) from record")[0][0]

    def after(self, site: str, rid: int, limit: int) -> list[dict]:
        """What was done on this site or for all of them since then, the oldest first."""
        return [dict(zip(self.COLS, r)) | {"args": json.loads(r[6])} for r in self._all(
            f"select {', '.join(self.COLS)} from record where id > ? and (site = ? or site is null) order by id limit ?", rid, site, limit)]

    def record(self, site: str | None = None, before: int | None = None, limit: int = 100) -> list[dict]:
        rows = self._all("select id, at, user, address, site, what, args, status from record where (? is null or site = ?) and id < ? "
                         "order by id desc limit ?", site, site, before or 2 ** 62, max(1, min(limit, 1000)))
        return [dict(zip(("id", "at", "user", "address", "site", "what", "args", "status"), r)) | {"args": json.loads(r[6])} for r in rows]


# --- the way in --------------------------------------------------------------

def address(request: Request) -> str:
    return request.client.host if request.client else ""


def whence(ip: str) -> str:
    """What counts as one place: with IPv6 everybody has a whole /64 to themselves."""
    try:
        a = ipaddress.ip_address(ip.partition("%")[0])
    except ValueError:
        return ip
    if a.version == 6:
        return str(a.ipv4_mapped or ipaddress.ip_network((a, 64), strict=False))
    return ip


def private(request: Request, ingress: bool) -> None:
    """Raises where a password could be read on its way."""
    from .server import INGRESS_PROXY
    if request.url.scheme != "https" and address(request) not in ("127.0.0.1", "::1", "testclient", *([INGRESS_PROXY] if ingress else [])):
        raise PermissionError("A password only goes over HTTPS. Start the controller with --cert and --key, or behind a proxy that does it.")


class Small:
    """Nobody sends more than fits: a body is kept in memory as a whole, and
    where no login is needed anybody can send one."""
    def __init__(self, app: Any, everywhere: bool = False) -> None:
        self.app, self.everywhere = app, everywhere      # no login at all, as on the second controller

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        most = 65536 if self.everywhere or ROUTES.get(f"{scope['method']} {scope['path']}") == OPEN else 2 ** 24
        said = dict(scope["headers"]).get(b"content-length", b"0")
        if not said.isdigit() or int(said) > most:
            return await JSONResponse({"detail": "That is more than can be taken in one go."}, 413)(scope, receive, send)
        had = 0

        async def some() -> Any:
            nonlocal had
            m = await receive()
            had += len(m.get("body", b""))
            if had > most:
                raise HTTPException(413, "That is more than can be taken in one go.")
            return m
        await self.app(scope, some, send)


def allow(request: Request) -> None:
    """For every route, before it runs."""
    who, route = request.state.user, request.scope.get("route")
    need = ROUTES.get(f"{request.method} {getattr(route, 'path', '')}")
    if need == OPEN:
        return
    if who.alone and who.session and request.app.state.controller.cfg.second_factor:
        path = getattr(route, "path", "")
        # Whoever knows the password alone must not add a factor beside the one there is.
        if path not in ("/api/me", "/api/logout") and request.app.state.controller.accounts.passkeys(who):
            raise PermissionError("Sign in with your passkey: the password alone is not enough here.")
        if path not in WITHOUT:
            raise PermissionError("First set up your second factor: everybody here has one.")
    if need == SELF:
        return
    if need is None or (need == CONTROLLER and not who.controller):
        raise PermissionError("This needs the right to do everything on all sites.")
    if need == CONTROLLER:
        return
    site = request.path_params["site"]
    if request.path_params.get("action") in ONLY_EVERYTHING:
        need = "everything"
    if who.fine and getattr(route, "path", "") == FINE:
        need = "everyday"
    if who.role(site) is None:
        raise KeyError(f"no site {site!r}")              # nor that there is one
    if not who.may(site, need):
        raise PermissionError(f"On this site you may {who.role(site)}, and this needs {need}.")


def hello(ctl: Any, name: str, request: Request) -> None:
    """Tells that somebody came in from where they never did before."""
    if ctl.accounts.from_new(name, address(request)):
        ctl.tell_all("login", f"{name} signed in to LibreControlCenter from {address(request)} for the first time", "info")


def add(app: FastAPI, ctl: Any) -> None:
    acc: Accounts = ctl.accounts

    @app.post("/api/login")
    def login(request: Request, name: str = Body(...), password: str = Body(...), code: str | None = Body(None, max_length=40)) -> dict:
        private(request, ctl.cfg.ingress)
        request.state.user = Person(name if NAME.fullmatch(name) else "?", {})       # for the record
        try:
            out = acc.login(name, password, address(request), code)
        except HTTPException:
            if acc.guessing(address(request)):
                ctl.tell_all("login", f"Failed logins at LibreControlCenter from {address(request)}", "bad")
            raise
        # Without a code as well: whoever gets that far has the password.
        hello(ctl, name, request)
        return {k: out[k] for k in ("token", "until")} if out else {"code": True}

    @app.post("/api/login/passkey/new")
    def ask_passkey(request: Request) -> dict:
        private(request, ctl.cfg.ingress)
        return {"question": acc.asked.new("")}

    @app.post("/api/login/passkey")
    def login_passkey(request: Request, answer: dict[str, str] = Body(..., embed=True)) -> dict:
        private(request, ctl.cfg.ingress)
        request.state.user = Person("?", {})
        try:
            name, out = acc.passkey_login(answer)
        except passkey.No as e:
            acc.guessing(address(request))
            raise HTTPException(401, f"That did not work: {e}.") from None
        request.state.user = Person(name, {})                                       # for the record
        hello(ctl, name, request)
        return {k: out[k] for k in ("token", "until")}

    @app.get("/api/me/passkeys")
    def passkeys(request: Request) -> list[dict]:
        return acc.passkeys(request.state.user)

    @app.post("/api/me/passkeys/new")
    def new_passkey(request: Request, password: str = Body(..., embed=True)) -> dict:
        """What the browser needs to make one."""
        private(request, ctl.cfg.ingress)
        who = str(request.state.user)
        if not request.state.user.session:
            raise PermissionError("A passkey is for signing in here, and you came in another way.")
        acc.right(who, password, address(request))
        return {"question": acc.asked.new(who), "name": who, "user": passkey.b64(hashlib.sha256(who.encode()).digest()[:16]),
                "kinds": passkey.KINDS, "have": [p["id"] for p in acc.passkeys(who)]}

    @app.post("/api/me/passkeys")
    def keep_passkey(request: Request, answer: dict[str, str] = Body(...), label: str = Body("", max_length=60)) -> list[dict]:
        private(request, ctl.cfg.ingress)
        who = str(request.state.user)
        try:
            acc.passkey_new(who, label, request.headers.get("origin", ""), answer)
        except passkey.No as e:
            raise ValueError(str(e)) from None
        return acc.passkeys(who)

    @app.delete("/api/me/passkeys/{ident}")
    def drop_passkey(request: Request, ident: str) -> dict:
        if not acc.passkey_drop(request.state.user, ident):
            raise KeyError("no such passkey")
        return {"ok": True}

    @app.post("/api/logout")
    def logout(request: Request) -> dict:
        who = request.state.user
        return {"ok": acc.end(who, who.session, "login")}

    @app.get("/api/me")
    def me(request: Request) -> dict:
        who = request.state.user
        return {"name": str(who), "rights": who.rights, "controller": who.controller, "accounts": acc.used(), "homeassistant": who.login,
                "company": acc.is_company(who), "password": acc.has_password(who), "passkeys": len(acc.passkeys(who)), "factor": bool((acc._factor(who) or {}).get("on")),
                "factor_needed": bool(who.alone and who.session and ctl.cfg.second_factor)} | ({"second": True} if ctl.second and who.controller else {})

    @app.post("/api/me/password")
    def change_password(request: Request, old: str = Body(...), new: str = Body(...)) -> dict:
        private(request, ctl.cfg.ingress)
        good(new)
        who = str(request.state.user)
        acc.right(who, old, address(request))
        acc.put(who, password=new, own=True)
        return {k: v for k, v in acc._session(who, "login", "", int(time.time()) + LONGEST).items() if k != "id"}

    @app.post("/api/me/factor")
    def new_factor(request: Request, password: str = Body(..., embed=True)) -> dict:
        """The secret for the app, as a picture and to type."""
        from .server import _qr
        private(request, ctl.cfg.ingress)
        who = str(request.state.user)
        acc.right(who, password, address(request))
        secret = acc.factor_new(who)
        return {"secret": secret, "qr": _qr(factor.address(secret, who))}

    @app.post("/api/me/factor/confirm")
    def confirm_factor(request: Request, code: str = Body(..., embed=True, max_length=40)) -> dict:
        """From now on it is asked for. Answers with the spare codes, once."""
        private(request, ctl.cfg.ingress)
        return {"spare": acc.factor_on(str(request.state.user), code)}

    @app.post("/api/me/factor/off")
    def factor_off(request: Request, password: str = Body(...), code: str = Body(..., max_length=40)) -> dict:
        private(request, ctl.cfg.ingress)
        who = str(request.state.user)
        got = acc.login(who, password, address(request), code)
        if got is None:
            raise ValueError("needs a code")
        acc.end(who, got["id"])
        return {"ok": acc.factor_off(who)}

    @app.get("/api/tokens")
    def tokens(request: Request) -> list[dict]:
        return acc.tokens(request.state.user)

    @app.post("/api/tokens")
    def new_token(request: Request, label: str = Body(...), days: int = Body(365, ge=0, le=3650)) -> dict:
        if not acc.used():
            raise ValueError("there are no accounts yet")
        if acc.person(request.state.user) is None:
            raise ValueError("only an account can have tokens")
        if request.state.user.program:
            # Or one that was stolen would live on in another after it is ended.
            raise PermissionError("A token makes no other tokens. Sign in for that.")
        return acc.token(request.state.user, label, days)

    @app.delete("/api/tokens/{token}")
    def end_token(request: Request, token: str) -> dict:
        if not acc.end(request.state.user, token, "token"):
            raise KeyError(f"no token {token!r}")
        return {"ok": True}

    @app.get("/api/users")
    def users() -> list[dict]:
        return acc.users()

    @app.put("/api/users/{name}")
    def put_user(name: str, request: Request, rights: dict[str, str] | None = Body(None), password: str | None = Body(None)) -> dict:
        if password:
            private(request, ctl.cfg.ingress)
        mine = request.state.user.login
        if ctl.cfg.ingress and not acc.used() and mine != name:
            # Otherwise whoever makes it is outside a moment later.
            raise ValueError(f"The first account has to be your own in Home Assistant: {mine}." if mine else
                             "The first account has to be your own in Home Assistant, and that has no login name.")
        return {"created": acc.put(name, rights, password)}

    @app.delete("/api/users/{name}/factor")
    def drop_factor(name: str) -> dict:
        """Phone and paper are gone: whoever runs the controller lets them in again."""
        if not acc.factor_lost(name):
            raise KeyError(f"{name!r} has no second factor")
        acc.end_all(name)
        return {"ok": True}

    @app.delete("/api/users/{name}")
    def drop_user(name: str) -> dict:
        acc.drop(name)
        return {"ok": True}

    @app.get("/api/record")
    def record(before: int | None = None, limit: int = 100) -> list[dict]:
        return acc.record(None, before, limit)

    @app.get("/api/sites/{site}/record")
    def site_record(site: str, before: int | None = None, limit: int = 100) -> list[dict]:
        ctl.site_dir(site)
        return acc.record(site, before, limit)


def sites_of(who: Person, names: Iterable[str]) -> list[str]:
    return [n for n in names if who.role(n)]
