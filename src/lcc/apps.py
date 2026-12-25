"""Apps and kinds of websites that a client, a group or a network is not to reach
(`dns.special`), or that go first when the line is full (`priority`): known by their
names, which the router's DNS gives no answer for, or whose addresses it notes.

Which names belong to an app comes from AdGuard's list, the kinds of websites from
HaGeZi. Both are under the GPL 3.0, so they are fetched, once a day, and are no part
of this program. The controller puts together what each choice needs, and only that
goes to the router (files/lcc-apps)."""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from fastapi import FastAPI

from . import names, transport
from .fetched import Daily
from .model import Site
from .render import choices, named_sets, no_for

APPS = "https://adguardteam.github.io/HostlistsRegistry/assets/services.json"
LISTS = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/%s-onlydomains.txt"
# A list of names, a group of AdGuard's apps, or both.
KINDS = {"adult": ("nsfw", None), "ai": (None, "ai"), "dating": (None, "dating"), "gambling": ("gambling.mini", "gambling"), "gaming": (None, "gaming"),
         "messenger": (None, "messenger"), "piracy": ("anti.piracy", None), "shopping": (None, "shopping"), "social": ("social", "social_network"), "streaming": (None, "streaming")}
# Ways around it: DNS servers of one's own, VPNs and proxies. With the other three
# Firefox and Apple's devices ask whether they may.
AROUND, ASKS = "doh-vpn-proxy-bypass", ("use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com")
MOST = 1_000_000                           # names; 100 MB in the router's memory
BIG = 20 << 20
RULE = re.compile(r"^\|{1,2}([a-z0-9_-]+(?:\.[a-z0-9_-]+)*)\^?(?:\$(denyallow=[a-z0-9.|_-]+|dnsrewrite=NXDOMAIN;;))?$")


def read(raw: bytes) -> list[str]:
    """AdGuard's list, one app in each line: what it is called, its names, and the
    ones below those that are left out. dnsmasq knows no names with a gap in the
    middle, so those rules stay behind; that is one in sixty."""
    try:
        out = []
        for x in json.loads(raw)["blocked_services"]:
            no, but = [], []
            for m in filter(None, map(RULE.match, x["rules"])):
                no.append(m[1])
                if (m[2] or "").startswith("denyallow="):
                    but += m[2].partition("=")[2].split("|")
            if no and re.fullmatch(r"[a-z0-9_]{1,40}", x["id"]):
                out.append(json.dumps({"id": x["id"], "name": str(x["name"])[:60], "group": str(x.get("group") or ""), "no": no, "but": but}))
    except (ValueError, KeyError, TypeError):
        out = []
    if not out:
        raise RuntimeError("there is no list of apps in it")
    return out


def fetch(what: str) -> list[str]:
    if what != APPS:
        return names.fetch(what)
    try:
        with urllib.request.urlopen(urllib.request.Request(what, headers={"User-Agent": "LibreControlCenter"}), timeout=60) as r:
            return read(r.read(BIG))
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"the server answers {e.code}") from None
    except OSError as e:
        raise RuntimeError(f"it could not be fetched ({type(e).__name__})") from None


def shortest(names_: set[str]) -> list[str]:
    """Without what stands below another one: that is the same for dnsmasq."""
    def below(n: str) -> bool:
        while "." in n:
            n = n.partition(".")[2]
            if n in names_:
                return True
        return False
    return sorted(n for n in names_ if not below(n))


class Apps:
    def __init__(self, folder: Path | None, get: Callable[[str], list[str]] = fetch) -> None:
        self.kept = Daily(folder, "apps", get)
        self.refused: dict[tuple[str, str], str] = {}  # site, key → what went wrong with its router
        self.lock, self.busy = threading.Lock(), set[str]()
        self._ready: dict[tuple[str, str], tuple[Any, str, bytes, str]] = {}
        self._table: tuple[int, dict[str, dict]] = 0, {}

    def table(self) -> dict[str, dict]:
        at = self.kept.at(APPS)
        if at != self._table[0]:
            self._table = at, {x["id"]: x for x in map(json.loads, self.kept.load(APPS) or [])}
        return self._table[1]

    @staticmethod
    def sources(choice: dict) -> list[str]:
        """What has to be fetched for it."""
        if "sets" in choice:
            return [APPS]
        kinds = [KINDS[k] for k in choice["categories"]]
        return [*([APPS] if choice["apps"] or any(g for _, g in kinds) else []), *(LISTS % n for n in [*(n for n, _ in kinds if n), AROUND])]

    def of(self, site: Site, key: str, choice: dict) -> tuple[str, bytes, str]:
        """Its digest, what the router gets, packed, and what is wrong with it."""
        need = self.sources(choice)
        at = [self.kept.at(w) for w in need]
        if not all(at):
            return "", b"", next((self.kept.why[w] for w in need if w in self.kept.why), "")
        slot, sign = (site.id, key), (at, choice, named_sets(site) if "sets" in choice else None)
        if slot in self._ready and self._ready[slot][0] == sign:
            return self._ready[slot][1:]
        table = self.table()
        wanted = {a for apps in choice["sets"].values() for a in apps} if "sets" in choice else choice["apps"]
        why = next((f"there is no app {a} in the list any more" for a in sorted(wanted) if a not in table), "")
        text = _marks(site, choice["sets"], table) if "sets" in choice else self._blocked(choice, table, need)
        if text.count("\n") > MOST:
            text, why = "", "it is longer than a router can hold"
        packed = gzip.compress(text.encode(), 6, mtime=0) if text else b""
        self._ready[slot] = sign, hashlib.sha256(packed).hexdigest()[:16] if text else "", packed, why
        return self._ready[slot][1:]

    def _blocked(self, choice: dict, table: dict[str, dict], need: list[str]) -> str:
        groups = {KINDS[k][1] for k in choice["categories"]} - {None}
        apps = [x for i, x in table.items() if i in choice["apps"] or x["group"] in groups]
        no = {n for x in apps for n in x["no"]} | {n for w in need if w != APPS for n in self.kept.load(w) or []} | {*ASKS, *choice["blocked"]}
        but = {n for x in apps for n in x["but"]} - no | set(choice["allowed"])
        return "".join(f"local=/{n}/\n" for n in shortest(no - but)) + "".join(f"server=/{n}/#\n" for n in sorted(but))

    def state(self, site: Site, there: dict[str, str]) -> list[dict]:
        """For health.py. `there`: key → what the router has of it."""
        out = []
        for key, choice in choices(site).items():
            need = self.sources(choice)
            why = next((self.kept.why[w] for w in need if w in self.kept.why), "") or self.refused.get((site.id, key), "")
            out.append({"key": key, "at": min(self.kept.at(w) for w in need), "why": why or self.of(site, key, choice)[2], "there": there.get(key, ""),
                        "who": [x.who.lstrip("@") for x in site.dns.special if no_for(x)[0] == key] or ["first"]})
        return out


def _marks(site: Site, sets: dict[str, tuple[str, ...]], table: dict[str, dict]) -> str:
    """Which set the addresses of each name go to. dnsmasq goes by the longest name
    alone, so one below a name in a rule of the firewall brings that one's sets."""
    out: dict[str, list[str]] = {}
    for rank, apps in sets.items():
        for n in shortest({n for a in apps if a in table for n in table[a]["no"]}):
            out.setdefault(n, []).extend(f"{v}#inet#lcc#app_{rank}_{v}" for v in (4, 6))
    for n, to in out.items():
        to += [f"{s[-1]}#inet#fw4#{s}" for name, s in named_sets(site) if f".{n}".endswith(f".{name}")]
    return "".join(f"nftset=/{n}/{','.join(to)}\n" for n, to in sorted(out.items()))


def settle(ctl: Any, name: str, site: Site, snaps: dict[str, dict], now: float) -> None:
    """After a poll: new lists once a day, and to the router what it does not have."""
    wanted, there = choices(site), (snaps.get(site.gateway.name) or {}).get("apps")
    if ctl.closed or ctl.sim or not wanted or there is None:
        return
    with ctl.apps.lock:
        if name in ctl.apps.busy:
            return
        ctl.apps.busy.add(name)

    def go() -> None:
        try:
            for key, choice in wanted.items():
                for w in ctl.apps.sources(choice):
                    ctl.apps.kept.renew(w, now)
                digest, packed, _ = ctl.apps.of(site, key, choice)
                if digest and there.get(key) != digest:
                    send(ctl, site, key, digest, packed)
        finally:
            with ctl.apps.lock:
                ctl.apps.busy.discard(name)
    threading.Thread(target=go, daemon=True).start()


def send(ctl: Any, site: Site, key: str, digest: str, packed: bytes) -> None:
    try:
        rc, _, err = transport.remote(site, site.gateway.name, ctl.cfg.ssh, f"/etc/lcc/apps.sh take {key} {digest}", packed, 90)
        if rc:
            ctl.apps.refused[site.id, key] = err.strip()[-200:] or "the router did not take it"
        else:
            ctl.apps.refused.pop((site.id, key), None)
    except RuntimeError:
        pass                                           # it is away: the next poll tells


def add(app: FastAPI, ctl: Any) -> None:
    @app.get("/api/apps")
    def apps() -> dict:
        """What can be chosen: AdGuard's apps, and the kinds of websites."""
        if not ctl.cfg.demo and not ctl.apps.kept.at(APPS):
            ctl.apps.kept.renew(APPS, time.time())
        return {"apps": [{k: x[k] for k in ("id", "name", "group")} for x in sorted(ctl.apps.table().values(), key=lambda x: x["name"].lower())],
                "categories": list(KINDS), "at": ctl.apps.kept.at(APPS), "why": ctl.apps.kept.why.get(APPS, "")}
