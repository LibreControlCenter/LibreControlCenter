"""The names that devices look up, as a sign of what is on them: one that stands
on a list of dangerous names, many made-up ones that do not exist (malware tries
those until one of them leads to its server), and long ones that carry data out.

The gateway hands over what was looked up with every poll (monitor.uc). It is
compared here, in memory, and forgotten: only what was found is kept.
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from . import findings
from .fetched import Daily
from .model import Site

# Servers that answer the same questions, encrypted. Whoever asks them is not seen here.
ENCRYPTED = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-onlydomains.txt"
BIG = 60 << 20                             # bytes: what a list may be at most
NAME = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
HOUR = 3600
MADE_UP = 25                               # different ones within an hour, none of which exists
HIDDEN, LONG = 300, 24                     # different ones under one name, and how long the part before it is
OF_TWO = {"ac", "co", "com", "edu", "gob", "gov", "gv", "ne", "net", "or", "org"}      # co.uk and the like
# What virus scanners and mail servers ask that way: is this file, this address known?
ASKING = {"e5.sk", "sophosxl.net", "mcafee.com", "avast.com", "avqs.net", "cymru.com", "spamhaus.org", "spamhaus.net", "surbl.org", "uribl.com", "barracudacentral.org",
          "in-addr.arpa", "ip6.arpa"}
# Two letters that often stand beside each other in names people choose, by the 100,000 most visited ones.
USUAL = set("""ab ac ad ag ai al am an ap ar as at ay ba be bi bl bo ca ce ch ci ck cl co ct da de di dn do ea eb ec ed ee el em en ep er es et ew ex fa fi fo ga ge
gi go gr ha he hi ho ia ic id ie ig il im in io ip ir is it iv ka ke ki la le li ll lo lu ma me mi mo na nc nd ne ng ni no ns nt ob oc od og ol om on
oo op or os ot ou ov pa pe pi pl po pr ra rc re ri rn ro rs rt ru sa sc se sh si so sp ss st su ta te th ti to tr ts tu ud un ur us ut ve vi wa we ws""".split())
RARE = 0.35                                # fewer of them than that, and nobody chose it. One name in 22 that people did choose is as odd


def of(name: str) -> str:
    """The name that somebody has registered: example.com for a.b.example.com."""
    p = name.split(".")
    return ".".join(p[-3:] if len(p) > 2 and len(p[-1]) == 2 and p[-2] in OF_TWO else p[-2:])


def made_up(name: str) -> bool:
    w = name.partition(".")[0]
    if len(w) < 8 or w.startswith("xn--"):
        return False
    return sum(w[i:i + 2] in USUAL for i in range(len(w) - 1)) / (len(w) - 1) < RARE


def read(text: str) -> list[str]:
    """One name in each line, also the way a hosts file or an ad blocker writes it."""
    out = {}
    for line in text.splitlines():
        words = line.partition("#")[0].split()
        if words and not words[0].startswith("!"):
            n = words[-1].lower().removeprefix("||").removeprefix("*.").removesuffix("^").rstrip(".")
            if NAME.match(n):
                out[n] = None
    return list(out)


def fetch(url: str, seconds: float = 60) -> list[str]:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "LibreControlCenter"}), timeout=seconds) as r:
            raw = r.read(BIG + 1)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"the server answers {e.code}") from None
    except (OSError, ValueError) as e:
        raise RuntimeError(f"it could not be fetched ({type(e).__name__})") from None
    if len(raw) > BIG:
        raise RuntimeError("it is bigger than it can be")
    if not (names := read(raw.decode(errors="replace"))):
        raise RuntimeError("there are no names in it")
    return names


class _Device:
    """What one device did within the last hour."""
    def __init__(self) -> None:
        self.gone: dict[str, float] = {}
        self.long: dict[str, dict[int, float]] = {}

    def last(self) -> float:
        return max([0.0, *self.gone.values(), *(t for x in self.long.values() for t in x.values())])


class Names:
    def __init__(self, folder: Path | None, get: Callable[[str], list[str]] = fetch) -> None:
        self.lists = Daily(folder, "names", get)
        self._known: dict[str, tuple[int, frozenset[str]]] = {}
        self._devices: dict[tuple[str, str], _Device] = {}
        self._lock, self._busy = threading.Lock(), False

    def wanted(self, site: Site) -> list[str]:
        return [*site.detection.lists, ENCRYPTED] if site.detection.names else []

    def known(self, url: str) -> frozenset[str]:
        at, had = self.lists.at(url), self._known.get(url)
        if had and had[0] == at:
            return had[1]
        got = frozenset(self.lists.load(url) or ()) if at else frozenset()
        self._known[url] = at, got
        return got

    def state(self, site: Site) -> list[dict]:
        """For health.py: each list, when it was fetched, and what went wrong."""
        return [{"at": self.lists.at(u), "why": self.lists.why.get(u)} for u in site.detection.lists]

    def renew(self, site: Site, now: float) -> None:
        due = [u for u in self.wanted(site) if self.lists.folder and self.lists.due(u, now)]
        with self._lock:
            if not due or self._busy:
                return
            self._busy = True

        def go() -> None:
            try:
                for u in due:
                    self.lists.renew(u, now)
            finally:
                self._busy = False
        threading.Thread(target=go, daemon=True).start()

    def judge(self, site: Site, asked: dict[str, dict[str, list[int]]], by_ip: dict[str, dict], now: float) -> list[dict]:
        """`asked`: address → name → [asked, blocked, not there, asked for something else]."""
        nets = [n.address.network for n in site.networks] + ([site.vpn.address.network] if site.vpn else [])
        lists, encrypted = [self.known(u) for u in site.detection.lists], self.known(ENCRYPTED)
        ours = tuple(f".{d}" for d in (site.dns.domain, *((p.domain for p in site.links.peers if p.domain) if site.links else ())))
        out: list[dict] = []
        for ip, names in asked.items():
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if ip not in by_ip and not any(a in n for n in nets):
                continue                                       # the router itself
            c = by_ip.get(ip) or {}
            with self._lock:
                d = self._devices.setdefault((site.id, c.get("mac") or ip), _Device())
            for name, n in names.items():
                asks, cut, gone, other = (*n, 0, 0, 0, 0)[:4]
                if name.endswith(ours):
                    continue
                p = name.split(".")
                over = [".".join(p[i:]) for i in range(len(p) - 1)]
                if hit := next((x for x in over if any(x in have for have in lists)), None):
                    out.append(findings.name(c, ip, hit, name, cut >= max(1, asks), now))
                elif not cut and (hit := next((x for x in over if x in encrypted), None)):
                    out.append(findings.own_dns(c, ip, hit, name, now))
                whose = of(name)
                if gone and len(p) > 1 and made_up(whose):
                    d.gone[whose] = now
                rest = name[:-len(whose) - 1] if len(p) > 1 else ""
                if name.startswith("<"):                       # "<name unprintable>": nobody but a program asks that
                    whose, new = "?", [hash((now, i)) for i in range(min(asks + other, HIDDEN))]
                elif len(rest) >= LONG and whose not in ASKING and "._domainkey" not in rest:
                    new = [hash(name)]
                else:
                    continue
                d.long.setdefault(whose, {}).update(dict.fromkeys(new, now))
            out += self._hour(d, c, ip, now)
        with self._lock:
            if len(self._devices) > 1000:
                self._devices = {k: v for k, v in self._devices.items() if v.last() > now - HOUR}
        return out

    @staticmethod
    def _hour(d: _Device, c: dict, ip: str, now: float) -> list[dict]:
        out = []
        d.gone = {k: t for k, t in d.gone.items() if t > now - HOUR}
        if len(d.gone) >= MADE_UP:
            out.append(findings.made_up(c, ip, sorted(d.gone, key=lambda k: -d.gone[k]), now))
            d.gone = {}
        d.long = {k: y for k, x in d.long.items() if (y := {h: t for h, t in x.items() if t > now - HOUR})}
        for whose, x in list(d.long.items()):
            if len(x) >= HIDDEN:
                out.append(findings.hidden(c, ip, whose, len(x), now))
                del d.long[whose]
        return out


def settle(ctl: Any, site: Site, now: float | None = None) -> None:
    """After a poll: the lists, once a day."""
    if not (ctl.closed or ctl.sim) and site.detection.names:
        ctl.names.renew(site, now or time.time())
