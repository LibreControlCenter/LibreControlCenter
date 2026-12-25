"""Lists of addresses for rules of the firewall: countries, or a list that somebody
publishes. The controller fetches them once a day, takes out what is private or one
of the site's own networks, and gives the router what its rules need (files/lcc-sets).
The router keeps them, so they are there after a restart without the controller too.

fw4 could load a list from a file itself. It would read all of it at every reload,
and a router with 256 MB runs out of memory over a long one.
"""

from __future__ import annotations

import gzip
import hashlib
import ipaddress
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from . import transport
from .fetched import Daily
from .model import AddressList, Site

BIG = 20 << 20                             # bytes: what a list may be at most
MOST = 100_000                             # networks: 20 MB in the router's memory
COUNTRY = {4: "https://www.ipdeny.com/ipblocks/data/aggregated/%s-aggregated.zone", 6: "https://www.ipdeny.com/ipv6/ipaddresses/aggregated/%s-aggregated.zone"}
WIDEST = {4: 6, 6: 12}                     # a list with half of the internet in one line is a mistake, or worse
# Never the internet: a list with one of them in it would cut off somebody in here.
NEVER = [ipaddress.ip_network(x) for x in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
                                           "::/3", "4000::/2", "8000::/1")]
Net = ipaddress.IPv4Network | ipaddress.IPv6Network


def read(text: str) -> list[str]:
    """One network or address in each line, whatever stands behind it."""
    out = {}
    for line in text.splitlines():
        words = line.replace(",", " ").replace(";", " ; ").split()
        if not words or words[0][0] in "#;!":
            continue
        try:
            n = ipaddress.ip_network(words[0], strict=False)
        except ValueError:
            continue
        if n.prefixlen >= WIDEST[n.version]:
            out[str(n)] = None
    return list(out)


def _get(url: str, seconds: float) -> str | None:
    """None: there is no such page."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "LibreControlCenter"}), timeout=seconds) as r:
            raw = r.read(BIG + 1)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise RuntimeError(f"the server answers {e.code}") from None
    except (OSError, ValueError) as e:
        raise RuntimeError(f"it could not be fetched ({type(e).__name__})") from None
    if len(raw) > BIG:
        raise RuntimeError("it is bigger than it can be")
    return raw.decode(errors="replace")


def fetch(what: str, seconds: float = 60) -> list[str]:
    """`what`: a web address, or two letters for a country."""
    got = [_get(url, seconds) for url in ([what] if len(what) > 2 else [u % what.lower() for u in COUNTRY.values()])]
    if len(what) == 2 and got[0] is None and got[1] is None:
        raise RuntimeError(f"nobody knows a country {what}")
    if not (nets := [n for text in got for n in read(text or "")]):
        raise RuntimeError("there are no addresses in it")
    return nets


def without(nets: list[Net], never: list[Net]) -> list[Net]:
    out = []
    for n in nets:
        left = [n]
        for no in never:
            if no.version == n.version and no.overlaps(n):
                left = [y for x in left for y in ([] if x.subnet_of(no) else x.address_exclude(no) if no.subnet_of(x) else [x])]        # type: ignore[arg-type]
        out += left
    return out


def own(site: Site) -> list[Net]:
    return [*(n.address.network for n in site.networks), *([site.vpn.address.network] if site.vpn else []),
            *(x for p in (site.links.peers if site.links else []) for x in p.networks)]


class Lists:
    def __init__(self, folder: Path | None, get: Callable[[str], list[str]] = fetch) -> None:
        self.kept = Daily(folder, "addresses", get)
        self.refused: dict[tuple[str, str], str] = {}  # site, list → what went wrong with its router
        self.lock, self.busy = threading.Lock(), set[str]()
        self._ready: dict[tuple[str, str], tuple[Any, str, bytes, str]] = {}

    def of(self, site: Site, x: AddressList) -> tuple[str, bytes, str]:
        """Its digest and its networks, packed, and what is wrong with it instead."""
        at = [self.kept.at(w) for w in x.sources]
        if not all(at):
            return "", b"", next((self.kept.why[w] for w in x.sources if w in self.kept.why), "")
        never, key = [*NEVER, *own(site)], (site.id, x.name)
        sign = (x.sources, at, never)
        if key in self._ready and self._ready[key][0] == sign:
            return self._ready[key][1:]
        nets = without([ipaddress.ip_network(n) for w in x.sources for n in self.kept.load(w) or []], never)
        whole = [str(n) for v in (4, 6) for n in ipaddress.collapse_addresses([n for n in nets if n.version == v])]     # type: ignore[type-var]
        packed = gzip.compress("".join(f"{n}\n" for n in whole).encode(), 6, mtime=0)
        out = hashlib.sha256(packed).hexdigest()[:16], packed, "" if 0 < len(whole) <= MOST else "it is longer than a router can hold" if whole else "there are no addresses in it"
        self._ready[key] = sign, *out
        return out

    def state(self, site: Site, there: dict[str, str]) -> list[dict]:
        """For health.py. `there`: list → what the router has of it."""
        out = []
        for x in site.firewall.used:
            at = min(self.kept.at(w) for w in x.sources)
            why = next((self.kept.why[w] for w in x.sources if w in self.kept.why), "") or self.refused.get((site.id, x.name), "")
            out.append({"name": x.name, "at": at, "why": why, "there": there.get(x.name, "")})
        return out


def settle(ctl: Any, name: str, site: Site, snaps: dict[str, dict], now: float) -> None:
    """After a poll: new lists once a day, and to the router what it does not have."""
    wanted, there = site.firewall.used, (snaps.get(site.gateway.name) or {}).get("sets")
    if ctl.closed or ctl.sim or not wanted or there is None:
        return
    with ctl.lists.lock:
        if name in ctl.lists.busy:
            return
        ctl.lists.busy.add(name)

    def go() -> None:
        try:
            for x in wanted:
                for w in x.sources:
                    ctl.lists.kept.renew(w, now)
                digest, packed, why = ctl.lists.of(site, x)
                if why and digest:
                    ctl.lists.refused[site.id, x.name] = why
                elif digest and there.get(x.name) != digest:
                    send(ctl, site, x.name, digest, packed)
        finally:
            with ctl.lists.lock:
                ctl.lists.busy.discard(name)
    threading.Thread(target=go, daemon=True).start()


def send(ctl: Any, site: Site, name: str, digest: str, packed: bytes) -> None:
    key = site.id, name
    try:
        rc, _, err = transport.remote(site, site.gateway.name, ctl.cfg.ssh, f"/etc/lcc/sets.sh take {name} {digest}", packed, 60)
        if rc:
            ctl.lists.refused[key] = err.strip()[-200:] or "the router did not take it"
        else:
            ctl.lists.refused.pop(key, None)
    except RuntimeError:
        pass                                           # it is away: the next poll tells
