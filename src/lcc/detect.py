"""Detectors on what the log and the counters say already: somebody who tries
one door after the other, passwords guessed slowly, a login from somewhere new,
an upload like never before.

They go by the time of what they look at and not by the clock: after an outage
an hour of lines comes at once, and tools/replay.py runs them over a log from
the past.
"""

from __future__ import annotations

import ipaddress
import json
import re
import threading
from collections import Counter

from . import findings
from .model import Site
from .store import Store

DAY = 86400
# Somebody who tries doors. A program that cannot reach its server asks the same
# one over and over, and a phone looks for a handful of things.
SCAN, ADDRESSES, PORTS = 600, 8, 12
DOORS = 3                                  # at one decoy. Two decoys are as much
SLOW = 12                                  # wrong logins within a day from one address
LOGIN = re.compile(r"^(?:dropbear\[\d+\]: (?:Pubkey auth succeeded for '[^']*' with \S+ key (?P<key>SHA256:\S+)|Password auth succeeded for '[^']*') from (?P<ssh>\S+):\d+"
                   r"|luci: accepted login .* from (?P<page>\S+))$")
# An upload: at least so much in an hour, so many times the most there ever was, and so many days to know that.
MUCH, TIMES, KNOWN, BACK = 500_000_000, 3, 14 * DAY, 28 * DAY


def inside(site: Site, ip: str) -> bool:
    """An address that a device in one of our networks can have."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    nets = [n.address.network for n in site.networks] + ([site.vpn.address.network] if site.vpn else [])
    return any(a in n and a not in (n.broadcast_address, n.network_address) for n in nets)


def refused(site: Site, p: dict) -> bool:
    """Whether this line of the firewall is one of ours who knocked at a door
    inside and was not let in. Not an answer that came too late, and nobody who
    is paused or banned: they are refused everywhere."""
    ours = {n.name for n in site.networks} | ({site.vpn.name} if site.vpn else set())
    if not p["known"] or p["act"] not in ("reject", "drop") or p["from"] not in ours or p["why"].startswith(("lcc ", "banIP/", "dns_tls_")) or not inside(site, p["dst"]):
        return False
    if p["proto"] == "tcp":
        flags = p["line"].split()
        return "SYN" in flags and "ACK" not in flags
    return not (p["proto"] == "udp" and p["dport"] >= 32768 > p["sport"])


class Scans:
    """Who tried what in the last ten minutes, and who knocked at a decoy."""

    def __init__(self) -> None:
        self._seen: dict[tuple[str, ...], dict[tuple[str, int], float]] = {}
        self._lock = threading.Lock()

    def add(self, site: Site, p: dict, at: float) -> dict | None:
        if not refused(site, p):
            return None
        seen = self._lately((site.id, p["mac"] or p["src"]), p, at)
        addresses, ports = {a for a, _ in seen}, sum(a == p["dst"] for a, _ in seen)
        if len(addresses) >= ADDRESSES:
            return findings.scan(p, "addresses", len(addresses), at)
        return findings.scan(p, "ports", ports, at) if ports >= PORTS else None

    def decoy(self, site: Site, p: dict, at: float) -> dict:
        seen = self._lately((site.id, p["mac"] or p["src"], "decoy"), p, at)
        doors = {port for a, port in seen if a == p["dst"] and port}
        return findings.decoy(p, len(doors) >= DOORS or len({a for a, _ in seen}) >= 2, at)

    def _lately(self, key: tuple[str, ...], p: dict, at: float) -> dict[tuple[str, int], float]:
        with self._lock:
            if len(self._seen) > 1000:
                self._seen = {k: v for k, v in self._seen.items() if max(v.values()) > at - SCAN}
            self._seen[key] = {k: t for k, t in self._seen.get(key, {}).items() if t > at - SCAN} | {(p["dst"], p["dport"]): at}
            return self._seen[key]


def slow(store: Store, device: str, wrong: re.Pattern, now: float) -> Counter:
    """address → how often it failed to log in to this device within a day."""
    out: Counter = Counter()
    for source, pid in (("dropbear", "[1]"), ("luci", "")):
        for *_, text in store.written(int(now - DAY), int(now) + 1, device, source):
            if m := wrong.match(f"{source}{pid}: {text}"):
                out[m[1]] += 1
    return out


def came_in(text: str) -> tuple[str, str] | None:
    """(with which key, or "password"; from where) for a login that worked."""
    m = LOGIN.match(text)
    return (m["key"] or "password", m["ssh"] or m["page"]) if m else None


def _places(store: Store) -> dict | None:
    """{"since": when it began, "had": {(with what, from where): the last day}}"""
    k = json.loads(store.note("logins") or "null")
    return k and k | {"had": {(how, place): day for how, place, day in k["had"]}}


def _keep(store: Store, k: dict) -> None:
    store.note("logins", json.dumps(k | {"had": sorted([*x, day] for x, day in k["had"].items())}))


def _learn(store: Store, by_ip: dict[str, dict], now: float) -> dict:
    had: dict[tuple[str, str], int] = {}
    for source, pid in (("dropbear", "[1]"), ("luci", "")):
        for _, at, *_, text in store.written(0, int(now), "", source):
            if got := came_in(f"{source}{pid}: {text}"):
                for place in {got[1], (by_ip.get(got[1]) or {}).get("mac") or got[1]}:
                    had[got[0], place] = max(had.get((got[0], place), 0), at // DAY)
    return {"since": int(now), "had": had}


def new_login(site: Site, store: Store, how: str, ip: str, by_ip: dict[str, dict], now: float) -> bool:
    """Whether nobody logged in to our devices from there with that before. On
    the first day it only learns, from the log as well."""
    with store.lock:
        k = _places(store) or _learn(store, by_ip, now)
        place, day = (by_ip.get(ip) or {}).get("mac") or ip, int(now // DAY)
        if k["had"].get((how, place)) == day:
            return False
        # Where only the address was known, it may be the same device all the same.
        new = (how, place) not in k["had"] and (how, ip) not in k["had"] and now - k["since"] > DAY
        k["had"][how, place] = day
        k["had"] = {x: d for x, d in k["had"].items() if d >= day - site.history.days}
        _keep(store, k)
    return new


def places(store: Store, macs: list[str], drop: bool = False) -> list[int]:
    """The last days somebody logged in to a device of ours from there. `drop`: forget them."""
    with store.lock:
        k = _places(store)
        mine = {x: d for x, d in k["had"].items() if x[1] in macs} if k else {}
        if drop and mine:
            _keep(store, k | {"had": {x: d for x, d in k["had"].items() if x not in mine}})
    return sorted(mine.values())


def uploads(store: Store, hour: int) -> list[dict]:
    """Who sent far more to the internet in this hour than in any before."""
    out, names = [], None
    for mac, up in store._all("select mac, up from usage where hour = ? and up >= ?", (hour, MUCH)):
        first, most = store._all("select min(hour), max(up) from usage where mac = ? and hour < ? and hour >= ?", (mac, hour, hour - BACK))[0]
        if first is not None and first <= hour - KNOWN and up >= TIMES * max(most, 1):
            names = store.known() if names is None else names
            out.append(findings.upload(mac, (names.get(mac) or {}).get("name") or mac, up, most, hour + 3599))
    return out
