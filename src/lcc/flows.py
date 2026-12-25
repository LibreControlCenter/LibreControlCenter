"""The connections of the devices, as a sign of what is on them: one that calls
an address again and again like clockwork, one that tries the same door at many
addresses, one that brings mail to many servers itself.

The gateway hands over what is open with every poll (monitor.uc). It is looked at
here, in memory: of an address nobody looked up a name for, when it was called
within the last day, and of the rest an hour. Only what was found is kept.
"""

from __future__ import annotations

import ipaddress
import statistics
import threading
from collections import deque
from functools import lru_cache

from . import findings
from .model import Site

HOUR, DAY = 3600, 86400
CALLS, SPAN = 12, 2.5 * HOUR               # so many calls over so long
FAST, SLACK, SHARE = 90, 0.2, 0.9          # seconds between two at least; how far off, and how many of them have to fit
NO_CALL = {53, 123, 853}                   # the time and names: by the clock, and often without a name
SPREADS = {22, 23, 139, 445, 1433, 2323, 3306, 3389, 5432, 5555, 5900, 6379, 7547, 8291, 37215, 52869}      # doors that malware tries at everybody
MANY, NOBODY = 20, 20                      # addresses within an hour: on the internet, and in the other networks where nobody answers
MAIL, SERVERS = 25, 5
MOST = 2000                                # addresses without a name that are watched for one device


@lru_cache(20000)
def _outside(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not a.is_multicast


class _Device:
    def __init__(self) -> None:
        self.open: dict[str, set[int]] = {}                    # "tcp 192.0.2.1 443" → the ports it is called from
        self.calls: dict[tuple[str, int], deque[float]] = {}
        self.tried: dict[tuple[str, int], dict[str, float]] = {}
        self.last = 0.0


def rhythm(times: list[float]) -> int | None:
    """Every how many seconds, if there is one. The polls are half a minute apart, so no better than that."""
    t: list[float] = []
    for x in times:
        if not t or x - t[-1] > FAST / 2:
            t.append(x)
    if len(t) < CALLS or t[-1] - t[0] < SPAN:
        return None
    gaps = [b - a for a, b in zip(t, t[1:])]
    m = statistics.median(gaps)
    fit = sum(abs(g - m) <= max(FAST / 2, SLACK * m) for g in gaps)
    return round(m) if m >= FAST and fit >= SHARE * len(gaps) else None


class Flows:
    def __init__(self) -> None:
        self._devices: dict[tuple[str, str], _Device] = {}
        self._answers: dict[str, dict[str, float]] = {}        # site → the addresses that names led to
        self._asks: dict[tuple[str, str], list[float]] = {}    # who looks up names here, and when it last asked a server of its own
        self._since: dict[str, tuple[float, float]] = {}       # site → since when the names are known without a gap, and the last poll
        self._polled: dict[str, float] = {}
        self._lock = threading.Lock()

    def names(self, site: Site, answers: list[str], askers: set[str], own: set[str], now: float) -> None:
        """Which addresses belong to a name, before `judge`. `askers`, `own`: MACs or addresses."""
        with self._lock:
            since, last = self._since.get(site.id, (now, now))
            self._since[site.id] = (since if now - last < HOUR else now), now
            have = self._answers.setdefault(site.id, {})
            have.update(dict.fromkeys(answers, now))
            if len(have) > 50000 or last // HOUR != now // HOUR:
                self._answers[site.id] = {a: t for a, t in have.items() if t > now - 2 * DAY}
                self._asks = {k: x for k, x in self._asks.items() if max(x) > now - DAY}
            for who in askers | own:
                x = self._asks.setdefault((site.id, who), [0.0, 0.0])
                x[0], x[1] = now if who in askers else x[0], now if who in own else x[1]

    def named(self, site: Site, now: float) -> tuple[set[str], set[str]]:
        """The addresses that names led to, and who asked a DNS server of its own today."""
        with self._lock:
            return set(self._answers.get(site.id, {})), {who for (s, who), (_, own) in self._asks.items() if s == site.id and own > now - DAY}

    def judge(self, site: Site, flows: dict[str, dict[str, list[int]]], by_ip: dict[str, dict], now: float) -> list[dict]:
        """`flows`: address → "tcp 192.0.2.1 443" → [how many nobody answered, the ports it is called from …]."""
        nets = [n.address for n in site.networks] + ([site.vpn.address] if site.vpn else [])
        own = {str(n.ip) for n in nets}
        out: list[dict] = []
        with self._lock:
            # What is open already when somebody starts to look was opened whenever.
            first = now - self._polled.get(site.id, 0.0) > 150
            self._polled[site.id] = now
            here: dict[tuple[str, str], dict[str, tuple[int, set[int]]]] = {}
            about: dict[tuple[str, str], tuple[dict, str]] = {}
            for ip, to in flows.items():
                try:
                    a = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                c = by_ip.get(ip) or {}
                if ip in own or (not c if a.version == 6 else not any(a in n.network for n in nets)):
                    continue
                who = site.id, c.get("mac") or ip
                about.setdefault(who, (c, ip))
                all_of = here.setdefault(who, {})
                for key, (none, *ports) in to.items():
                    had = all_of.get(key, (0, set()))
                    all_of[key] = had[0] + none, had[1] | set(ports)
            for who, all_of in here.items():
                d = self._devices.setdefault(who, _Device())
                out += self._one(site, d, who, all_of, *about[who], [n.network for n in nets], first, now)
                d.last = now
            for who, d in self._devices.items():
                if who[0] == site.id and who not in here:
                    d.open = {}
            self._devices = {k: d for k, d in self._devices.items() if d.last > now - DAY}
        return out

    def _one(self, site: Site, d: _Device, who: tuple[str, str], all_of: dict[str, tuple[int, set[int]]], c: dict, ip: str, nets: list, first: bool, now: float) -> list[dict]:
        out, answers = [], self._answers.get(site.id, {})
        for key, (none, ports) in all_of.items():
            new = ports - d.open.get(key, set())
            if first or not new:
                continue
            proto, to, door = key.split(" ")
            port = int(door)
            if _outside(to):
                if proto == "tcp" and port in SPREADS | {MAIL}:
                    d.tried.setdefault(("out", port), {})[to] = now
                if site.detection.names and to not in answers and port not in NO_CALL and ((to, port) in d.calls or len(d.calls) < MOST):
                    d.calls.setdefault((to, port), deque(maxlen=1000)).append(now)
            elif none and proto == "tcp" and any(ipaddress.ip_address(to) in n for n in nets):
                d.tried.setdefault(("in", port), {})[to] = now
        d.open = {k: p for k, (_, p) in all_of.items()}
        for (way, port), x in list(d.tried.items()):
            x, letters = {a: t for a, t in x.items() if t > now - HOUR}, port == MAIL and way == "out"
            if len(x) < (SERVERS if letters else MANY if way == "out" else NOBODY):
                d.tried[way, port] = x
                continue
            last = sorted(x, key=lambda a: -x[a])
            out.append(findings.mail(c, ip, last, now) if letters else findings.many(c, ip, port, way == "out", last, now))
            del d.tried[way, port]                             # it begins anew
        out += self._calls(site, d, who, c, ip, answers, now)
        return out

    def _calls(self, site: Site, d: _Device, who: tuple[str, str], c: dict, ip: str, answers: dict[str, float], now: float) -> list[dict]:
        out = []
        for (to, port), t in list(d.calls.items()):
            while t and t[0] < now - DAY:
                t.popleft()
            if not t or to in answers:                         # a name led there after all
                del d.calls[to, port]
            # Until a day of names is known, any address may belong to one.
            elif t[-1] == now and len(t) >= CALLS and now - self._since.get(site.id, (now, now))[0] >= DAY:
                if every := rhythm([x for x in t if x > now - 3 * HOUR]) or rhythm(list(t)):
                    asks, own = self._asks.get(who, (0.0, 0.0))
                    # Whoever never asks here may well have looked up a name somewhere else.
                    out.append(findings.calls(c, ip, to, port, every, asks > now - DAY and own < now - DAY, now))
                    del d.calls[to, port]
        return out
