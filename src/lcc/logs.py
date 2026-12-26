"""The devices' own logs, kept here: what the firewall refused, and the rest.

A device has its log in memory: a restart empties it, and a busy hour pushes
the last one out. Every poll brings the lines that are new. The firewall's
become rows of their own, with names instead of addresses where the client is
known; the same thing over and over is one row with a count.
"""

from __future__ import annotations

import re
import threading
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from fastapi import FastAPI

from . import attacks, detect, findings, moves, said
from .load import load_site
from .model import Site
from .store import Store

LIMIT = "10/second"                       # lines per zone and rule: a scan must not fill the log
PACKET = re.compile(r"^(?:kernel: )?(?:\[\s*\d+\.\d+\] )?(?P<why>.*?)\s*IN=(?P<in>\S*) OUT=(?P<out>\S*) (?:MAC=(?P<mac>\S*) )?"
                    r"SRC=(?P<src>\S+) DST=(?P<dst>\S+) .*?PROTO=(?P<proto>\S+)(?: SPT=(?P<sport>\d+) DPT=(?P<dport>\d+))?")
ZONE = re.compile(r"^(reject|drop) (\S+) (in|out|forward):$")
BANIP = re.compile(r"^banIP/([\w.-]+)/(\w+)(?:/([\w.-]+))?:$")
# The kernel says it another way when it is about ARP.
ARP = re.compile(r"^(?:kernel: )?(?:\[\s*\d+\.\d+\] )?(?P<why>lcc foreign router:)\s*IN=(?P<in>\S*) .*?\bMACSRC=(?P<mac>\S+) IPSRC=(?P<src>\S+) MACDST=\S+ IPDST=(?P<dst>\S+)")
OWN = {"lcc banned:": ("Banned device", "drop"), "lcc waiting:": ("Waiting to be let in", "drop"),
       "lcc paused:": ("Paused", "reject"), "lcc time used up:": ("Time used up", "reject"),
       "lcc ha blocked:": ("Blocked by Home Assistant", "reject"), "lcc foreign DHCP:": ("Foreign DHCP server", "drop"), "lcc foreign router:": ("Pretends to be the router", "drop"),
       "lcc decoy:": ("Decoy", "reject"), "lcc isolated:": ("Isolated", "drop")}
PROTO = {"1": "icmp", "2": "igmp", "58": "icmpv6"}
# Somebody at the door of a device who did not get in: dropbear and LuCI. Who says
# no name only looked whether there is a door.
WRONG = re.compile(r"^(?:dropbear\[\d+\]: (?:Bad password attempt|Login attempt|Exit before auth(?= from <[^>]*>: \(user ))|luci: failed login).*?from <?([0-9a-fA-F.:]+?)(?::\d+)?>?(?::? |$)")
MANY, WITHIN, AGAIN = 5, 600, 3600
SOON = 5                                  # seconds until somebody who changes over is there
TOGETHER = 3600                           # seconds between two of the same that are told as one


def packet(site: Site, text: str) -> dict | None:
    """A line of the firewall as its parts, or None for any other line."""
    if a := ARP.match(text):
        net = next((n.name for n in site.networks if n.router_ip == a["src"]), a["in"])
        return {"why": a["why"], "known": True, "rule": "Pretends to be the router", "act": "drop", "from": net, "to": net, "src": a["src"], "sport": 0, "dst": a["dst"], "dport": 0,
                "proto": "arp", "mac": a["mac"].lower()}
    m = PACKET.match(text)
    if not m:
        return None
    why, raw = m["why"], (m["mac"] or "").split(":")
    rules = {_prefix(r): r for r in [*site.firewall.redirects, *site.firewall.rules]}
    rule, act, known = "", "drop", True
    if z := ZONE.match(why):
        act = z[1]
    elif b := BANIP.match(why):
        rule, act = "Threat blocking" + (f", {b[3]}" if b[3] else ""), b[2]
    elif why in OWN:
        rule, act = OWN[why]
    elif r := rules.get(why):
        rule, act = r.id, str(r.options.get("target") or "accept").lower()
        # Written before fw4 looked where the packet is going (render._leaves): the rule is not about this one.
        if r in site.firewall.rules and r.options.get("dest") not in (None, "*", to := _net(site, m["out"])) and to in ("wan", *(n.name for n in site.networks)):
            act = "past"
    elif why.startswith("dns_tls_"):
        rule, act = "DNS over TLS", "reject"
    else:
        rule, known = why.rstrip(": "), False         # a rule that is gone, or somebody else's: what became of the packet it does not say
    return {"why": why, "known": known, "rule": rule, "act": act, "from": _net(site, m["in"]), "to": _net(site, m["out"]) or "router",
            "src": m["src"], "sport": int(m["sport"] or 0), "dst": m["dst"], "dport": int(m["dport"] or 0),
            "proto": PROTO.get(m["proto"], m["proto"].lower()), "mac": ":".join(raw[6:12]).lower() if len(raw) >= 12 else ""}


def _prefix(r: Any) -> str:
    """What fw4 writes before a line of this rule: its own words, its name for
    a plain "yes", or what render.py gives one that refuses."""
    log = r.options.get("log")
    if isinstance(log, str) and log.lower() not in ("", "0", "1", "true", "yes", "on", "false", "no", "off"):
        return log.strip()
    return f"{r.options.get('name') or r.id if log else r.id}:"


def _net(site: Site, iface: str) -> str:
    if not iface:
        return ""
    for n in site.networks:
        if iface == f"br-lan.{n.vlan}":
            return n.name
    if any(iface in d.ways for d in site.devices):
        return "wan"
    return iface


class Logs:
    def __init__(self) -> None:
        self._wrong: dict[tuple[str, str, str], list[float]] = {}
        self._told: dict[tuple[str, str, str], float] = {}
        self._attacks, self._scans = attacks.Told(), detect.Scans()
        self.own = ""                                  # the fingerprint of the controller's key (own_key)
        self._trials: dict[str, tuple[float, dict[str, float]]] = {}     # site → until when, address of a test client → when it was found (trial.py)
        self._lock = threading.Lock()

    @contextmanager
    def trial(self, site: str) -> Iterator[None]:
        """Meanwhile, and shortly after in case a line comes late, what the test
        asks for is a test and nobody's fault."""
        self._trials[site] = (float("inf"), {})
        try:
            yield
        finally:
            self._trials[site] = (time.time() + WITHIN, self._trials[site][1])

    def seen(self, site: str, ip: str) -> float | None:
        return self._trials[site][1].get(ip) if site in self._trials else None

    def take(self, site: Site, store: Store, device: str, got: dict, clients: list[dict], uptime: float | None, now: float, macs: Iterable[str] = ()) -> list[dict]:
        """What one poll brought from one device. Returns events: who tried to
        get in. `macs`: those of our own devices."""
        by_ip = {c["ip"]: c for c in clients if c.get("ip")}
        by_mac = {c["mac"]: c for c in clients}
        name = lambda c: (c or {}).get("name") or (c or {}).get("hostname") or ""      # noqa: E731
        lines, packets, events, hits, last, wrong = [], [], [], [], None, set()
        # A device whose clock is wrong would write into another time, and nothing would be told any more.
        off = now - got["clock"] if got.get("clock") else 0
        off = off if abs(off) > 30 else 0
        if got.get("missed"):
            lines.append((int(now), device, 4, "lcc", f"{got['missed']} lines are missing: the log was full before they were read"))
        for at, priority, text in got.get("lines") or []:
            at = min(float(at) + off, now)
            if at < now - (uptime or 0) - 3600:              # from before the device knew the time
                at = now - (uptime or 0)
            p = packet(site, text)
            if p and p["act"] == "past":
                continue
            if p:
                # A rule writes its line and the zone writes the same packet again.
                same = (text.partition("IN=")[2], p["why"].startswith(("reject ", "drop ")))
                if last and same[1] and last == same[0]:
                    continue
                last = same[0]
                p |= {"who": name(by_mac.get(p["mac"]) or by_ip.get(p["src"])), "whom": name(by_ip.get(p["dst"])), "line": text[:500]}
                packets.append((int(at), device, p))
                if p["why"] == "lcc foreign DHCP:":
                    hits.append(h := findings.dhcp(p["from"], p["src"], p["mac"], p["who"], at))
                    if at > now - WITHIN and not findings.fine(site, h) and (e := self._stopped(site, store, device, p, now)):
                        events.append(e | {"hit": h})
                # One of ours that takes over for the router, or gives back, is nobody foreign.
                if p["proto"] == "arp" and p["mac"] not in macs:
                    hits.append(h := findings.router(p["from"], p, at))
                    if at > now - WITHIN and not findings.fine(site, h) and (e := self._attacks.router(site, store, device, p, now)):
                        events.append(e | {"hit": h})
                if h := self._scans.add(site, p, at):
                    hits.append(h)
                    if at > now - WITHIN and not findings.fine(site, h) and (e := self._attacks.scans(site, store, p, h, now)):
                        events.append(e | {"hit": h})
                if p["why"] == "lcc decoy:":
                    hits.append(h := self._scans.decoy(site, p, at))
                    if h["severity"] != "look" and at > now - WITHIN and not findings.fine(site, h) and (e := self._attacks.decoy(site, store, p, now)):
                        events.append(e | {"hit": h})
                if name_of := attacks.on_a_list(p):
                    hits.append(h := findings.address(p, name_of, at))
                    if at > now - WITHIN and not findings.fine(site, h) and (e := self._attacks.listed(site, store, p, name_of, now)):
                        events.append(e | {"hit": h})
                continue
            what, _, rest = text.partition(": ")
            lines.append((int(at), device, priority & 7, *((re.sub(r"\[\d+\]$", "", what), rest) if rest and " " not in what else ("", text))))
            if (w := WRONG.match(text)) and at > now - WITHIN:
                wrong.add(w[1])
                if self._many(site, device, w[1], now):
                    wrong.discard(w[1])
                    hits.append(h := self._wrongs(site, device, w[1], by_ip, at))
                    if not findings.fine(site, h) and (e := self._door(site, store, device, w[1], now)):
                        events.append(e | {"hit": h})
            if (c := detect.came_in(text)) and detect.new_login(site, store, *c, by_ip, now):
                e, h = self._first(site, store, device, *c, by_ip, at, now)
                hits.append(h)
                if at > now - WITHIN and not findings.fine(site, h):
                    events.append(e() | {"hit": h})
            if a := attacks.finding(text):
                a = attacks.sides(site, a, by_ip)
                hits.append(h := findings.snort(a, at))
                until, found = self._trials.get(site.id, (0, {}))
                if now < until and a["sid"] == attacks.TRIAL and a["from_inside"] and a["ip"] not in by_ip:
                    found[a["ip"]] = now
                    h |= {"test": 1, "whose": "test", "who": "test"}
                    continue
                if at > now - WITHIN and not findings.fine(site, h) and (e := self._attacks.tell(site, store, a, now)):
                    events.append(e | {"hit": h})
        store.log(lines, packets)
        # Who waits long enough between two tries is not many within ten minutes, but within a day.
        for ip, n in detect.slow(store, device, WRONG, now).items() if wrong else ():
            if ip in wrong and n >= detect.SLOW:
                hits.append(h := self._wrongs(site, device, ip, by_ip, now))
                if not findings.fine(site, h) and self._attacks.new(site, ip, f"slow {device}", now):
                    events.append(store.event("login", f"Failed logins at {device} from {ip}, {n} within a day", "bad", device, now, ip=ip) | {"hit": h})
        agreed = findings.book(site, store, hits)
        return findings.numbered(store, events) + [self._attacks.agreed(site, store, f, now) for f in agreed if f["last"] > now - WITHIN]

    def looked_up(self, site: Site, store: Store, hits: list[dict], now: float) -> list[dict]:
        """What names.py and flows.py found in one poll, as `take` does it with a log."""
        events = [e | {"hit": h} for h in findings.together(hits) if h["severity"] != "look" and not findings.fine(site, h) and (e := self._attacks.looked_up(site, store, h, now))]
        agreed = findings.book(site, store, hits)
        return findings.numbered(store, events) + [self._attacks.agreed(site, store, f, now) for f in agreed]

    def reported(self, site: Site, store: Store, h: dict, now: float) -> list[dict]:
        """What another program says about one of ours."""
        events = []
        if not findings.fine(site, h) and self._attacks.new(site, h["whose"], h["subject"], now):
            events.append(store.event("attack", f"{h['more']['by']} reports {h['who']}: {h['more']['what']}", "bad", h["whose"], now, ip=h["ip"]) | {"hit": h})
        findings.book(site, store, [h])
        return findings.numbered(store, events)

    def opened(self, site: Site, store: Store, hits: list[dict], now: float) -> list[dict]:
        """What doors.py found: only what is new is told."""
        events = []
        for h in hits:
            if h["more"].get("new") and not findings.fine(site, h) and self._attacks.new(site, h["whose"], f"port {h['subject']}", now):
                bad = h["severity"] == "likely"
                events.append(store.event("attack", f"{h['who']} offers a port that was closed before: {h['subject']}", "bad" if bad else "info", h["whose"], now, ip=h["ip"], port=h["more"]["port"]) | {"hit": h})
        findings.book(site, store, hits)
        return findings.numbered(store, events)

    @staticmethod
    def _wrongs(site: Site, device: str, ip: str, by_ip: dict[str, dict], at: float) -> dict:
        return findings.login(device, ip, by_ip.get(ip), ip in by_ip or attacks._ours(site, ip), at)

    def _first(self, site: Site, store: Store, device: str, how: str, ip: str, by_ip: dict[str, dict], at: float, now: float) -> tuple[Callable[[], dict], dict]:
        """A login that worked, from somewhere new. A key that the site knows is worth a look, anything else more."""
        keys = said.fingerprints(site.access.ssh_keys) | ({self.own: "LibreControlCenter"} if self.own else {})
        key = None if how == "password" else keys.get(how) or how[:17]
        h = findings.access(device, ip, by_ip.get(ip), key, how in keys, at)
        words = (f"First login at {device} from {h['who']}, with a password" if key is None else
                 f"First login at {device} from {h['who']}, with the key {key}" if how in keys else
                 f"Login at {device} from {h['who']} with a key that this site does not know")
        return lambda: store.event("login", words, "info" if how in keys else "bad", device, now, ip=ip), h

    def _stopped(self, site: Site, store: Store, device: str, p: dict, now: float) -> dict | None:
        """Somebody else's DHCP server, which the guard keeps away from everybody (render.guard_nft)."""
        key = (site.id, "dhcp", p["mac"] or p["src"])
        with self._lock:
            if self._told.get(key, 0) > now - AGAIN:
                return None
            self._told = {k: v for k, v in self._told.items() if v > now - AGAIN} | {key: now}
        who = ", ".join(x for x in (p["src"], p["who"] or p["mac"]) if x)
        return store.event("dhcp", f"Somebody else wanted to hand out addresses and was stopped at {device}, {p['from']}: {who}", "bad", p["mac"] or device, now, ip=p["src"])

    def _many(self, site: Site, device: str, ip: str, now: float) -> bool:
        key = (site.id, device, ip)
        with self._lock:
            tries = self._wrong[key] = [t for t in self._wrong.get(key, []) if t > now - WITHIN] + [now]
            if len(self._wrong) > 5000:
                self._wrong = {k: v for k, v in self._wrong.items() if v[-1] > now - WITHIN}
            return len(tries) >= MANY

    def _door(self, site: Site, store: Store, device: str, ip: str, now: float) -> dict | None:
        key = (site.id, device, ip)
        with self._lock:
            if self._told.get(key, 0) > now - AGAIN:
                return None
            self._told = {k: v for k, v in self._told.items() if v > now - AGAIN} | {key: now}
        return store.event("login", f"Failed logins at {device} from {ip}", "bad", device, now, ip=ip)


def own_key(key: str | Path) -> str:
    """The controller's own login, as the devices write it down every minute."""
    try:
        return next(iter(said.fingerprints([Path(f"{key}.pub").read_text()])), "")
    except (OSError, UnicodeDecodeError):
        return ""


def story(site: Site, store: Store, live: dict, snaps: dict[str, dict], since: int, until: int, q: str = "", device: str = "", source: str = "",
          show: str = "", limit: int = 100, own: str = "") -> dict:
    """The devices' log for a reader: a sentence for each thing that happened,
    the same within an hour as one. What is routine is left out and counted.
    `show`: "look" for what needs one, "all" with the routine lines."""
    seen, here = live.get("clients") or [], {}
    names = {m: k["name"] for m, k in store.known().items() if k["name"]} | {c["mac"]: c.get("name") or c.get("hostname") for c in seen}
    for c in seen:
        if c.get("ip"):
            here[c["ip"]] = c.get("name") or c.get("hostname")
    for c in site.clients:
        names |= dict.fromkeys(site.macs_of(c), c.name)
        if c.network and c.host:
            here[site.client_ip(c.name)] = c.name
    here |= {site.peer_ip(p): p.name for p in (site.vpn.peers if site.vpn else [])}
    wlans = {w.ssid: w.id for w in (site.wifi.wlans if site.wifi else [])}
    air = {(d, w.get("iface")): (wlans.get(w.get("ssid"), w.get("ssid") or ""), {"2g": "2.4 GHz", "5g": "5 GHz", "6g": "6 GHz"}.get(str(w.get("band")), str(w.get("band") or "")))
           for d, s in snaps.items() for w in s.get("wifi") or []}
    keys, words = said.fingerprints(site.access.ssh_keys), q.lower().split()
    name = lambda x: names.get(x.lower()) or here.get(x) or ""         # noqa: E731
    step = max(60, (until - since) // 72)
    graph, devices, sources = Counter(), Counter(), Counter()
    rows, last, look, hidden, came = [], {}, 0, 0, {}
    for key, at, dev, level, prog, text in store.written(since, until, device, source):
        usual = said.routine(prog, text, own)
        # The newest first: whoever came in was seen before the key that was too early.
        if m := said.CAME.match(text):
            came[dev, m[1]] = at
        elif (m := said.EARLY.match(text)) and came.get((dev, m[1]), at + 99) - at <= SOON:
            usual = True
        s = None if usual else said.sentence(prog, text, name, lambda i, d=dev: air.get((d, re.sub(r"-v\d+$", "", i)), (i, "")), keys)
        if words:
            all_of_it = f"{prog} {text} {dev} {said.filled(s) if s else ''}".lower()
            if not all(w in all_of_it for w in words):
                continue
        hidden += usual
        if usual and show != "all":
            continue
        row = {"key": key, "at": at, "since": at, "n": 1, "device": dev, "source": prog, "routine": usual,
               **(s or {"say": "", "more": "", "with": {}, "bad": "bad" if level <= 3 and not usual else "", "sta": ""}), "text": text}
        # A phone that changes between 2.4 and 5 GHz is not two things that happen.
        what = (dev, row["say"], *sorted((k, v) for k, v in row["with"].items() if k != "band")) if s else (dev, prog, said.STAMP.sub("", text))
        old = None if usual else last.get(what)
        again = old and old["since"] - at <= TOGETHER
        if not again:
            look += bool(row["bad"])
        if show == "look" and not row["bad"]:
            continue
        graph[(at - since) // step] += 1
        devices[dev] += 1
        sources[prog] += 1
        if again:
            old["n"], old["since"] = old["n"] + 1, at
            continue
        rows.append(row)
        if not usual:
            last[what] = row
    total, rows = len(rows), rows[:limit]
    for r in rows:
        beside = store.beside(r["at"], r["device"], r["sta"]) if r["sta"] else []
        r["lines"] = beside or [(r["at"], r["source"], r["text"])]
        r["why"] = next((why for part, why in said.WHY if any(part in x[2] for x in beside)), "") if r["say"].startswith("{sta} left") else ""
        del r["sta"], r["text"]
    return {"rows": rows, "total": total, "look": look, "routine": hidden, "step": step, "graph": sorted(graph.items()),
            "devices": devices.most_common(12), "sources": sources.most_common(12)}


def add(app: FastAPI, ctl: Any) -> None:
    def site_of(site: str) -> Site:
        return moves.overlay(load_site(ctl.site_dir(site), ctl.cfg.vault_password_file), ctl.store(site))

    @app.get("/api/sites/{site}/log/firewall")
    def firewall(site: str, q: str = "", network: str = "", action: str = "", seconds: int = 86400,
                 since: int | None = None, until: int | None = None, limit: int = 200, offset: int = 0,
                 net: str = "", dest: str = "", who: str = "", rule: str = "", dport: int = 0, key: int = 0) -> dict:
        """The newest first, and how many there were over the time, for a graph."""
        s, now = site_of(site), int(time.time())
        until = until or now + 1
        since = since or until - max(60, min(seconds, 1100 * 86400))
        out = ctl.store(site).packets(since, until, q, network, action, max(1, min(limit, 1000)), max(0, offset),
                                      {k: v for k, v in {"net": net, "dest": dest, "who": who, "rule": rule, "dport": dport, "key": key}.items() if v})
        titles = {r.id: str(r.options.get("name") or r.id) for r in [*s.firewall.redirects, *s.firewall.rules]}
        for r in out["rows"]:
            r["id"], r["rule"] = (r["rule"], titles[r["rule"]]) if r["rule"] in titles else (None, r["rule"])
        out["rules"] = [[r, titles.get(r, r), n] for r, n in out["rules"]]
        return out | {"on": s.firewall.log, "days": s.history.log_days, "since": since, "until": until}

    @app.get("/api/sites/{site}/log/devices")
    def devices(site: str, q: str = "", device: str = "", level: int = 7, seconds: int = 86400, limit: int = 200, offset: int = 0,
                source: str = "", since: int | None = None, until: int | None = None) -> dict:
        s = site_of(site)
        until = until or int(time.time()) + 1
        since = since or until - max(60, min(seconds, 1100 * 86400))
        store = ctl.store(site)
        rows = store.lines(since, q, device, level, max(1, min(limit, 1000)), max(0, offset), source, until)
        return store.tally(since, until, q, device, level, source) | {"rows": rows, "days": s.history.log_days, "since": since, "until": until}

    @app.get("/api/sites/{site}/log/told")
    def told(site: str, q: str = "", device: str = "", source: str = "", show: str = "", seconds: int = 86400, limit: int = 100,
             since: int | None = None, until: int | None = None) -> dict:
        """The same in sentences, for a reader (`story`)."""
        s = site_of(site)
        until = until or int(time.time()) + 1
        since = since or until - max(60, min(seconds, 1100 * 86400))
        out = story(s, ctl.store(site), ctl.monitor.live(site, s), ctl.monitor.snaps(site), since, until, q, device, source, show, max(1, min(limit, 1000)), own_key(ctl.cfg.ssh.key))
        return out | {"days": s.history.log_days, "since": since, "until": until}
