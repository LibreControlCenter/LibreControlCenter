"""Known attacks that Snort found on the gateway, as sentences and as a list.

It writes one line per finding into the router's log, which comes here with the
rest (logs.py). A finding has a number, that of its rule: a rule that is wrong
about somebody here goes onto the site's `intrusion.ignore`.
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from typing import Any

from fastapi import FastAPI

from .model import MAC, Site
from .store import Store

LINE = re.compile(r'^snort\[\d+\]: \[(?:1|7):(?P<sid>\d+):\d+\] "(?:(?P<cut>Cut off: )|(?P<sure>Sure: ))?(?P<answer>Answer: )?(?P<kind>[A-Z][A-Z-]*) (?P<what>.*?)" .*?'
                  r"\{(?P<proto>[^}]+)\} (?P<src>\S+) -> (?P<dst>\S+)$")
# What banIP writes about somebody inside. Its own list of who failed to log in is not one of the known.
LISTED = re.compile(r"^banIP/outbound/\w+/(?!blocklist|allowlist)([\w-]+)\.v[46]")
MALWARE = ("MALWARE", "EXPLOIT-KIT", "INDICATOR-COMPROMISE", "PUA")
TRIAL = 24017                              # the rule that "Test the detection" sets off (trial.py)
AGAIN, MOST, EACH = 6 * 3600, 20, 8        # seconds until the same is told again; messages an hour, whoever scans; about one of ours


def _end(text: str) -> tuple[str, int]:
    """An address and its port: "10.0.0.1:80", "2001:db8::1:80", or without one."""
    host, _, port = text.rpartition(":")
    for h, p in ((host, port), (text, "0")):
        try:
            return str(ipaddress.ip_address(h.strip("[]"))), int(p)
        except ValueError:
            continue
    return text, 0


def finding(text: str) -> dict | None:
    m = LINE.match(text)
    if not m:
        return None
    (src, sport), (dst, dport) = _end(m["src"]), _end(m["dst"])
    return {"sid": int(m["sid"]), "cut": bool(m["cut"]), "sure": bool(m["cut"] or m["sure"]) and not m["kind"].startswith("PUA"), "kind": "malware" if m["kind"].startswith(MALWARE) else "attack", "answer": bool(m["answer"]),
            "what": m["what"], "proto": m["proto"].lower(), "src": src, "sport": sport, "dst": dst, "dport": dport}


def _ours(site: Site, ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n.address.network for n in site.networks) or bool(site.vpn and a in site.vpn.address.network)


def sides(site: Site, f: dict, by_ip: dict[str, dict]) -> dict:
    """Who of ours it is about, and who is at the other end. It is whoever sent
    it, except for what malware gets as an answer: that one has asked for it."""
    ours = lambda ip: ip in by_ip or _ours(site, ip)                             # noqa: E731
    name = lambda ip: (c := by_ip.get(ip) or {}).get("name") or c.get("hostname") or ip      # noqa: E731
    asked = f.get("answer") and f["kind"] == "malware" and ours(f["dst"])
    inside = asked or ours(f["src"])
    ip, other = (f["dst"], f["src"]) if asked or not inside else (f["src"], f["dst"])
    return f | {"ip": ip, "mac": (by_ip.get(ip) or {}).get("mac"), "who": name(ip), "other": other, "from_inside": inside,
                "whom": name(other) if inside and ours(other) else None}


def words(f: dict) -> str:
    end = ", cut off" if f["cut"] else ""
    if f["kind"] == "malware":
        return f"Malware traffic at {f['who']}: {f['what']}{end}"
    if f.get("whom"):
        return f"{f['who']} sends something suspicious to {f['whom']}: {f['what']}{end}"
    if f["from_inside"]:
        return f"Suspicious traffic from {f['who']}: {f['what']}{end}"
    return f"Attack on {f['who']} from {f['other']}: {f['what']}{end}"


def on_a_list(p: dict) -> str | None:
    """The blocklist, if one of ours wanted to go where the threat blocking lets
    nobody go: that is how a device with malware on it gives itself away. Some
    lists have private ranges on them as well, and nobody bad is there."""
    m = LISTED.match(p["why"])
    return m[1] if m and _outside(p["dst"]) else None


def _outside(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


class Told:
    def __init__(self) -> None:
        self._last: dict[tuple[str, str, int | str, bool], float] = {}
        self._lock = threading.Lock()

    def new(self, site: Site, ip: str, what: int | str, now: float, outside: bool = False) -> bool:
        """Whether to tell it. `outside`: somebody out there tried something. That
        never ends, and must not use up what there is for our own devices; nor
        may one of those make so much noise that the others go unheard."""
        key = (site.id, ip, what, outside)
        with self._lock:
            self._last = {k: t for k, t in self._last.items() if t > now - AGAIN}
            lately = [k for k, t in self._last.items() if k[0] == site.id and k[3] == outside and t > now - 3600]
            if key in self._last or len(lately) >= (MOST if outside else 2 * MOST) or not outside and sum(k[1] == ip for k in lately) >= EACH:
                return False
            self._last[key] = now
        return True

    def listed(self, site: Site, store: Store, p: dict, name: str, now: float) -> dict | None:
        if not self.new(site, p["src"], name, now):
            return None
        return store.event("attack", f"{p['who'] or p['src']} wanted to reach {p['dst']}, which is on the blocklist {name}, and was stopped",
                           "bad", p["mac"] or None, now, ip=p["src"], other=p["dst"], list=name)

    def tell(self, site: Site, store: Store, f: dict, now: float) -> dict | None:
        if not self.new(site, f["ip"], f["sid"], now, not f["from_inside"]):
            return None
        return store.event("attack", words(f), "bad", f["mac"], now, sid=f["sid"], ip=f["ip"], other=f["other"])

    def scans(self, site: Site, store: Store, p: dict, h: dict, now: float) -> dict | None:
        if not self.new(site, p["src"], "scan", now):
            return None
        who = p["who"] or p["src"]
        said = f"{who} tries many addresses in the other networks and is refused" if h["subject"] == "addresses" else f"{who} tries many ports at {p['whom'] or p['dst']} and is refused"
        return store.event("attack", said, "bad", p["mac"] or None, now, ip=p["src"], other=p["dst"])

    def decoy(self, site: Site, store: Store, p: dict, now: float) -> dict | None:
        if not self.new(site, p["src"], "decoy", now):
            return None
        return store.event("attack", f"{p['who'] or p['src']} knocks at the doors of {p['dst']}, which is only there as a decoy", "bad", p["mac"] or None, now, ip=p["src"], other=p["dst"])

    def looked_up(self, site: Site, store: Store, h: dict, now: float) -> dict | None:
        """What names.py and flows.py found."""
        if not self.new(site, h["ip"], f"{h['kind']} {h['subject']}", now):
            return None
        who, what, more = h["who"], h["subject"], h["more"]
        if h["family"] != "names":
            said = (f"{who} calls {what} every {round(more['every'] / 60)} minutes, and no name led there, like malware that waits for orders" if h["kind"] == "calls" else
                    f"{who} brings mail to many servers itself, like a device that sends spam" if h["kind"] == "mail" else
                    f"{who} tries port {more['port']} at many addresses on the internet, like malware that spreads" if what.startswith("internet") else
                    f"{who} tries port {more['port']} at many addresses in the other networks where nobody answers")
            return store.event("attack", said, "bad", h["whose"] if MAC.match(h["whose"]) else None, now, ip=h["ip"], other=(h["others"] or [""])[0])
        said = (f"{who} looks up many made-up names that do not exist, like malware that searches for its server" if h["kind"] == "made-up" else
                f"{who} sends questions that are no names, and data may be hidden in them" if what == "?" else
                f"{who} looks up so many long names under {what} that data may be hidden in them" if h["kind"] == "hidden" else
                f"{who} looked up {what}, which is on a list of dangerous names" + (", and got no answer" if more.get("cut") else ""))
        return store.event("attack", said, "bad", h["whose"] if MAC.match(h["whose"]) else None, now, ip=h["ip"], other=what)

    def router(self, site: Site, store: Store, device: str, p: dict, now: float) -> dict | None:
        """Somebody says that the router's address is their own, and gets what is for the router."""
        if not self.new(site, p["mac"], "router", now):
            return None
        return store.event("attack", f"Somebody pretends to be the router in {p['from']} and was stopped at {device}: {p['who'] or p['mac']}", "bad", p["mac"], now, ip=p["src"])

    def agreed(self, site: Site, store: Store, f: dict, now: float) -> dict:
        """What two detectors say is told in any case, whoever else makes noise."""
        return store.event("attack", f"Two different signs of malware at {f['who']}", "bad", f["whose"] if MAC.match(f["whose"]) else None, now, ip=f["ip"], finding=f["id"])


def add(app: FastAPI, ctl: Any) -> None:
    @app.get("/api/sites/{site}/attacks")
    def attacks(site: str, days: int = 30) -> dict:
        """What was found, the same thing at the same client as one, the last first."""
        s, store, now = ctl.running(site), ctl.store(site), time.time()
        clients = ctl.monitor.live(site, s)["clients"]
        by_ip, by_mac = {c["ip"]: c for c in clients if c.get("ip")}, {c["mac"]: c for c in clients}
        tests = [(f["ip"], f["first"], f["last"]) for f in store.findings("test = 1")]
        out: dict[tuple[str, int], dict] = {}
        for r in store.lines(int(now - max(1, min(days, 400)) * 86400), source="snort", limit=5000):
            f = finding(f"snort[1]: {r['text']}")
            if not f:
                continue
            f = sides(s, f, by_ip)
            if f["sid"] == TRIAL and any(f["ip"] == ip and a <= r["at"] <= b for ip, a, b in tests):
                continue                               # nobody's fault (trial.py)
            had = out.setdefault((f["ip"], f["sid"]), f | {"last": r["at"], "count": 0, "others": []})
            had["count"] += 1
            had["first"] = r["at"]
            if f["other"] not in had["others"] and len(had["others"]) < 5:
                had["others"].append(f["other"])
        # Whose address it was at the time, even if it is somebody else's by now.
        for e in store.events(2000):
            f = out.get((e["data"].get("ip"), e["data"].get("sid"))) if e["kind"] == "attack" and e["who"] else None
            if f and (c := by_mac.get(e["who"])):
                f |= {"mac": e["who"], "who": c.get("name") or c.get("hostname") or f["ip"]}
        return {"list": list(out.values())[:200]}
