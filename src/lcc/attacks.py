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

from .model import Site
from .store import Store

LINE = re.compile(r'^snort\[\d+\]: \[(?:1):(?P<sid>\d+):\d+\] "(?P<cut>Cut off: )?(?P<kind>[A-Z][A-Z-]*) (?P<what>.*?)" .*?'
                  r"\{(?P<proto>[^}]+)\} (?P<src>\S+) -> (?P<dst>\S+)$")
MALWARE = ("MALWARE", "EXPLOIT-KIT", "INDICATOR-COMPROMISE", "PUA")
AGAIN, MOST = 6 * 3600, 20                 # seconds until the same is told again; messages an hour, whoever scans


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
    return {"sid": int(m["sid"]), "cut": bool(m["cut"]), "kind": "malware" if m["kind"].startswith(MALWARE) else "attack",
            "what": m["what"], "proto": m["proto"].lower(), "src": src, "sport": sport, "dst": dst, "dport": dport}


def _ours(site: Site, ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n.address.network for n in site.networks) or bool(site.vpn and a in site.vpn.address.network)


def sides(site: Site, f: dict, by_ip: dict[str, dict]) -> dict:
    """Who of ours it is about, and who is at the other end."""
    inside = f["src"] in by_ip or _ours(site, f["src"])
    ip, other = (f["src"], f["dst"]) if inside else (f["dst"], f["src"])
    c = by_ip.get(ip) or {}
    return f | {"ip": ip, "mac": c.get("mac"), "who": c.get("name") or c.get("hostname") or ip, "other": other, "from_inside": inside}


def words(f: dict) -> str:
    end = ", cut off" if f["cut"] else ""
    if f["kind"] == "malware":
        return f"Malware traffic at {f['who']}: {f['what']}{end}"
    if f["from_inside"]:
        return f"Suspicious traffic from {f['who']}: {f['what']}{end}"
    return f"Attack on {f['who']} from {f['other']}: {f['what']}{end}"


class Told:
    def __init__(self) -> None:
        self._last: dict[tuple[str, str, int], float] = {}
        self._lock = threading.Lock()

    def tell(self, site: Site, store: Store, f: dict, by_ip: dict[str, dict], now: float) -> dict | None:
        f = sides(site, f, by_ip)
        key = (site.id, f["ip"], f["sid"])
        with self._lock:
            self._last = {k: t for k, t in self._last.items() if t > now - AGAIN}
            if key in self._last or sum(k[0] == site.id and t > now - 3600 for k, t in self._last.items()) >= MOST:
                return None
            self._last[key] = now
        return store.event("attack", words(f), "bad", f["mac"], now, sid=f["sid"], ip=f["ip"], other=f["other"])


def add(app: FastAPI, ctl: Any) -> None:
    @app.get("/api/sites/{site}/attacks")
    def attacks(site: str, days: int = 30) -> dict:
        """What was found, the same thing at the same client as one, the last first."""
        s, store, now = ctl.running(site), ctl.store(site), time.time()
        clients = ctl.monitor.live(site, s)["clients"]
        by_ip, by_mac = {c["ip"]: c for c in clients if c.get("ip")}, {c["mac"]: c for c in clients}
        out: dict[tuple[str, int], dict] = {}
        for r in store.lines(int(now - max(1, min(days, 400)) * 86400), source="snort", limit=5000):
            f = finding(f"snort[1]: {r['text']}")
            if not f:
                continue
            f = sides(s, f, by_ip)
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
