"""Which ports the devices offer, once a week, and which one is new.

The gateway knocks at some hundred doors of each device in the networks that the
site names, and hangs up when somebody opens. What was open before is no news; a
new one is told. A few that only old cameras and malware still use are noted the
first time as well.
"""

from __future__ import annotations

import ipaddress
import json
import shlex
import threading
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI

from . import actions, findings
from .model import Site
from .store import Store

SCRIPT = (Path(__file__).parent / "doors.uc").read_text()
REMOTE = 'f=$(mktemp); cat > "$f"; ucode "$f" %s; rc=$?; rm -f "$f"; exit $rc'
WEEK, HOUR, DAY = 7 * 86400, 3600, 86400
AT_ONCE = 20                               # devices an hour, so that nobody notices
NOTE = "doors"
NAMES = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "mail", 53: "DNS", 80: "a web page", 139: "Windows shares", 443: "a web page", 445: "Windows shares", 515: "printing", 548: "Apple shares",
         554: "video", 631: "printing", 1080: "a proxy", 1883: "MQTT", 2049: "NFS", 2323: "Telnet", 2375: "Docker", 3128: "a proxy", 3306: "MySQL", 3389: "remote desktop", 5432: "PostgreSQL",
         5555: "Android debugging", 5900: "VNC", 6379: "Redis", 7547: "remote maintenance", 8080: "a web page", 8291: "Winbox", 8443: "a web page", 8554: "video", 8883: "MQTT", 9100: "printing",
         9200: "Elasticsearch", 11211: "memcached", 27017: "MongoDB"}
PORTS = sorted({*NAMES, 81, 88, 110, 111, 135, 143, 389, 465, 587, 636, 873, 990, 993, 995, 1433, 1521, 1723, 1900, 2000, 2222, 2376, 3000, 3260, 4444, 5000, 5001, 5060, 5357, 5601, 5672, 5800,
                5901, 5984, 5985, 6000, 6443, 6667, 7000, 7001, 8000, 8001, 8008, 8009, 8081, 8088, 8090, 8123, 8181, 8200, 8888, 9000, 9090, 9443, 9999, 10000, 15672, 32400, 34567, 37215, 37777,
                49152, 52869, 62078})
# Whoever gets in there has the device, often without a password.
WRONG = {23, 2323, 2375, 4444, 5555, 6379, 7547, 37215, 52869, 34567}


def known(store: Store) -> dict[str, dict]:
    """MAC → {"at", "open"}."""
    return json.loads(store.note(NOTE) or "{}")


def called(port: int) -> str:
    return f"{port} ({NAMES[port]})" if port in NAMES else str(port)


def there(site: Site, clients: list[dict]) -> list[dict]:
    nets = [n.address.network for n in site.networks if n.name in site.detection.ports]
    ours = {str(n.address.ip) for n in site.networks} | {str(d.address) for d in site.devices}
    return [c for c in clients if c.get("ip") and c["ip"] not in ours and any(ipaddress.ip_address(c["ip"]) in n for n in nets)]


def due(site: Site, had: dict[str, dict], clients: list[dict], now: float) -> list[dict]:
    """Whose turn it is of those that are there, the longest wait first."""
    last = lambda c: (had.get(c["mac"]) or {}).get("at", 0)                         # noqa: E731
    return sorted((c for c in there(site, clients) if now - last(c) >= WEEK), key=last)[:AT_ONCE]


def judge(site: Site, store: Store, asked: list[dict], got: dict[str, list], now: float) -> list[dict]:
    """Writes down what is open and returns the hits. Whoever did not answer is asked again tomorrow."""
    had, hits = known(store), []
    for c in asked:
        answered, *ports = got.get(c["ip"]) or [False]
        was = had.get(c["mac"])
        if not answered:
            had[c["mac"]] = (was or {"open": None}) | {"at": round(now - WEEK + DAY)}
            continue
        first = not was or was["open"] is None
        before = set() if first else set(was["open"])
        for p in sorted(set(ports) - before):
            if not first or p in WRONG:
                hits.append(findings.opened(c, c["ip"], p, not first and p in WRONG, not first, now))
        had[c["mac"]] = {"at": round(now), "open": sorted(before | set(ports))}
    store.note(NOTE, json.dumps({m: x for m, x in had.items() if x["at"] > now - site.history.days * DAY}))
    return hits


def look(ctl: Any, name: str, site: Site, asked: list[dict], now: float) -> list[dict]:
    want = json.dumps({"at": [c["ip"] for c in asked], "ports": PORTS})
    text = actions.shell(site, site.gateway.name, REMOTE % shlex.quote(want), 300, ctl.cfg.ssh, SCRIPT, most=1_000_000)
    try:
        got = json.loads(text)
    except ValueError:
        raise RuntimeError(f"{site.gateway.name} cannot look which ports are open: {text.strip()[-200:] or 'no answer'}") from None
    store = ctl.store(name)
    hits = judge(site, store, asked, got, now)
    ctl.monitor.watch.tell(site, ctl.monitor.logs.opened(site, store, hits, now), now)
    return hits


def forget(store: Store, macs: list[str]) -> None:
    store.note(NOTE, json.dumps({m: x for m, x in known(store).items() if m not in macs}))


_busy: set[str] = set()


def settle(ctl: Any, name: str, site: Site, seen: dict, now: float | None = None) -> None:
    """After a poll: once an hour a few of those whose week is over."""
    store, now = ctl.store(name), now or time.time()
    if not site.detection.ports:
        if store.note(NOTE):
            store.note(NOTE, "")                               # switched off is forgotten
        return
    if ctl.sim or ctl.closed or name in _busy or now - float(store.note("doors asked") or 0) < HOUR or ctl.busy_devices(name):
        return
    if not (asked := due(site, known(store), seen["clients"], now)):
        return
    store.note("doors asked", str(int(now)))
    _busy.add(name)

    def go() -> None:
        try:
            look(ctl, name, site, asked, now)
        except Exception:  # noqa: BLE001 - it is tried again in an hour
            pass
        finally:
            _busy.discard(name)
    threading.Thread(target=go, daemon=True).start()


def add(app: FastAPI, ctl: Any) -> None:
    @app.get("/api/sites/{site}/ports")
    def ports(site: str) -> dict:
        """Which ports each device offered the last time, of those that are looked at."""
        s = ctl.running(site)
        names = {c["mac"]: c.get("name") or c.get("hostname") for c in ctl.monitor.live(site, s)["clients"]} | {m: c.title or c.name for c in s.clients for m in s.macs_of(c)}
        return {"list": [{"mac": m, "who": names.get(m) or m, "at": x["at"], "open": [{"port": p, "what": NAMES.get(p, ""), "wrong": p in WRONG} for p in x["open"]]}
                         for m, x in sorted(known(ctl.store(site)).items()) if x["open"] is not None]}

    @app.post("/api/sites/{site}/ports/{mac}")
    def now_(site: str, mac: str) -> dict:
        """Look at one device now."""
        s = ctl.running(site)
        if not s.detection.ports:
            raise ValueError("detection: no network is named in `ports`")
        c = next((c for c in there(s, ctl.monitor.live(site, s)["clients"]) if c["mac"] == mac.lower()), None)
        if not c:
            raise KeyError(f"{mac} is not there, or not in a network that is looked at")
        if not ctl.sim:
            look(ctl, site, s, [c], time.time())
        x = known(ctl.store(site)).get(c["mac"]) or {}
        return {"mac": c["mac"], "answered": x.get("open") is not None, "open": x.get("open") or []}
