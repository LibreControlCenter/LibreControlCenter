"""Isolating a device: for some hours nobody hears from it, not the internet, not
another network, and as far as it can be done nobody beside it either. One tap
does it, or the controller by itself for what is sure (`detection.isolate`).

Who is isolated stands in the site's store and not in the site: it ends by
itself. After every poll each device is compared with that (apart.sh has the
whole list each time), so one that was restarted is right again by itself.

What a switch chip passes from port to port never comes by a firewall. A port
that leads to nobody else is switched off for that time. Otherwise it is said
that the device still reaches whoever is plugged in beside it.
"""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, Request

from . import actions, findings, people
from .model import MAC, Site
from .store import Store

SCRIPT = (Path(__file__).parent / "apart.sh").read_text()
NOTE = "isolated"
MOST = 200
KNOWN = 3600                               # so long nobody else may have been seen at a port before it counts as theirs alone
FORGET = 7 * 86400
RECENT = 900                               # a finding older than that isolates nobody by itself


class Neighbours:
    """Who was seen at which port."""
    def __init__(self) -> None:
        self._at: dict[tuple[str, str, str], dict[str, float]] = {}
        self._since: dict[str, float] = {}
        self._lock = threading.Lock()

    def look(self, site: Site, seen: dict, now: float) -> None:
        with self._lock:
            self._since.setdefault(site.id, now)
            for c in seen["clients"]:
                via = c.get("via") or {}
                if via.get("port"):
                    self._at.setdefault((site.id, via["device"], via["port"]), {})[c["mac"]] = now
            if len(self._at) > 2000:
                self._at = {k: v for k, v in self._at.items() if max(v.values()) > now - FORGET}

    def alone(self, site: Site, device: str, port: str, macs: set[str], now: float) -> bool:
        with self._lock:
            had = {m for m, t in self._at.get((site.id, device, port), {}).items() if t > now - FORGET}
            return now - self._since.get(site.id, now) >= KNOWN and bool(had) and had <= macs


def noted(store: Store, now: float) -> dict[str, dict]:
    """MAC → {"until", "since", "name", "by", "finding", "via"}, of those it still counts for."""
    return {m: x for m, x in json.loads(store.note(NOTE) or "{}").items() if x["until"] > now}


def macs_of(site: Site, mac: str) -> list[str]:
    return next((all_ for c in site.clients if mac in (all_ := site.macs_of(c))), [mac])


def never(ctl: Any, name: str, site: Site, asks: str | None = None) -> dict[str, str]:
    """MAC → why it is never isolated. `asks`: the address of whoever wants it."""
    snaps = ctl.monitor.snaps(name)
    seen = ctl.monitor.live(name, site)["clients"]
    out = {m: "it is on the list of those that never are" for who in site.detection.never for c in site.people(who) for m in site.macs_of(c)}
    if asks:
        out |= {m: "you are using it right now" for c in seen if c.get("ip") == asks for m in macs_of(site, c["mac"])}
    here = {x["asker"] for x in snaps.values() if x.get("asker")}
    out |= {m: "LibreControlCenter runs on it" for c in seen if c.get("ip") in here for m in macs_of(site, c["mac"])}
    if ha := site.integrations.homeassistant:
        out |= {m: "Home Assistant runs on it" for m in site.macs_of(site.client(ha.client))}
    return out | {nd["mac"].lower(): "it is one of your own devices" for s in snaps.values() for nd in (s.get("netdevs") or {}).values() if nd.get("mac")}


def isolate(ctl: Any, name: str, site: Site, mac: str, seconds: int, by: Any = None, finding: dict | None = None, asks: str | None = None) -> dict:
    """`by`: who wanted it, None if nobody did."""
    store, now = ctl.store(name), time.time()
    if why := never(ctl, name, site, asks).get(mac):
        raise ValueError(f"this device is never isolated: {why}")
    c = next((c for c in ctl.monitor.live(name, site)["clients"] if c["mac"] == mac), {})
    who = next((x.title or x.name for x in site.clients if mac in site.macs_of(x)), None) or c.get("hostname") or (finding or {}).get("who") or mac
    with store.lock:
        have = noted(store, now)
        mac = next((m for m in macs_of(site, mac) if m in have), mac)      # once for each device, whatever address it has
        if mac not in have and len(have) >= MOST:
            raise ValueError("too many are isolated already")
        had = have.get(mac)
        x = {"until": round(now + seconds), "since": had["since"] if had else round(now), "name": who, "by": by is not None, "finding": (finding or {}).get("id"), "via": c.get("via")}
        store.note(NOTE, json.dumps(have | {mac: x}))
    long = people.lasts(max(1, round(seconds / 60)))
    if by is not None:
        store.event("applied", f"{who} is isolated for {long}", "info", mac, user=by)
    else:
        ctl.monitor.watch.tell(site, [store.event("attack", f"{who} was isolated for {long}, because it is sure that something is wrong with it", "bad", mac, ip=(finding or {}).get("ip"), finding=(finding or {}).get("id"))], now)
    return x | {"mac": mac}


def release(ctl: Any, name: str, site: Site, mac: str, by: Any) -> None:
    store = ctl.store(name)
    with store.lock:
        have = noted(store, time.time())
        if not set(macs_of(site, mac)) & set(have):
            raise KeyError(f"{mac} is not isolated")
        x = have.pop(next(m for m in macs_of(site, mac) if m in have))
        store.note(NOTE, json.dumps(have))
        # What was found until now isolates it no second time.
        store.note("released", json.dumps({m: t for m, t in json.loads(store.note("released") or "{}").items() if t > time.time() - RECENT} | {mac: time.time()}))
    if not ctl.sim:
        people.run(ctl, site, [(d.name, people.kick_command(macs_of(site, mac), 0)) for d in site.devices if not d.is_switch])
    store.event("applied", f"{x['name']} is not isolated any more", "info", mac, user=by)


def _by_itself(ctl: Any, name: str, site: Site, now: float) -> None:
    """What is sure, if the site wants that."""
    if site.detection.isolate != "sure":
        return
    store = ctl.store(name)
    have, free = noted(store, now), json.loads(store.note("released") or "{}")
    for f in store.findings("severity = 'sure' and role = 'suspect' and state = 'open' and test = 0 and last >= ?", (int(now - RECENT),)):
        mac = f["whose"]
        if not MAC.match(mac) or findings.fine(site, f) or f["last"] <= free.get(mac, 0) or any(m in have for m in macs_of(site, mac)):
            continue
        try:
            have[mac] = isolate(ctl, name, site, mac, site.detection.hours * 3600, None, f)
        except ValueError:
            pass                                       # one that never is: the finding itself was told


def wanted(ctl: Any, site: Site, have: dict[str, dict], snaps: dict[str, dict], now: float) -> dict[str, list[str]]:
    """device → what apart.sh is told there."""
    who = {m: x["until"] - round(now) for mac, x in have.items() for m in macs_of(site, mac)}
    out = {d.name: [f"{m}/{s}" for m, s in sorted(who.items())] for d in site.devices}
    for mac, x in have.items():
        if (port := _port(ctl, site, mac, x, have, snaps, now)):
            out[port[0]].append(f"port:{port[1]}/{who[mac]}")
    return {n: sorted(dict.fromkeys(v)) for n, v in out.items()}


def _port(ctl: Any, site: Site, mac: str, x: dict, have: dict[str, dict], snaps: dict[str, dict], now: float) -> tuple[str, str] | None:
    """The port that may be switched off: nobody else was ever seen there, and no device of ours hangs on it."""
    via = x.get("via") or {}
    d = next((d for d in site.devices if d.name == via.get("device")), None)
    if not d or not via.get("port") or via["port"] in d.ways or not _plain(via["port"]):
        return None
    spec = d.ports.get(via["port"])
    if spec and (spec.tagged or spec.beside):
        return None
    if via["port"] in (((snaps.get(d.name) or {}).get("apart") or {}).get("ports") or {}):
        return d.name, via["port"]                     # off already
    everyone = {m for y in have for m in macs_of(site, y)}
    return (d.name, via["port"]) if ctl.apart.alone(site, d.name, via["port"], everyone, now) else None


def _plain(name: str) -> bool:
    return name.replace("-", "").replace("_", "").replace(".", "").isalnum() and len(name) < 16


def settle(ctl: Any, name: str, site: Site, seen: dict, snaps: dict[str, dict], now: float) -> None:
    """After a poll: each device has the list, and nobody of them is in the Wi-Fi."""
    ctl.apart.look(site, seen, now)
    _by_itself(ctl, name, site, now)
    store = ctl.store(name)
    with store.lock:
        old = json.loads(store.note(NOTE) or "{}")
        have = noted(store, now)
        for c in seen["clients"]:                      # where it is by now
            for mac, x in have.items():
                if c["mac"] in macs_of(site, mac) and c.get("via"):
                    x["via"] = c["via"]
        if have != old:
            store.note(NOTE, json.dumps(have))
    for mac, x in old.items():
        if mac not in have:
            store.event("applied", f"{x['name']} is not isolated any more", "info", mac)
    if ctl.sim or ctl.closed:
        return
    jobs = _jobs(ctl, site, seen["clients"], snaps, have, now)
    with ctl.apart_lock:
        if not jobs or name in ctl.apart_busy:
            return                                     # the next poll sees what is missing
        ctl.apart_busy.add(name)

    def go() -> None:
        try:
            send(ctl, site, jobs)
        finally:
            with ctl.apart_lock:
                ctl.apart_busy.discard(name)
    threading.Thread(target=go, daemon=True).start()


def _jobs(ctl: Any, site: Site, clients: list[dict], snaps: dict[str, dict], have: dict[str, dict], now: float) -> list[tuple[str, str, str | None]]:
    """(device, command, its input): who does not have the list, and where one of them is in the Wi-Fi."""
    want = wanted(ctl, site, have, snaps, now)
    jobs: list[tuple[str, str, str | None]] = [(n, " ".join(["sh -s", *want[n]]), SCRIPT) for n, s in snaps.items() if n in want and not _same(want[n], s.get("apart") or {})]
    mine = {m: x["until"] - round(now) for mac, x in have.items() for m in macs_of(site, mac)}
    for c in clients:
        if c["mac"] in mine and (c.get("via") or {}).get("ssid"):
            jobs += [(d.name, people.kick_command([c["mac"]], mine[c["mac"]]), None) for d in site.devices if not d.is_switch and d.name in snaps]
    return jobs


def _same(want: list[str], there: dict) -> bool:
    macs = {x.partition("/")[0]: int(x.partition("/")[2]) for x in want if not x.startswith("port:")}
    ports = {x[5:].partition("/")[0] for x in want if x.startswith("port:")}
    got = there.get("macs") or {}
    return set(macs) == set(got) and all(abs(macs[m] - got[m]) < 120 for m in macs) and ports == {p for p, off in (there.get("ports") or {}).items() if off} and not (set(there.get("ports") or {}) - ports)


def send(ctl: Any, site: Site, jobs: list[tuple[str, str, str | None]]) -> None:
    def one(job: tuple[str, str, str | None]) -> None:
        try:
            actions.shell(site, job[0], job[1], 20, ctl.cfg.ssh, given=job[2])
        except RuntimeError:
            pass                                       # it is away, or did not take it: the next poll tells
    with ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(one, jobs))


def at_once(ctl: Any, name: str, site: Site) -> None:
    """Without waiting for the next poll, and then a look at what became of it."""
    if not ctl.sim:
        now, snaps = time.time(), ctl.monitor.snaps(name)
        send(ctl, site, _jobs(ctl, site, ctl.monitor.live(name, site)["clients"], snaps, noted(ctl.store(name), now), now))
    ctl.monitor.look_again(name)


def listed(ctl: Any, name: str, site: Site) -> list[dict]:
    """For the page: who, until when, and how far it goes. `cut`: "yes", "partly"
    (it still reaches whoever is plugged in beside it), or "not yet"."""
    now, snaps = time.time(), ctl.monitor.snaps(name)
    have, gateway = noted(ctl.store(name), now), (snaps.get(site.gateway.name) or {}).get("apart") or {}
    out = []
    for mac, x in have.items():
        via, there = x.get("via") or {}, mac in (gateway.get("macs") or {}) or bool(ctl.sim)
        off = via.get("port") and ((snaps.get(via.get("device")) or {}).get("apart") or {}).get("ports", {}).get(via["port"])
        beside = via.get("port") and not off and not ctl.sim
        out.append({"mac": mac, "macs": macs_of(site, mac), "name": x["name"], "until": x["until"], "since": x["since"], "by_itself": not x["by"], "finding": x["finding"],
                    "cut": "not yet" if not there else "partly" if beside else "yes"})
    return sorted(out, key=lambda x: x["until"])


def add(app: FastAPI, ctl: Any) -> None:
    @app.post("/api/sites/{site}/isolated")
    def put(site: str, request: Request, mac: str = Body(...), hours: int | None = Body(None, ge=1, le=720), finding: int | None = Body(None)) -> dict:
        """Counts at once. `hours`: without it as long as the site says. The answer
        says whether it is cut off already; /live goes on saying it."""
        s, mac = ctl.running(site), mac.lower()
        if not MAC.match(mac):
            raise ValueError(f"{mac!r} is not a MAC address")
        f = next(iter(ctl.store(site).findings("id = ?", (finding,))), None) if finding else None
        isolate(ctl, site, s, mac, (hours or s.detection.hours) * 3600, request.state.user or "", f, request.client.host if request.client else None)
        at_once(ctl, site, s)
        return next(x for x in listed(ctl, site, s) if mac in x["macs"])

    @app.delete("/api/sites/{site}/isolated/{mac}")
    def free(site: str, mac: str, request: Request) -> dict:
        s = ctl.running(site)
        release(ctl, site, s, mac.lower(), request.state.user or "")
        at_once(ctl, site, s)
        return {"mac": mac.lower()}
