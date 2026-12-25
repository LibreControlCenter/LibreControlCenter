"""Learning what one device needs: for 14 days it is noted which names it looks up
and whom it reaches, and then rules are proposed that let it do exactly that.

An exception from "only what was found is kept", so it is only for a device that
somebody has named here, and it ends by itself. When the days are over the notes
become the proposal, and that is forgotten once its rules are on the router, after a
month, or as soon as somebody says so. Nothing is changed by itself: the proposal is
what `POST /changes` takes.

It goes by what the detectors read anyway (names.py, flows.py), so both have to be on.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from typing import Any

from fastapi import Body, FastAPI, Request

from .model import MAC, Rule, Site
from .moves import random
from .names import NAME, of
from .store import Store

NOTE = "learning"
DAY = 86400
DAYS, KEPT = 14, 30 * DAY
ATONCE = 10
NAMES, PLACES = 300, 200                   # more than that, and rules are no way to describe it
FEW = 3                                    # so many names under one, and it is the one that counts


def noted(store: Store) -> dict[str, dict]:
    """MAC → {"name", "since", "until", "done", "names", "doors", "to", "inside", "much", "own"}."""
    return json.loads(store.note(NOTE) or "{}")


def _put(store: Store, have: dict[str, dict]) -> None:
    store.note(NOTE, json.dumps(have))


def about(store: Store, macs: list[str], drop: bool = False) -> list[dict]:
    """For privacy.py: all that is noted about one device, or gone with it."""
    with store.lock:
        have = noted(store)
        mine = [have.pop(m) for m in macs if m in have]
        if drop and mine:
            _put(store, have)
    return [{"since": x["since"], "until": x["until"], "names": x["names"], "places": x["to"] + x["inside"]} for x in mine]


def _client(site: Site, mac: str) -> Any:
    return next((c for c in site.clients if mac in site.macs_of(c)), None)


def look(site: Site, store: Store, asked: dict[str, dict[str, list[int]]] | None, flows: dict[str, dict[str, list[int]]] | None,
         named: set[str], own: set[str], by_ip: dict[str, dict], now: float) -> list[str]:
    """After a poll. `named`: the addresses that names led to; `own`: who asks a DNS
    server of its own. Returns the names of those whose time is over."""
    with store.lock:
        have = noted(store)
        if not have:
            return []
        was, over = json.dumps(have), []
        ways = {m: x for mac, x in have.items() if (c := _client(site, mac)) for m in site.macs_of(c)}
        ours = (f".{site.dns.domain}", ".in-addr.arpa", ".ip6.arpa")
        mine = {str(n.address.ip) for n in site.networks} | ({str(site.vpn.address.ip)} if site.vpn else set())
        for ip in {*(asked or {}), *(flows or {})}:
            x = ways.get((by_ip.get(ip) or {}).get("mac", ""))
            if not x or x["done"]:
                continue
            for name, n in ((asked or {}).get(ip) or {}).items():
                asks, cut, gone = (*n, 0, 0, 0)[:3]
                if asks > cut + gone and NAME.match(name) and not name.endswith(ours):
                    _add(x, "names", name, NAMES)
            for key, (none, *ports) in ((flows or {}).get(ip) or {}).items():
                proto, to, port = key.split(" ")
                if none >= len(ports) or to in mine or proto not in ("tcp", "udp"):
                    continue                               # nobody answered, or it is the router itself
                a = ipaddress.ip_address(to)
                if a.is_multicast or a.is_link_local or a.is_loopback or a.is_unspecified or a.is_reserved or to.endswith(".255"):
                    continue
                if any(a in n.address.network for n in site.networks) or site.vpn and a in site.vpn.address.network:
                    _add(x, "inside", key, PLACES)
                elif to in named:
                    _add(x, "doors", f"{proto} {port}", PLACES)
                else:
                    _add(x, "to", key, PLACES)
            if (by_ip.get(ip) or {}).get("mac") in own:
                x["own"] = True
        for mac, x in list(have.items()):
            # An address whose name came only later is one of the named ones.
            for key in [k for k in x["to"] if k.split(" ")[1] in named]:
                proto, _, port = key.split(" ")
                x["to"].remove(key)
                _add(x, "doors", f"{proto} {port}", PLACES)
            if not _client(site, mac):
                del have[mac]                              # it is nobody's any more
            elif not x["done"] and now >= x["until"]:
                x["done"] = True
                over.append(x["name"])
            elif x["done"] and now >= x["until"] + KEPT:
                del have[mac]
        if json.dumps(have) != was:
            _put(store, have)
        return over


def _add(x: dict, what: str, item: str, most: int) -> None:
    if item in x[what]:
        return
    if len(x[what]) >= most:
        x["much"] = True
    else:
        x[what].append(item)


def shorter(names: list[str]) -> list[str]:
    """What stands for them in a rule, which is about everything below a name as well."""
    out = set(names)
    under: dict[str, set[str]] = {}
    for n in names:
        p = n.split(".")
        for i in range(1, len(p) - 1):
            if len(over := ".".join(p[i:])) >= len(of(n)):
                under.setdefault(over, set()).add(p[i - 1])
    for over, all_of in under.items():
        if len(all_of) >= FEW:
            out.add(over)
    return sorted(n for n in out if not any(".".join(n.split(".")[i:]) in out for i in range(1, n.count(".") + 1)))


def proposal(site: Site, mac: str, x: dict) -> dict:
    """{"ops": for `POST /changes`, "but": what somebody should know first, "taken": the site has these rules}."""
    c = _client(site, mac)
    if not c:
        raise KeyError(f"{mac} is no client of this site")
    ident = "only_" + re.sub(r"[^a-z0-9]+", "_", c.name.lower()).strip("_")
    base = {"src": c.network, "src_mac": f"@{c.name}"}
    rules: list[tuple[str, dict]] = []

    def say(what: str, title: str, **options: Any) -> None:
        rules.append((f"{ident}_{what}", {"name": f"{c.name}: {title}", **base, **options, "target": "ACCEPT"}))
    names = shorter(x["names"])
    for proto in ("tcp", "udp"):
        if names and (ports := sorted({int(d.split(" ")[1]) for d in x["doors"] if d.startswith(proto + " ")})):
            say(f"names_{proto}", f"its websites ({proto})", dest="wan", dest_name=names, proto=proto, dest_port=[str(p) for p in ports])
    places: dict[tuple[str, str, str], set[str]] = {}
    for key in x["to"] + x["inside"]:
        proto, to, port = key.split(" ")
        a = ipaddress.ip_address(to)
        zone = next((n.name for n in site.networks if a in n.address.network), site.vpn.name if site.vpn and a in site.vpn.address.network else "wan")
        if zone != c.network:
            places.setdefault((zone, proto, port), set()).add(str(a))
    fixed = {site.client_ip(k.name): f"@{k.name}" for k in site.clients}
    for i, ((zone, proto, port), to) in enumerate(sorted(places.items(), key=lambda p: (p[0][0] == "wan", p[0][0], p[0][1], int(p[0][2]))), 1):
        for v in (4, 6):
            if some := sorted(t for t in to if ipaddress.ip_address(t).version == v):
                say(f"{i}" + ("" if v == 4 else "_v6"), f"{zone} {proto} {port}", dest=zone, dest_ip=[fixed.get(t, t) for t in some], proto=proto, dest_port=port)
    but = []
    if rules:
        rules.append((f"{ident}_rest", {"name": f"{c.name}: nothing else", **base, "dest": "*", "proto": "all", "target": "REJECT"}))
    else:
        but.append("nothing was seen of it, so there is nothing to propose")
    if x["much"]:
        but.append("it reaches more than rules can say, as a computer or a phone does")
    if x["own"]:
        but.append("it asks a DNS server of its own, so its addresses are not known by name and may change")
    if x["to"]:
        but.append("some addresses have no name, and they may change")
    if names and c in site.movers and random(c.mac):
        but.append("under a new MAC address its websites are refused, because rules with names go by the one in the settings")
    # Another one's may begin the same: `cam` and `cam-2`.
    old = {r.id for r in site.firewall.rules if r.id.startswith(ident + "_") and r.options.get("src_mac") in (base["src_mac"], [base["src_mac"]])}
    first = next((r.id for r in site.firewall.rules if r.id not in old and r.id not in dict(rules)), None)
    # What a rule before it allows would go on: they come first, in this order.
    ops = [{"op": "remove", "collection": "rules", "key": i} for i in sorted(old)]
    ops += [{"op": "put", "collection": "rules", "key": i, "value": r} | ({"before": first} if first else {}) for i, r in rules]
    have = {r.id: r for r in site.firewall.rules}
    taken = bool(rules) and old == set(dict(rules)) and all(Rule.model_validate({"id": i, **r}) == have[i] for i, r in rules)
    return {"ops": ops, "but": but, "taken": taken}


def settled(site: Site, store: Store, done: list[str]) -> None:
    """After an apply to these devices: whose rules are on the router needs no notes any more."""
    if not any(d.is_gateway and d.name in done for d in site.devices):
        return
    with store.lock:
        have = noted(store)
        left = {m: x for m, x in have.items() if not (x["done"] and _client(site, m) and proposal(site, m, x)["taken"])}
        if left != have:
            _put(store, left)


def listed(site: Site, store: Store) -> list[dict]:
    return sorted(({"mac": m, "name": x["name"], "since": x["since"], "until": x["until"], "done": x["done"], "names": len(x["names"]), "places": len(x["to"]) + len(x["inside"])}
                   for m, x in noted(store).items() if _client(site, m)), key=lambda x: x["until"])


def add(app: FastAPI, ctl: Any) -> None:
    @app.get("/api/sites/{site}/learn")
    def all_of(site: str) -> list[dict]:
        """Which devices are watched, since when, and until when."""
        return listed(ctl.running(site), ctl.store(site))

    @app.post("/api/sites/{site}/learn")
    def begin(site: str, request: Request, mac: str = Body(...), days: int = Body(DAYS, ge=1, le=30)) -> dict:
        """Watches one client for so many days, or begins anew."""
        s, store, mac, now = ctl.running(site), ctl.store(site), mac.lower(), time.time()
        if not MAC.match(mac):
            raise ValueError(f"{mac!r} is not a MAC address")
        if not (s.detection.names and s.detection.connections):
            raise ValueError("this needs `detection.names` and `detection.connections`, applied to the router")
        c = _client(s, mac)
        if not c:
            raise ValueError("only a device that has a name here can be learned, because the rules name it")
        with store.lock:
            have = {m: x for m, x in noted(store).items() if m not in s.macs_of(c)}
            if len(have) >= ATONCE:
                raise ValueError(f"not more than {ATONCE} at once")
            have[mac] = {"name": c.name, "since": round(now), "until": round(now + days * DAY), "done": False,
                         "names": [], "doors": [], "to": [], "inside": [], "much": False, "own": False}
            _put(store, have)
        store.event("applied", f"What {c.title or c.name} needs is learned for {days} days", "info", mac, user=request.state.user or "")
        return next(x for x in listed(s, store) if x["mac"] == mac)

    @app.get("/api/sites/{site}/learn/{mac}")
    def one(site: str, mac: str) -> dict:
        """The rules as `POST /changes` takes them, also before the days are over."""
        s, x = ctl.running(site), noted(ctl.store(site)).get(mac.lower())
        if not x:
            raise KeyError(f"{mac} is not learned")
        return proposal(s, mac.lower(), x) | {"done": x["done"], "until": x["until"]}

    @app.delete("/api/sites/{site}/learn/{mac}")
    def forget(site: str, mac: str, request: Request) -> dict:
        """Ends it, and everything that was noted is gone."""
        store = ctl.store(site)
        with store.lock:
            have = noted(store)
            if mac.lower() not in have:
                raise KeyError(f"{mac} is not learned")
            x = have.pop(mac.lower())
            _put(store, have)
        store.event("applied", f"What was learned about {x['name']} is deleted", "info", mac.lower(), user=request.state.user or "")
        return {"mac": mac.lower()}
