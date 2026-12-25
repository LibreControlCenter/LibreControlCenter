"""Vouchers for a network with a welcome page: made here, typed in there.

The gateway has the list and decides by itself who gets in, so a voucher works
while the controller is off. A voucher runs from the moment it is first used.
Like the logins it takes effect at once, and a gateway with an old list gets
the new one after the next poll. Which MAC used it only the gateway knows;
the page is told with each poll, and the entry goes when the voucher is over.
"""

from __future__ import annotations

import json
import secrets
import time
from typing import Any

from fastapi import Body, FastAPI, Request
from . import actions, credentials, people

from .model import Site

NOTE = "vouchers"
LETTERS = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"    # none that looks like another
TAKE = "[ -f /etc/lcc/welcome.uc ] || { echo 'not there yet'; exit 9; }; ucode -T /etc/lcc/welcome.uc take"
MOST = 1000
AFTER = 7 * 86400                          # one that is over is shown for so long


def asked(site: Site) -> dict[str, int]:
    """Networks that want a voucher, with their VLAN."""
    return {n.name: n.vlan for n in site.networks if n.welcome and n.welcome.vouchers}


def all_of(store: Any) -> list[dict]:
    return json.loads(store.note(NOTE) or "[]")


def listing(site: Site, all_: list[dict]) -> str:
    nets = asked(site)
    return "".join(f"{v['code']} {nets[n.name]} {v['minutes']} {v['devices']} {v['ends']}\n"
                   for v in all_ if (n := credentials.network_of(site, v)) and n.name in nets)


def _used(snap: dict | None) -> dict[str, tuple[int, list[str]]]:
    lines = ((snap or {}).get("vouchers") or {}).get("used", "").splitlines()
    return {w[0]: (int(w[1]), w[2:]) for x in lines if len(w := x.split()) > 1 and w[1].isdigit()}


def _over(v: dict, now: float) -> float | None:
    """When it was over, or None."""
    end = v["first"] + v["minutes"] * 60 if v["first"] else v["ends"]
    return end if end and end < now else None


def settle(ctl: Any, name: str, site: Site, snaps: dict[str, dict], now: float) -> None:
    """After a poll: what was used, what is long over, and a gateway with an old list."""
    store, snap = ctl.store(name), snaps.get(site.gateway.name)
    if ctl.closed or not credentials.learned(ctl, name, site):
        return
    with store.lock:
        had = all_of(store)
        used = _used(snap)
        new = [v | ({"first": used[v["code"]][0], "macs": used[v["code"]][1]} if v["code"] in used else {}) for v in had]
        new = [v for v in new if (_over(v, now) or now) > now - AFTER]
        if new != had:
            store.note(NOTE, json.dumps(new))
    is_there = ((snap or {}).get("vouchers") or {}).get("list")
    if not ctl.sim and is_there and is_there != credentials.digest(listing(site, new)) and (new or is_there != "none"):
        send(ctl, name, site)


def send(ctl: Any, name: str, site: Site) -> str | None:
    """The list to the gateway. What went wrong, or None."""
    if ctl.sim or not any(n.welcome for n in site.networks):
        return None
    with ctl.credentials_lock:
        try:
            out = actions.shell(site, site.gateway.name, TAKE, 30, ctl.cfg.ssh, listing(site, all_of(ctl.store(name))))
        except RuntimeError as e:
            return str(e)
    return None if out.rstrip().endswith("done") else out.strip()[-200:] or "no answer"


def shown(site: Site, v: dict, now: float) -> dict:
    who = {m: c.title or c.name for c in site.clients for m in site.macs_of(c)}
    net = credentials.network_of(site, v)
    return {"network": net.name if net else v["network"]} | {k: v[k] for k in ("id", "code", "minutes", "devices", "ends", "made", "note", "first")} | {
        "over": bool(_over(v, now)), "macs": [{"mac": m, "name": who.get(m)} for m in v["macs"]],
        "until": v["first"] + v["minutes"] * 60 if v["first"] else None}


def add(app: FastAPI, ctl: Any) -> None:
    def site_of(site: str) -> Site:
        return ctl.running(site)

    @app.get("/api/sites/{site}/vouchers")
    def vouchers(site: str) -> list[dict]:
        """Vouchers for networks with a welcome page, the newest first."""
        s, now = site_of(site), time.time()
        return [shown(s, v, now) for v in reversed(all_of(ctl.store(site)))]

    @app.post("/api/sites/{site}/vouchers")
    def make(site: str, request: Request, network: str = Body(...), count: int = Body(1, ge=1, le=100),
             minutes: int = Body(1440, ge=10, le=525600), devices: int = Body(1, ge=1, le=20),
             days: int = Body(0, ge=0, le=730), note: str = Body("", max_length=60)) -> dict:
        """Makes vouchers: how long each runs from its first use, on how many devices, and
        within how many days it has to be used first (0: whenever)."""
        s, store, now = site_of(site), ctl.store(site), time.time()
        if network not in asked(s):
            raise ValueError(f"{network} asks for no voucher")
        with store.lock:
            had = all_of(store)
            if len(had) + count > MOST:
                raise ValueError(f"there are {len(had)} already, {MOST} at most")
            codes = {v["code"] for v in had}
            new: list[dict] = []
            while len(new) < count:
                code = "".join(secrets.choice(LETTERS) for _ in range(8))
                if code not in codes:
                    codes.add(code)
                    new.append({"id": secrets.token_hex(6), "code": code, "network": network, "vlan": asked(s)[network], "minutes": minutes, "devices": devices,
                                "ends": int(now + days * 86400) if days else 0, "made": int(now), "note": note.strip(), "first": 0, "macs": []})
            store.note(NOTE, json.dumps(had + new))
        words = f"{count} voucher{'' if count == 1 else 's'} for {network}, {people.lasts(minutes)} each"
        store.event("applied", words, "info", None, user=request.state.user)
        return {"made": [shown(s, v, now) for v in new], "failed": send(ctl, site, s), "words": words}

    @app.delete("/api/sites/{site}/vouchers/{ident}")
    def revoke(site: str, ident: str, request: Request) -> dict:
        """Takes a voucher back. Whoever is in with it is out at once."""
        s, store = site_of(site), ctl.store(site)
        with store.lock:
            had = all_of(store)
            one = next((v for v in had if v["id"] == ident), None)
            if not one:
                raise KeyError("no such voucher")
            store.note(NOTE, json.dumps([v for v in had if v is not one]))
        words = f"A voucher for {one['network']} was taken back" + (f" ({one['note']})" if one["note"] else "")
        store.event("applied", words, "info", None, user=request.state.user)
        return {"failed": send(ctl, site, s), "words": words}
