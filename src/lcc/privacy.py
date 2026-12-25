"""What is known about one client, to hand out or to delete, and how long the
record of who did what is kept. `docs/privacy.md` says what is kept at all.

A client is what the site says it is, with all its addresses, or an address
nobody has named. The site itself (its name, its fixed address, its rules) and
its earlier states are not touched here: that is what the network is made of.
"""

from __future__ import annotations

import datetime as dt
import json
from typing import Any

from fastapi import Body, FastAPI, Request

from . import detect, doors, learn, moves
from .load import load_site
from .remember import _macs, _zone
from .store import Store

PACKET = ("at", "last", "n", "device", "act", "rule", "net", "dest", "src", "dst", "dport", "proto")


def _where(macs: list[str], who: str) -> dict[str, tuple[str, list[str]]]:
    some = "(" + ",".join("?" * len(macs)) + ")"
    named = " or ".join(["lower(text) like ?"] * len(macs))
    like = [f"%{m}%" for m in macs]
    return {"usage": (f"mac in {some}", macs), "here": (f"mac in {some}", macs), "names": (f"mac in {some}", macs), "known": (f"mac in {some}", macs),
            "events": (f"who = ? or who in {some} or {named}", [who, *macs, *like]),
            "packets": (f"mac in {some} or who = ? or whom = ?", [*macs, who, who]), "log": (named, like),
            "findings": (f"whose in {some} or who = ?", [*macs, who]), "learned": (f"mac in {some} or client = ?", [*macs, who])}


def about(site: Any, store: Store, who: str) -> dict:
    """All of it, with times as people read them."""
    macs, zone = _macs(site, who), _zone(site)
    w = _where(macs, who)
    at = lambda t: dt.datetime.fromtimestamp(t, zone).isoformat(timespec="minutes")           # noqa: E731
    get = lambda t, cols, order: store._all(f"select {cols} from {t} where {w[t][0]} order by {order}", w[t][1])       # noqa: E731
    mine = next((c for c in site.clients if c.name == who), None)
    return {
        "client": who, "addresses": macs, "made": at(dt.datetime.now().timestamp()),
        "settings": mine.model_dump(mode="json", exclude_defaults=True) if mine else None,
        "groups": [g.name for g in site.groups if who in g.members],
        "seen": [{"address": m, "first": at(f), "last": at(z), "name": n, "network": net} for m, f, z, n, net in get("known", "mac, first, last, name, network", "mac")],
        "there": [{"hour": at(h), "minutes": max(1, round(min(s, 3600) / 60))} for h, s in get("here", "hour, seconds", "hour")],
        "traffic": [{"hour": at(h), "down": d, "up": u} for h, d, u in get("usage", "hour, down, up", "hour")],
        "names": [{"hour": at(h), "name": n, "times": a, "blocked": b} for h, n, a, b in get("names", "hour, name, asked, blocked", "hour, name")],
        "events": [{"at": at(t), "text": x} for t, x in get("events", "at, text", "at")],
        "findings": [{"first": at(a), "last": at(z), "kind": k, "about": s, "severity": v, "times": n, "details": json.loads(e)}
                     for a, z, k, s, v, n, e in get("findings", "first, last, kind, subject, severity, n, evidence", "first")],
        "ports": [{"address": m, "last": at(x["at"]), "open": x["open"]} for m, x in doors.known(store).items() if m in macs and x["open"] is not None],
        "learned": [x | {"since": at(x["since"]), "until": at(x["until"])} for x in learn.about(store, macs)],
        "logins": [{"last": at(d * detect.DAY)[:10]} for d in detect.places(store, macs)],
        "refused": [dict(zip(PACKET, r)) | {"at": at(r[0]), "last": at(r[1])} for r in get("packets", ", ".join(PACKET), "at")],
        "log": [{"at": at(t), "device": d, "source": s, "text": x} for t, d, s, x in get("log", "at, device, source, text", "at")],
    }


def forget(site: Any, store: Store, who: str) -> dict[str, int]:
    """Deletes all that `about` tells, but for the client itself. What the gateway
    has counted so far stays as one number, or it would all be booked again as new."""
    detect.places(store, _macs(site, who), drop=True)
    doors.forget(store, _macs(site, who))
    learn.about(store, _macs(site, who), drop=True)
    with store.lock, store.db:
        return {t: store.db.execute(f"delete from {t} where {where}", args).rowcount for t, (where, args) in _where(_macs(site, who), who).items()}


def add(app: FastAPI, ctl: Any) -> None:
    def load(site: str) -> Any:
        return moves.overlay(load_site(ctl.site_dir(site), ctl.cfg.vault_password_file), ctl.store(site))

    @app.get("/api/sites/{site}/clients/{who}/about")
    def told(site: str, who: str) -> dict:
        """Everything that is kept about one client, to give to whoever it belongs to."""
        return about(load(site), ctl.store(site), who)

    @app.delete("/api/sites/{site}/clients/{who}/about")
    def forgotten(site: str, who: str) -> dict:
        """What was kept about it is deleted. It keeps its name and its settings."""
        return {"deleted": forget(load(site), ctl.store(site), who)}

    @app.get("/api/record/keep")
    def kept() -> dict:
        return {"days": ctl.accounts.keep_record()}

    @app.put("/api/record/keep")
    def keep(request: Request, days: int = Body(..., embed=True, ge=0, le=3650)) -> dict:
        """How long the record of who did what is kept, in days. 0: for ever."""
        if days and days < 30:
            raise ValueError("at least 30 days, or it is of no use when something happened")
        return {"days": ctl.accounts.keep_record(days)}
