"""Internet by the minute: how long a client, or a group together, was online
today, and what happens when its time is used up.

The gateway counts bytes, not minutes. A stretch of time counts when more went
through in it than an idle phone needs. Who has used up the day's minutes goes
into the `spent` list of `/etc/lcc/cut.sh`, next to the paused ones, until
midnight. That list is compared after every poll, so a gateway that was
restarted, or a client that got another address, is right again by itself.
Without the controller nothing is counted; who is out already stays out until
midnight.
"""

from __future__ import annotations

import datetime as dt
import json
import time
from typing import Any

from fastapi import Body, FastAPI, Request
from . import people

from .model import Limit, Site
from .remember import _zone

BUSY = 40_000                              # bit/s, both ways: more than a phone in a pocket, less than a game
REFRESH = 30                               # seconds between two looks of nlbwmon
NOTE = "allowance"


def day(site: Site, now: float) -> tuple[str, float]:
    """The date where the site is, and when it ends."""
    n = dt.datetime.fromtimestamp(now, _zone(site))
    return n.date().isoformat(), dt.datetime.combine(n.date() + dt.timedelta(days=1), dt.time(), n.tzinfo).timestamp()


def macs(site: Site, x: Limit) -> set[str]:
    return {m for c in site.people(x.who) for m in site.macs_of(c)}


def timed(site: Site) -> list[Limit]:
    return [x for x in site.limits if x.minutes]


def _book(store: Any, site: Site, now: float) -> dict[str, dict]:
    had, today = json.loads(store.note(NOTE) or "{}"), day(site, now)[0]
    fresh = {"day": today, "used": 0, "more": 0, "to": 0, "told": False}
    out = {}
    for x in timed(site):
        b = had.get(x.who) or {"last": {}}
        out[x.who] = b if b.get("day") == today else b | fresh
    return out


def _left(x: Limit, b: dict) -> float:
    return (x.minutes + b["more"]) * 60 - b["used"]


def count(store: Any, site: Site, usage: dict[str, Any], now: float, interval: float) -> list[Limit]:
    """Adds what happened since the last poll. Returns whose time ran out just now."""
    longest, ended = 2 * max(interval, REFRESH) + 15, []
    with store.lock:
        book = _book(store, site, now)
        for x in timed(site):
            b = book[x.who]
            mine = macs(site, x)
            b["last"] = {m: v for m, v in b["last"].items() if m in mine}
            for m in mine & set(usage):
                total, last = sum(usage[m]), b["last"].get(m)
                if last and last[0] == total:
                    continue                         # nlbwmon has not looked again, or nothing happened
                b["last"][m] = [total, now]
                if not last or now <= last[1]:
                    continue
                moved = total - last[0] if total > last[0] else total      # it began again
                span = min(now - last[1], longest)
                if moved * 8 / span >= BUSY:
                    # Two of a group at the same time are one minute.
                    b["used"] += now - max(b["to"], now - span)
                    b["to"] = now
            if _left(x, b) <= 0 and not b["told"]:
                b["told"] = True
                ended.append(x)
        store.note(NOTE, json.dumps(book))
    return ended


def today(store: Any, site: Site, now: float | None = None) -> dict[str, dict]:
    """who → what the page shows, in minutes."""
    now = now or time.time()
    book = _book(store, site, now)
    return {x.who: {"used": int(b["used"] // 60), "minutes": x.minutes, "more": b["more"], "out": _left(x, b) <= 0}
            for x in timed(site) for b in [book[x.who]]}


def name_of(site: Site, who: str) -> str:
    got = next((c for c in site.clients if f"@{c.name}" == who), None)
    return got.title or got.name if got else who.lstrip("@")


def settle(ctl: Any, name: str, site: Site, snaps: dict[str, dict], now: float) -> None:
    """After a poll: counts, and puts out or lets in who has to be."""
    snap = snaps.get(site.gateway.name) or {}
    spent = (snap.get("cut") or {}).get("spent")
    if spent is None or ctl.closed:
        return                                       # no time limit is on the gateway yet
    store = ctl.store(name)
    for x in count(store, site, snap.get("usage") or {}, now, ctl.monitor.interval):
        said = people.lasts(x.minutes + _book(store, site, now)[x.who]["more"])
        event = store.event("time", f"{name_of(site, x.who)} has used up today's internet time ({said})", "info", None)
        ctl.monitor.watch.tell(site, [event], now)
    state = today(store, site, now)
    out = {m for x in timed(site) if state[x.who]["out"] for m in macs(site, x)}
    new, back = sorted(out - set(spent)), sorted(set(spent) - out)
    left = max(1, int(day(site, now)[1] - now))
    if ctl.sim:
        for what, whom in (("spent", new), ("more", back)):
            ctl.sim.cut(site.name, what, whom, now + left)
    elif new or back:
        todo = [people.cut_command(what, whom, left) for what, whom in (("more", back), ("spent", new)) if whom]
        people.run(ctl, site, [(site.gateway.name, " && ".join(f"{{ {c}; }}" for c in todo))])


def add(app: FastAPI, ctl: Any) -> None:
    @app.post("/api/sites/{site}/more")
    def more(site: str, request: Request, who: str = Body(...), minutes: int = Body(..., ge=1, le=1440)) -> dict:
        """More internet today for a client (`@name`) or a group that has a time limit."""
        s, store = ctl.running(site), ctl.store(site)
        if who not in {x.who for x in timed(s)}:
            raise KeyError(f"no time limit for {who.lstrip('@')!r}")
        with store.lock:
            now = time.time()
            book = _book(store, s, now)
            x, b = next(x for x in timed(s) if x.who == who), book[who]
            # Whoever is over it gets all of what is given now.
            b["used"] = min(b["used"], (x.minutes + b["more"]) * 60)
            b["more"] += minutes
            b["told"] = False
            store.note(NOTE, json.dumps(book))
        words = f"{name_of(s, who)} got {people.lasts(minutes)} more for today"
        store.event("applied", words, "info", None, user=request.state.user)
        ctl.monitor.look_again(site)
        return {"words": words} | today(store, s)[who]
