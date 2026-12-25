"""Which rules of the firewall nobody uses. The router counts, but it counts anew
after every change, so the day of the last hit is kept here: one small note for the
site, and nothing about who it was."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .model import Site
from .store import Store

DAY = 86400
LONG = 90                                  # days on which the router was asked
NOTE = "rules used"


def _sign(r: Any) -> str:
    """Another rule under the same id begins anew. What it is called does not matter."""
    return hashlib.sha256(json.dumps({k: v for k, v in r.options.items() if k != "name"}, sort_keys=True, default=str).encode()).hexdigest()[:12]


def _open(site: Site) -> list[Any]:
    """The ones that let somebody through. One that refuses is no worse for having nothing to do."""
    return [r for r in [*site.firewall.rules, *site.firewall.redirects]
            if r.options.get("target", "DNAT") in ("ACCEPT", "DNAT") and str(r.options.get("enabled", 1)) not in ("0", "False")]


def settle(site: Site, store: Store, counted: dict[str, int], now: float) -> None:
    """After a poll: `counted` is name → packets since the firewall was loaded."""
    old, today = json.loads(store.note(NOTE) or "{}"), int(now // DAY)
    new = {}
    for r in _open(site):
        n = counted.get(r.options.get("name", r.id))
        was = old.get(r.id)
        if was is None or was["sign"] != _sign(r):
            was = {"sign": _sign(r), "last": 0, "days": 0, "day": 0}
        elif n is None:
            new[r.id] = was
            continue
        new[r.id] = {**was, "days": was["days"] + (today != was["day"]), "day": today, "last": today if n else was["last"]}
    if new != old:                         # once a day, and when a rule is used for the first time that day
        store.note(NOTE, json.dumps(new))


def unused(site: Site, store: Store) -> list[dict]:
    kept = json.loads(store.note(NOTE) or "{}")
    out = []
    for r in _open(site):
        k = kept.get(r.id)
        if not k or k["sign"] != _sign(r) or k["days"] < LONG or k["last"] and k["day"] - k["last"] < LONG:
            continue
        coll = "rules" if r in site.firewall.rules else "redirects"
        days = k["day"] - k["last"] if k["last"] else k["days"]
        out.append({"collection": coll, "id": r.id, "what": "unused",
                    "text": f"Nobody has used the {'rule' if coll == 'rules' else 'port forward'} {r.options.get('name', r.id)} for {days} days. What is not needed is better closed."})
    return out
