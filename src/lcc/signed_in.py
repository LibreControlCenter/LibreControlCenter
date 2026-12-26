"""Rules of the firewall for a user (`src_user`): the router gets the hardware
addresses of the devices that somebody is signed in with, at the Wi-Fi or at a port.

Only this controller knows who is signed in, and it looks every half minute. So such
a rule can only allow, and what the router was told runs out by itself: without the
controller it is closed after ten minutes. Only users of the site's own RADIUS server
count. That one says who came through; with somebody else's, an access point may
only know the name that a device gave itself."""

from __future__ import annotations

from typing import Any

from . import transport
from .model import MAC, Site
from .render import SIGNED_IN as KEPT


def told(site: Site, seen: dict, there: dict[str, dict[str, float]]) -> str:
    """What the router has to be told, for nft; nothing if it is right.
    `there`: rule → hardware address → seconds left."""
    users = {c["mac"].lower(): c["login"]["name"] if (c.get("login") or {}).get("kind") in ("login", "certificate") else None for c in seen["clients"] if MAC.match(c["mac"])}
    out = []
    for r in site.firewall.rules:
        have = there.get(r.id)
        if not r.users or have is None:
            continue                       # not applied yet
        on = {m for m, u in users.items() if u in r.users}
        # Who is seen without it is out at once. Who is not seen just now, because it
        # changes over or an access point did not answer, keeps what is left.
        away = {m: int(left) for m, left in have.items() if m.lower() not in users and left >= 1}
        if on == have.keys() - away.keys() and all(have[m] > KEPT / 2 for m in on):
            continue
        out.append(f"flush set inet fw4 who_{r.id}")
        if rows := [*(f"{m} timeout {KEPT}s" for m in sorted(on)), *(f"{m} timeout {left}s" for m, left in sorted(away.items()))]:
            out.append(f"add element inet fw4 who_{r.id} {{ {', '.join(rows)} }}")
    return "".join(f"{x}\n" for x in out)


def settle(ctl: Any, site: Site, seen: dict, snaps: dict[str, dict]) -> None:
    there = (snaps.get(site.gateway.name) or {}).get("who")
    if ctl.closed or ctl.sim or not there:
        return
    if text := told(site, seen, there):
        try:
            transport.remote(site, site.gateway.name, ctl.cfg.ssh, "nft -f -", text.encode())
        except RuntimeError:
            pass                           # the next poll sees what is there


def missing(site: Site, store: Any) -> list[dict]:
    """For advice.py: a rule for a user that was renamed or is gone."""
    there = {c["name"] for c in store.credentials() if c["kind"] != "password"}
    return [{"collection": "rules", "id": r.id, "what": "src_user", "text": f"The rule {r.options.get('name', r.id)} names the user {u}, and there is no such login."}
            for r in site.firewall.rules for u in r.users if u not in there]
