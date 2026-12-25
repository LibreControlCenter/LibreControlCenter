"""Does somebody else hand out addresses in our networks? A router that somebody
plugged in the wrong way round does, and whoever asks it first is lost.

Once an hour the gateway asks for an address in each network where it gives
them out itself, in a way its own server does not hear (rogue.sh). So any answer
is from somebody else.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from . import actions, findings
from .model import Site

EVERY = 3600
SCRIPT = (Path(__file__).parent / "rogue.sh").read_text()


def ask(ctl: Any, site: Site) -> dict[str, dict]:
    """network → {address, mac} of whoever answered."""
    vlans = {n.vlan: n for n in site.networks if n.dhcp}
    if not vlans or ctl.sim:
        return {}
    nets = " ".join(f"{n.name}:{v}" for v, n in vlans.items())
    said = actions.shell(site, site.gateway.name, f"sh -s {nets}", 40, ctl.cfg.ssh, given=SCRIPT).splitlines()
    if not said or said[-1] != "done":
        raise RuntimeError(f"{site.gateway.name} could not ask for addresses")
    out = {}
    if any(x.endswith(" ?") for x in said):
        raise RuntimeError(f"{site.gateway.name} has no ip-full or kmod-veth")
    for line in said[:-1]:
        if (m := re.fullmatch(r"(\d+) (\d+(?:\.\d+){3}) ([0-9a-f:]{17})?", line)) and int(m[1]) in vlans:
            if m[2] != vlans[int(m[1])].router_ip:
                out[vlans[int(m[1])].name] = {"address": m[2], "mac": m[3]}
    return out


def look(ctl: Any, name: str, site: Site, now: float | None = None) -> None:
    """Told once when one is there, and once when it is gone."""
    store, now = ctl.store(name), now or time.time()
    if ctl.sim or now - float(store.note("dhcp asked") or 0) < EVERY or ctl.busy_devices(name):
        return
    store.note("dhcp asked", str(int(now)))
    was, got = json.loads(store.note("dhcp others") or "{}"), ask(ctl, site)
    clients = ctl.monitor.live(name, site)["clients"] if got or was else []
    meant = lambda net, x: findings.fine(site, findings.dhcp(net, x["address"], x["mac"], "", now))          # noqa: E731
    names = {c["mac"]: c.get("name") or c.get("hostname") or "" for c in clients}
    findings.book(site, store, [findings.dhcp(net, x["address"], x["mac"], names.get(x["mac"], ""), now) for net, x in got.items()])
    if got == was:
        return
    store.note("dhcp others", json.dumps(got))
    events = []
    for net in sorted({n for n in {*was, *got} if was.get(n) != got.get(n)}):
        if meant(net, got.get(net) or was[net]):
            continue
        if x := got.get(net):
            c = next((c for c in clients if x["mac"] and c["mac"] == x["mac"]), {})
            via = c.get("via") or {}
            who = c.get("name") or c.get("hostname") or x["mac"]
            at = f", {who}" * bool(who) + (f", at {via['device']} {via.get('port') or via.get('ssid') or ''}".rstrip() if via.get("device") else "")
            events.append(store.event("dhcp", f"Somebody else hands out addresses in {net}: {x['address']}{at}", "bad", x["mac"], network=net))
        else:
            events.append(store.event("dhcp", f"Nobody else hands out addresses in {net} any more", "good", network=net))
    ctl.monitor.watch.tell(site, events)
