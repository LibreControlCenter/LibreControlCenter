"""Who may be here: kick, pause, ban, let in. All of it counts at once.

The gateway has `/etc/lcc/cut.sh` with a small nftables table of its own next
to fw4's, so neither a firewall reload nor a pending change gets in the way.
A ban is part of the site as well, and the next apply writes it to every
device. A pause runs out by itself and is nobody's setting.
"""

from __future__ import annotations

import ipaddress
import shlex
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from fastapi import Body, FastAPI, Request
from . import actions
from . import doc as sitedoc

from .model import MAC, Site

DO = ("kick", "pause", "ban", "free", "allow")
CUT = "/etc/lcc/cut.sh"
OFF_WIFI = 600                         # seconds a banned one is kept from joining; the ban itself has no end


def _only_macs(macs: list[str]) -> list[str]:
    """They stand in a command. Some come from what a device reported."""
    for m in macs:
        if not MAC.match(m):
            raise ValueError(f"{m!r} is not a MAC address")
    return macs


def kick_command(macs: list[str], seconds: int) -> str:
    say = [shlex.quote('{"addr":"%s","reason":5,"deauth":true,"ban_time":%d}' % (m, seconds * 1000)) for m in _only_macs(macs)]
    return "for o in $(ubus list 'hostapd.*' 2>/dev/null); do " + "; ".join(f"ubus call $o del_client {x}" for x in say) + "; done; echo sent"


def cut_command(what: str, macs: list[str], seconds: int = 0) -> str:
    args = " ".join(_only_macs(macs))
    return f"[ -x {CUT} ] || {{ echo 'not there yet'; exit 9; }}; {CUT} {what} {str(seconds) + ' ' if what in ('pause', 'spent') else ''}{args} && echo done"


def lasts(minutes: int) -> str:
    n, unit = (minutes, "minute") if minutes < 60 or minutes % 60 else (minutes // 60, "hour")
    return f"{n} {unit}{'' if n == 1 else 's'}"


def add(app: FastAPI, ctl: Any) -> None:
    @app.post("/api/sites/{site}/who")
    def who(site: str, request: Request, do: str = Body(...), macs: list[str] = Body(..., max_length=200),
            minutes: int = Body(0, ge=0, le=43200), name: str | None = Body(None, max_length=60)) -> dict:
        s = ctl.running(site)
        macs = [m.lower() for m in macs]
        if do not in DO or not macs or not all(MAC.match(m) for m in macs):
            raise ValueError("needs MAC addresses and one of " + ", ".join(DO))
        user = request.state.user
        for c in s.clients:                # under every address it had, or the next one is free of it
            if set(s.macs_of(c)) & set(macs):
                name, macs = name or c.title or c.name, list(dict.fromkeys([*macs, *s.macs_of(c)]))
        name = name \
            or next((b.name for b in s.banned if b.mac in macs and b.name), None) or macs[0]
        keep = [{"mac": m, **({"name": name} if name not in macs else {})} for m in macs]
        if do in ("ban", "free"):
            def change(doc) -> None:
                have = [b for b in sitedoc.to_json(doc.get("banned") or []) if b["mac"].lower() not in macs]
                new = have + (keep if do == "ban" else [])
                if new:
                    sitedoc.set_section(doc, "banned", new)
                else:
                    doc.pop("banned", None)
            if do == "ban" or any(b.mac in macs for b in s.banned):
                ctl.edit(site, change, f"{'Ban' if do == 'ban' else 'Let in again'}: {name}", user)
        jobs: list[tuple[str, str]] = []
        if do in ("kick", "ban"):
            jobs += [(d.name, kick_command(macs, OFF_WIFI if do == "ban" else minutes * 60)) for d in s.devices]
        if do != "kick":
            jobs.append((s.gateway.name, cut_command(do, macs, minutes * 60 or 3600)))
        failed = {} if ctl.sim else run(ctl, s, jobs)
        if ctl.sim:
            ctl.sim.cut(site, do, macs, time.time() + (minutes * 60 or 3600))
        ctl.monitor.look_again(site)
        words = {"ban": "is banned", "free": "is let in again", "pause": f"has no internet for {lasts(minutes or 60)}",
                 "kick": "was thrown out of the Wi-Fi", "allow": "is let in"}[do]
        ctl.store(site).event("applied", f"{name} {words}", "info", macs[0], user=user)
        return {"now": not failed, "failed": failed, "words": f"{name} {words}"}


def readdressed(was: Any, site: Site) -> set[str]:
    """The networks whose own address is another one than in `was`, an older site.yml.
    One that only got another name is known by its VLAN."""
    old = [(n.get("name"), n.get("vlan"), str(n.get("address"))) for n in (was or {}).get("networks") or []]
    out = set()
    for n in site.networks:
        had = next((a for name, _, a in old if name == n.name), None) or next((a for _, vlan, a in old if vlan == n.vlan), None)
        if had and ipaddress.ip_interface(had) != n.address:
            out.add(n.name)
    return out


def fetch_again(ctl: Any, name: str, was: Any, site: Site) -> str:
    """After a network got another address: whoever is in it keeps the old one until its
    lease runs out, and reaches nothing with it. On the Wi-Fi they are sent away for a
    moment, and ask anew when they come back. One on a cable cannot be told: it is named."""
    nets = readdressed(was, site)
    if not nets:
        return ""
    there = [c for c in ctl.monitor.live(name, site)["clients"] if c.get("network") in nets]
    air = [c["mac"] for c in there if "ssid" in (c.get("via") or {})]
    known = {m: c.title or c.name for c in site.clients for m in site.macs_of(c)}
    wired = sorted({known.get(c["mac"]) or c.get("hostname") or c["mac"] for c in there if c["mac"] not in air})
    failed = run(ctl, site, [(d.name, kick_command(air, 0)) for d in site.devices if not d.is_switch]) if air else {}
    if wired:
        ctl.store(name).event("applied", f"Their network has another address now. Unplug them for a moment: {', '.join(wired)}", "warn")
    return f"another address: {', '.join(sorted(nets))}; {len(air)} on the Wi-Fi asked to join again, {len(wired)} on a cable\n" + "".join(
        f"{d}: {e}\n" for d, e in failed.items())


def run(ctl: Any, site: Site, jobs: list[tuple[str, str]]) -> dict[str, str]:
    """device → what went wrong there"""
    def one(job: tuple[str, str]) -> str | None:
        dev, cmd = job
        try:
            out = actions.shell(site, dev, cmd, 20, ctl.cfg.ssh)
        except RuntimeError as e:
            return str(e)
        return None if out.rstrip().endswith(("sent", "done")) else out.strip()[-200:] or "no answer"
    with ThreadPoolExecutor(max_workers=8) as ex:
        return {dev: e for (dev, _), e in zip(jobs, ex.map(one, jobs)) if e}
