"""Whether a device is still as we left it. After an apply the controller notes
what every settings file looks like, as a hash. Once a day it looks again, and a
file that somebody changed past the controller is worth a message, once.

What a device may change itself does not count: a Wi-Fi that a switch or a
schedule turns on and off.
"""

from __future__ import annotations

import hashlib
import json
import threading
from typing import Any

from . import actions
from .model import Site
from .render import render

# Beside every file in /etc/config and the ones the controller writes: who gets
# in, and what runs by itself.
ALSO = ["/etc/passwd", "/etc/shadow", "/etc/dropbear/authorized_keys", "/etc/rc.local", "/etc/crontabs/root", "/etc/sysupgrade.conf"]
CONFIG = "/etc/config/"
OFF = "option disabled"


def command(paths: list[str], switched: bool) -> str:
    quoted = " ".join("'" + p.replace("'", "'\\''") + "'" for p in paths)
    wireless = f"grep -v '{OFF}' \"$f\"" if switched else 'cat "$f"'
    return (f"for f in {CONFIG}* {quoted}; do [ -f \"$f\" ] || continue; case \"$f\" in *.apk-*|*-opkg) continue;; esac; "
            f"h=$(case \"$f\" in {CONFIG}wireless) {wireless};; *) cat \"$f\";; esac | sha256sum); echo \"${{h%% *}} $f\"; done; echo done")


def read(ctl: Any, name: str, site: Site, device: str) -> dict[str, str]:
    d = ctl.site_dir(name)
    switched = bool(site.wifi and any(w.toggle or w.hours for w in site.wifi.wlans))
    if ctl.sim:
        def text(p: str, t: str) -> str:
            return "".join(x for x in t.splitlines(True) if OFF not in x) if switched and p == CONFIG + "wireless" else t
        return {p: hashlib.sha256(text(p, t).encode()).hexdigest() for p, t in ctl.sim.texts(name, device).items()}
    ours = [f.dest for f in render(site, device, ctl.facts_of(site, d, device))]
    paths = [p for p in dict.fromkeys([*ALSO, *ours]) if not p.startswith(CONFIG)]
    lines = actions.shell(site, device, command(paths, switched), 30, ctl.cfg.ssh).splitlines()
    if not lines or lines[-1] != "done":
        raise RuntimeError(f"{device} did not say what its files look like")
    return {p: h for h, _, p in (x.partition(" ") for x in lines[:-1])}


def forget(ctl: Any, name: str, devices: list[str]) -> None:
    """Something is about to change there, or may have."""
    for n in devices:
        ctl.store(name).note(f"drift:{n}", "")


def settle(ctl: Any, name: str, site: Site, devices: list[str]) -> threading.Thread:
    """As it is now is how we left it. Nobody waits for that. One that does not
    answer is taken as it is the next time."""
    forget(ctl, name, devices)
    job = ctl._busy.get(name)

    def work() -> None:
        for n in devices:
            try:
                got = json.dumps(read(ctl, name, site, n))
            except Exception:  # noqa: BLE001 - the apply has gone well all the same
                continue
            if ctl._busy.get(name) in (None, job):         # else the next apply is changing it
                ctl.store(name).note(f"drift:{n}", got)
    t = threading.Thread(target=work, daemon=True)
    t.start()
    return t


def look(ctl: Any, name: str, site: Site, device: str) -> list[str]:
    """The files somebody else has changed since. Says so once."""
    store, now = ctl.store(name), read(ctl, name, site, device)
    was = json.loads(store.note(f"drift:{device}") or "null")
    if name in ctl._busy:                      # an apply began meanwhile
        return []
    store.note(f"drift:{device}", json.dumps(now))
    changed = [] if was is None else sorted(p for p in {*was, *now} if was.get(p) != now.get(p))
    if changed:
        words = [p.removeprefix(CONFIG) for p in changed]
        more = f" and {len(words) - 4} more" if len(words) > 5 else ""
        ctl.monitor.watch.tell(site, [store.event(
            "outside", f"Somebody changed {device} past this controller: {', '.join(words[:4] if more else words)}{more}", "bad", device, files=changed)])
    return changed
