"""What a device really has: every option in /etc/config, its services, its
packages. For changing whatever has no page of its own.

Secrets are named and never shown.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any

from fastapi import FastAPI

from . import actions
from .load import load_facts, load_site
from .render import render
from .transport import SECRET_OPTIONS

SECRET = re.compile(r"pass|secret|token|psk|oinkcode|hash$|(^|_)key$", re.I)
READ = r"""for f in /etc/config/*; do c=${f##*/}; printf 'c\t%s\t' "$c"; ubus call uci get "{\"config\":\"$c\"}" | tr -d '\n\t'; echo; done
for f in /etc/init.d/*; do s=${f##*/}; e=0; r=0; $f enabled 2>/dev/null && e=1; $f running >/dev/null 2>&1 && r=1; printf 's\t%s\t%s\t%s\n' "$s" $e $r; done
if command -v apk >/dev/null; then apk query --installed --fields name '*' 2>/dev/null | sed -n 's/^Name: */p\t/p'; else opkg list-installed | sed 's/^\([^ ]*\).*/p\t\1/'; fi"""
TERM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]{1,40}\Z")


# Named like a secret, but only says where one is, or is known to everybody.
PLAIN = {"public_key", "wpa_psk_file", "sae_password_file"}


def is_secret(k: str, v: Any) -> bool:
    return (k in SECRET_OPTIONS or bool(SECRET.search(k))) and k not in PLAIN and str(v) not in ("", "0", "1", "on", "off", "yes", "no")


def hide(k: str, v: Any) -> Any:
    return {"$hidden": True} if is_secret(k, v) else v


def sections(values: dict) -> list[dict]:
    out, seen = [], {}
    for sec in sorted(values.values(), key=lambda s: s.get(".index", 0)):
        t = sec[".type"]
        i = seen[t] = seen.get(t, -1) + 1
        out.append({"type": t, "name": None if sec.get(".anonymous") else sec[".name"], "index": i,
                    "options": {k: hide(k, v) for k, v in sec.items() if not k.startswith(".")}})
    return out


def parse(text: str) -> dict:
    configs, services, packages = {}, [], []
    for line in text.splitlines():
        kind, _, rest = line.partition("\t")
        if kind == "c":
            name, _, raw = rest.partition("\t")
            try:
                configs[name] = sections(json.loads(raw or "{}").get("values") or {})
            except ValueError:
                configs[name] = []
        elif kind == "s":
            n, e, r = rest.split("\t")
            services.append({"name": n, "enabled": e == "1", "running": r == "1"})
        elif kind == "p":
            packages.append(rest.strip())
    return {"configs": configs, "services": services, "packages": sorted(packages)}


def from_text(text: str) -> list[dict]:
    """A file in uci's format, for the demo, which has no device to ask."""
    values: dict[str, dict] = {}
    cur: dict = {}
    for line in text.splitlines():
        m = re.match(r"^\s*(config|option|list)\s+(\S+)(?:\s+'(.*)')?$", line)
        if not m:
            continue
        what, k, v = m.groups()
        v = (v or "").replace("'\\''", "'")
        if what == "config":
            i = len(values)
            cur = values[v or f"cfg{i}"] = {".type": k, ".name": v or f"cfg{i}", ".anonymous": not v, ".index": i}
        elif what == "option":
            cur[k] = v
        else:
            cur.setdefault(k, []).append(v)
    return sections(values)


def add(app: FastAPI, ctl: Any) -> None:
    @app.get("/api/sites/{site}/devices/{device}/inside")
    def inside(site: str, device: str) -> dict:
        d = ctl.site_dir(site)
        s = load_site(d, ctl.cfg.vault_password_file)
        dev = next((x for x in s.devices if x.name == device), None)
        if dev is None:
            raise KeyError(f"no device {device!r}")
        files = render(s, device, ctl.facts_of(s, d, device))
        ours = sorted(f.dest.rsplit("/", 1)[1] for f in files if f.dest.startswith("/etc/config/"))
        if ctl.sim:
            got = ctl.sim.inside(s, device, files)
        else:
            got = parse(actions.shell(s, device, READ, 40, ctl.cfg.ssh, most=4_000_000))
        # Which of it the controller writes: there an option changed here is
        # laid over its own, and taking it away brings its own back.
        return got | {"ours": ours, "at": int(time.time())}

    @app.get("/api/sites/{site}/devices/{device}/packages")
    def packages(site: str, device: str, q: str) -> list[str]:
        s = load_site(ctl.site_dir(site), ctl.cfg.vault_password_file)
        if device not in {x.name for x in s.devices}:
            raise KeyError(f"no device {device!r}")
        if not TERM.match(q):
            raise ValueError("two letters or more of a package's name")
        if ctl.sim:
            return [p for p in ctl.sim.PACKAGES if q in p]
        text = actions.shell(s, device, f"apk update >/dev/null 2>&1; apk search '*{q}*' 2>/dev/null | sed 's/-[0-9][^-]*\\(-r[0-9]*\\)\\?$//' | sort -u | head -60", 60, ctl.cfg.ssh)
        return text.split()
