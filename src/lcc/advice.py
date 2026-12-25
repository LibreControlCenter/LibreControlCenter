"""What is allowed and still not a good idea. It is said, never refused: an old
printer may need it."""

from __future__ import annotations

import re
import time
from typing import Any

from fastapi import FastAPI

from . import backup, signed_in
from .load import load_site
from .model import OPEN, Site
from .unused import unused

SHORT = 12
# The start of what every list of passwords begins with.
COMMON = re.compile(r"(?i)pass(wor[dt])?|qwert[yz]|asdf|1234|abcd|0000|1111|letmein|welcome|willkommen|hallo|admin|internet|wlan|wifi|guest|gast")


def easy(key: str, *names: str) -> str | None:
    """Why a password would be guessed. Whoever records one join can try
    billions of them at home, unless the Wi-Fi is WPA3 only."""
    k = key.lower()
    if re.fullmatch(r"[0-9a-fA-F]{64}", key):
        return None
    if key.isdigit() and len(key) < 20:
        return "has only digits"
    if len(set(k)) < 5:
        return "repeats the same few characters"
    if any(len(n) > 3 and n.lower() in k and len(k) - len(n) < 8 for n in names):
        return "is made from a name that everybody can see"
    if (m := COMMON.search(k)) and len(k) - len(m[0]) < 8:
        return "is on every list of common passwords, or close to one"
    if len(key) < SHORT:
        return f"is shorter than {SHORT} characters"
    return None


def advice(site: Site) -> list[dict]:
    out = []

    def say(w, what: str, text: str) -> None:
        out.append({"collection": "wlans", "id": w.id, "what": what, "text": text})
    for w in site.wifi.wlans if site.wifi else []:
        if not w.enabled:
            continue
        if w.encryption in ("psk2", "psk-mixed"):
            say(w, "encryption", f"{w.ssid} still allows {'WPA and TKIP' if w.encryption == 'psk-mixed' else 'TKIP'}, which can be broken and also slows down the whole Wi-Fi.")
        if w.encryption == "none":
            say(w, "encryption", f"{w.ssid} has no encryption. Anybody nearby can read along; OWE would prevent that without a password.")
        if not w.enterprise and w.encryption not in OPEN and w.encryption != "sae" and (why := easy(w.key, w.ssid, site.name)):
            say(w, "key", f"The password of {w.ssid} {why}.")
    return out + _elsewhere(site) + _together(site)


def _elsewhere(site: Site) -> list[dict]:
    """A group with devices of the VPN in it, in a rule for another network."""
    out = []
    for r in site.firewall.rules:
        for key in ("src", "dest"):
            v = r.options.get(f"{key}_ip") or []
            for who in v if isinstance(v, list) else [v]:
                if str(who).startswith("@") and site.peers(who) and r.options.get(key) not in (site.vpn.name, "*"):
                    out.append({"collection": "rules", "id": r.id, "what": f"{key}_ip",
                                "text": f"The rule {r.options.get('name', r.id)} does not count for the VPN's devices in {who[1:]}: those are in {site.vpn.name}, and it is about {r.options.get(key) or 'the router'}."})
    return out


def _together(site: Site) -> list[dict]:
    """Where devices that are to be apart may still reach each other: a switch chip
    keeps its own ports apart, and only as a whole."""
    out = []
    for n in site.networks:
        if not n.split:
            continue
        # One with the management network leads to another device of ours.
        cables = [(d, p, {*x.tagged, x.untagged} - {None}) for d in site.devices for p, x in d.ports.items()
                  if not x.login and n.name in (x.untagged, *x.tagged) and site.management_network not in (x.untagged, *x.tagged)]
        for d, p, has in cables:
            if beside := sorted(x for x in has if not site.network(x).split):
                out.append({"collection": "networks", "id": n.name, "what": "apart",
                            "text": f"Port {p} of {d.name} has {n.name} and {beside[0]}: whoever is plugged in there may still reach the other devices in {n.name}."})
        at = list(dict.fromkeys(d.name for d, _, _ in cables))
        if len(at) > 1:
            out.append({"collection": "networks", "id": n.name, "what": "apart",
                        "text": f"Devices in {n.name} on a cable at {at[0]} may still reach those on a cable at {at[1]}: switches pass that on by themselves."})
    return out


def add(app: FastAPI, ctl: Any) -> None:
    @app.get("/api/sites/{site}/advice")
    def of(site: str) -> list[dict]:
        s = load_site(ctl.site_dir(site), ctl.cfg.vault_password_file)
        out = advice(s) + unused(s, ctl.store(site)) + signed_in.missing(s, ctl.store(site))
        if not (ctl.cfg.ingress or ctl.cfg.demo):               # Home Assistant has backups of its own
            if (late := backup.late(ctl.data)):
                out.append({"collection": "backup", "id": "", "what": "late", "text": f"The last backup was made {time.strftime('%Y-%m-%d %H:%M', time.localtime(late['at']))}."})
            elif not backup.last(ctl.data):
                out.append({"collection": "backup", "id": "", "what": "none", "text": "There is no backup of the controller."})
        if ctl.second and (why := ctl.second.late()):
            out.append({"collection": "second", "id": "", "what": "late", "text": why})
        return out
