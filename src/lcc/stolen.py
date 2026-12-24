"""An access point is in the wrong hands: what it knew, and all of that new.

Whoever has it can read its flash. It is looked at by value, not by name: a
Wi-Fi that another access point sends counts too when it has the same
password. What was on it is what the last apply put there, together with what
the site says now, in case somebody changed it in between.

New ones are made for the Wi-Fis, the individual passwords, the link by radio,
the RADIUS secret between our devices and root. What somebody else has to change as well (the
MQTT password at the broker, a RADIUS server elsewhere) is only told, since a
new one here alone would cut the connection.
"""

from __future__ import annotations

import hashlib
import secrets
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request

from . import credentials, doc as sitedoc, mesh, state
from .load import dump_site, load_secrets, load_site
from .model import Device, Site

LONG = 16                              # characters of a Wi-Fi password nobody chose


def _on(site: Site, device: str) -> dict[str, set[str]]:
    """What is on the device, by what it opens."""
    dev = next((d for d in site.devices if d.name == device), None)
    if dev is None:
        return {}
    wlans = site.sent_by(device)
    ha = None if dev.is_switch else site.integrations.homeassistant
    return {"wifi": {w.key for w in wlans if w.key},
            "ppsk": {w.id for w in wlans if w.ppsk},
            "mesh": {m.key} if (m := site.meshed(device)) else set(),
            "radius": {site.radius.secret} if site.radius and (credentials.own_wlans(site, device) or site.device(device).asks_own) else set(),
            "elsewhere": {s.secret for s in site.wifi.radius_servers if any(w.radius == s.name for w in wlans)} if site.wifi else set(),
            "mqtt": {ha.mqtt_password} if ha else set(),
            "rpcd": {ha.rpcd_password_hash} if ha else set(),
            "root": {site.access.root_password_hash},
            "router": _of_the_router(site, dev) if dev.stands_in else set()}


def _of_the_router(site: Site, dev: Device) -> set[str]:
    """What it has with it to take the router's place. A new one of each needs
    whoever is at the other end."""
    return {what for what, there in {
        "internet": dev.stands_in is not None and dev.stands_in.password,
        "vpn": site.vpn, "links": site.links, "provider": site.exits, "ddns": site.ddns}.items() if there}


def knew(ctl: Any, name: str, device: str) -> tuple[Site, Device, dict[str, set[str]]]:
    d, vault = ctl.site_dir(name), ctl.cfg.vault_password_file
    site = load_site(d, vault)
    dev = site.device(device)
    if dev.is_gateway:
        raise ValueError(f"{device} is the router, which knows everything there is. That is a new site rather than a few new passwords; docs/operating.md says how.")
    now, then = _on(site, device), _on(s, device) if (s := mesh.last(d, device, vault)) else {}
    return site, dev, {k: v | then.get(k, set()) for k, v in now.items()}


def told(ctl: Any, name: str, device: str) -> dict:
    """`new`: what gets a new password. `by_hand`: what somebody has to see to."""
    site, dev, had = knew(ctl, name, device)
    wifi, ha = site.wifi, site.integrations.homeassistant
    wlans = [w for w in wifi.wlans if w.key in had["wifi"]] if wifi else []
    ppsk = [c for c in ctl.store(name).credentials() if c["kind"] == "password" and c["wlan"] in had["ppsk"]]
    by_hand = [{"what": "port"}]
    if ha and ha.mqtt_password in had["mqtt"]:
        by_hand.append({"what": "mqtt", "name": ha.mqtt_user})
    if ha and ha.rpcd_password_hash in had["rpcd"]:
        by_hand.append({"what": "homeassistant", "name": ha.rpcd_user})
    by_hand += [{"what": "radius_server", "name": s.name} for s in (wifi.radius_servers if wifi else []) if s.secret in had["elsewhere"]]
    by_hand += [{"what": f"router_{x}"} for x in ("internet", "vpn", "links", "provider", "ddns") if x in had["router"]]
    if dev.files or dev.extra:
        by_hand.append({"what": "own", "names": [*(f.path for f in dev.files), *(f"/etc/config/{c}" for c in dev.extra)]})
    return {"new": {"wlans": [{"id": w.id, "ssid": w.ssid} for w in wlans],
                    "passwords": [{"id": c["id"], "name": c["name"], "wlan": c["wlan"]} for c in ppsk],
                    "mesh": bool(wifi and wifi.mesh and wifi.mesh.key in had["mesh"]),
                    "radius": bool(site.radius and site.radius.secret in had["radius"]),
                    "root": site.access.root_password_hash in had["root"]},
            "by_hand": by_hand}


B64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def crypt(password: str, salt: str | None = None) -> str:
    """As in /etc/shadow: SHA-512 crypt with its 5000 rounds. Python 3.13 has
    no crypt of its own any more."""
    pw, salt = password.encode(), salt or "".join(secrets.choice(B64) for _ in range(16))
    sha, raw = (lambda b: hashlib.sha512(b).digest()), salt.encode()
    fill = lambda b, n: (b * (n // 64 + 1))[:n]   # noqa: E731
    alt, bits, n = sha(pw + raw + pw), b"", len(pw)
    while n:
        bits, n = bits + (alt if n & 1 else pw), n >> 1
    a = sha(pw + raw + fill(alt, len(pw)) + bits)
    p, q = fill(sha(pw * len(pw)), len(pw)), fill(sha(raw * (16 + a[0])), len(raw))
    for i in range(5000):
        a = sha((p if i & 1 else a) + (q if i % 3 else b"") + (p if i % 7 else b"") + (a if i & 1 else p))
    out, (x, y, z) = "", (0, 21, 42)
    for _ in range(21):
        v = a[x] << 16 | a[y] << 8 | a[z]
        out += "".join(B64[v >> 6 * k & 63] for k in range(4))
        x, y, z = y + 1, z + 1, x + 1
    return f"$6${salt}${out}{B64[a[63] & 63]}{B64[a[63] >> 6]}"


def _put(doc: Any, have: dict, node: Any, field: str, value: str, base: str, done: dict[str, str]) -> None:
    """`value` as the secret `node[field]` names. One that something else uses
    too, or a password that stood in the site itself, gets a name of its own."""
    old = sitedoc.to_json(node[field])
    name = old["$secret"] if isinstance(old, dict) else ""
    if name in done:                   # two Wi-Fis with one password stay that way
        node[field] = sitedoc._from_json({"$secret": done[name]})
        return
    new = name
    if not name or _others(doc, name):
        new, n = base, 2
        while new in have:
            new, n = f"{base}_{n}", n + 1
    have[new] = value
    if name:
        done[name] = new
    node[field] = sitedoc._from_json({"$secret": new})


def _others(doc: Any, name: str) -> bool:
    """Whether anything but a Wi-Fi, our RADIUS secret or root has this secret."""
    d = sitedoc.to_json(doc)
    for w in [*((d.get("wifi") or {}).get("wlans") or []), (d.get("wifi") or {}).get("mesh") or {}]:
        w.pop("key", None)
    (d.get("radius") or {}).pop("secret", None)
    d["access"].pop("root_password_hash", None)
    return name in sitedoc.secrets_in(d)


def change(ctl: Any, name: str, device: str, user: Any) -> dict:
    """Everything it knew, new. The Wi-Fis change with the next apply, the
    individual passwords at once. The device leaves the site."""
    from .server import _png, _qr
    d, vault = ctl.site_dir(name), ctl.cfg.vault_password_file
    seen = state.head(d)
    site, _, had = knew(ctl, name, device)
    plan = told(ctl, name, device)
    only = [w.ssid for w in (site.wifi.wlans if site.wifi else []) if w.devices == [device] and w.enabled]
    fresh = {k: credentials.make_key(LONG) for k in sorted(had["wifi"])}
    root, radius = credentials.make_key(20), secrets.token_urlsafe(32)
    hashed = crypt(root)
    doc, have, done = ctl.doc(name), load_secrets(d / "secrets.yml", vault), {}
    keys = {w.id: w.key for w in site.wifi.wlans} if site.wifi else {}
    for w in (doc.get("wifi") or {}).get("wlans") or []:
        if keys.get(w["id"]) in fresh:
            _put(doc, have, w, "key", fresh[keys[w["id"]]], f"wifi_{w['id']}", done)
        if list(w.get("devices") or []) == [device]:
            w["enabled"] = False           # and an empty list means every access point
    if plan["new"]["radius"]:
        _put(doc, have, doc["radius"], "secret", radius, "radius_secret", done)
    if plan["new"]["mesh"]:
        _put(doc, have, doc["wifi"]["mesh"], "key", credentials.make_key(32), "mesh_key", done)
    if plan["new"]["root"]:
        _put(doc, have, doc["access"], "root_password_hash", hashed, "root_password_hash", done)
    sitedoc.remove(doc, "devices", device)
    ctl.put_back(name, {"site.yml": dump_site(doc).encode()}, f"{device} was stolen: new passwords", user, have, seen)

    store = ctl.store(name)
    with ctl.credentials_lock:
        gone = {c["id"] for c in plan["new"]["passwords"]}
        for c in store.credentials():
            if c["id"] in gone:
                store.put_credential(c | {"key": credentials.make_key()})
    now = load_site(d, vault)
    n = len(plan["new"]["wlans"]) + len(gone)
    store.event("applied", f"{device} was stolen: it is off the site, and {n} Wi-Fi passwords it knew are new", "warn", user=user)
    changed = {w["id"] for w in plan["new"]["wlans"]}
    return plan | {"off": only, "root": root if plan["new"]["root"] else None, "failed": credentials.send(ctl, name, now),
                   "wlans": [{"id": w.id, "ssid": w.ssid, "password": w.key, "qr": _qr(credentials.wifi_text(w, w.key)), "png": _png(credentials.wifi_text(w, w.key))}
                             for w in (now.wifi.wlans if now.wifi else []) if w.id in changed]}


def add(app: FastAPI, ctl: Any) -> None:
    @app.get("/api/sites/{site}/devices/{device}/stolen")
    def what(site: str, device: str) -> dict:
        return told(ctl, site, device)

    @app.post("/api/sites/{site}/devices/{device}/stolen")
    def do(site: str, device: str, request: Request) -> dict:
        return change(ctl, site, device, request.state.user)
