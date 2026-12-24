"""The way out through a VPN provider: reading the file it gives out.

Every provider with WireGuard has one to download. Of it only what says where
and with which key is taken; commands in it (`PostUp`) and routes are not.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from fastapi import Body, FastAPI, Request

from . import doc as sitedoc


def read(text: str) -> dict[str, Any]:
    """What `Exit` needs, with the keys in clear. Says what is missing, never what is in it."""
    part, got = "", {}
    for line in text.splitlines():
        line = re.sub(r"\s*[#;].*", "", line).strip()
        if line.startswith("["):
            part = line.strip("[] ").lower()
            if part == "peer" and "peer" in got:
                raise ValueError("The file has more than one server. A provider's file has one.")
            got.setdefault(part, {})
        elif "=" in line and part:
            k, v = (x.strip() for x in line.split("=", 1))
            got[part].setdefault(k.lower(), []).extend(x.strip() for x in v.split(","))
    me, there = got.get("interface") or {}, got.get("peer") or {}
    one = lambda d, k: next(iter(d.get(k) or []), "")                 # noqa: E731
    for d, k, words in ((me, "privatekey", "private key"), (me, "address", "address"), (there, "publickey", "public key of the server"), (there, "endpoint", "address of the server")):
        if not one(d, k):
            raise ValueError(f"No {words} in it. This is not a provider's WireGuard file, or not all of it.")
    host, _, port = one(there, "endpoint").rpartition(":")
    if not host or not port.isdigit():
        raise ValueError("The address of the server has no port.")
    dns = []
    for x in me.get("dns") or []:
        try:
            dns.append(ipaddress.IPv4Address(x))
        except ValueError:                                            # IPv6, or a domain to look in
            continue
    if not dns:
        raise ValueError("No DNS server in it. Without one the names somebody looks up would go past the tunnel. Add a line \"DNS = …\" from the provider's help pages.")
    allowed = {str(ipaddress.ip_network(x, strict=False)) for x in there.get("allowedips") or ["0.0.0.0/0"]}
    everything = {"0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1"} & allowed
    if not everything:
        raise ValueError("Its AllowedIPs do not cover the internet: this is a way into somebody's network, not out.")
    six = {"::/0", "::/1"} & allowed
    addresses = [a for a in me["address"] if ":" not in a or six]
    return {"addresses": addresses, "private_key": one(me, "privatekey"), "public_key": one(there, "publickey"),
            **({"preshared_key": one(there, "presharedkey")} if one(there, "presharedkey") else {}),
            "endpoint": host.strip("[]"), "port": int(port), "dns": [str(d) for d in dns[:2]],
            **({"mtu": int(one(me, "mtu"))} if one(me, "mtu").isdigit() else {})}


def add(app: FastAPI, ctl: Any) -> None:
    @app.post("/api/sites/{site}/exits")
    def put(site: str, request: Request, name: str = Body(..., embed=True), file: str = Body(..., embed=True, max_length=20_000)) -> dict:
        """A provider from its file. One of that name gets the new file, and
        whoever goes out through it stays."""
        got, who = read(file), request.state.user
        name = name.strip().lower()
        if not re.fullmatch(r"[a-z][a-z0-9]{0,10}", name):
            raise ValueError("The name: up to 11 letters and digits, starting with a letter.")
        for k in ("private_key", "preshared_key"):
            if k in got:
                secret, value = f"exit_{name}_{k}", got[k]
                ctl.secrets(site, lambda s, secret=secret, value=value: s.__setitem__(secret, value), f"Set secret {secret}", who)
                got[k] = {"$secret": secret}

        def change(doc: Any) -> None:
            l = sitedoc.to_json(doc.get("exits")) or []
            old = next((e for e in l if e["name"] == name), None)
            new = {"name": name, **got, **{k: v for k, v in (old or {}).items() if k in ("who", "without", "enabled")}}
            sitedoc.set_section(doc, "exits", [new if e is old else e for e in l] if old else [*l, new])
        return {"commit": ctl.edit(site, change, f"Set up the way out through {name}", who)["commit"]}
