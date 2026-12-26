"""A site from nothing: one router, one network and one Wi-Fi, to be changed on
the page like any other from then on.

The router can be on the cable already, fresh from the box: then its ports and
radios are what it says itself. Without it the site gets the ports most routers
have, and `lcc bootstrap` (or the page) sets the router up when it is there.
"""

from __future__ import annotations

import contextlib
import functools
import ipaddress
import re
import secrets as random
import shutil
import subprocess
import tempfile
import zoneinfo
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, Request
from pydantic import Field, field_validator, model_validator

from . import adopt, state
from .load import _rt, dump_site, load_site, pack_secrets
from .model import HOST, Site, Strict, Title
from .stolen import crypt
from .transport import Ssh, read_fresh

PORTS = ["lan1", "lan2", "lan3", "lan4"]
WIDTH = {"2g": "HE20", "5g": "HE80"}
DEMO_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoDemoDemoDemoDemoDemoDemoDemoDemoDemoDemo demo"
TEXT = """\
name: {name}
management_network: lan
system: {{}}
dns:
  domain: lan
networks:
  - name: lan
    vlan: 10
    address: {address}
    ip6assign: 64
    zone: {{input: ACCEPT, output: ACCEPT, forward: ACCEPT}}
clients: []
firewall:
  forwardings:
    - {{src: lan, dest: wan}}
  rules: []
access:
  ssh_keys: []
  root_password_hash: !secret root_password_hash
packages:
  gateway: {{install: [wpad-mbedtls, dnsmasq-full], remove: [wpad-basic-mbedtls, dnsmasq]}}
  ap: {{install: [wpad-mbedtls], remove: [wpad-basic-mbedtls, dnsmasq, odhcpd-ipv6only]}}
devices:
  - name: {router}
    role: gateway
    address: {ip}
    ports: {{}}
    radios: {{}}
    wan: {{port: wan}}
"""


class NewSite(Strict):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,30}$")          # its folder, and its name in the API
    title: Title | None = None
    router: str = Field("router", pattern=r"^[a-z0-9][a-z0-9-]{0,30}$")
    password: str = Field(min_length=8, max_length=200)             # for root on the devices' console
    address: str = "192.168.1.1/24"                                 # the router's own, in the first network
    country: str | None = Field(None, pattern=r"^[A-Z]{2}$")        # asked for, not guessed: what may be sent on which channel is its law
    zonename: str = "UTC"
    timezone: str = "UTC"
    ssid: str | None = None                                         # empty: no Wi-Fi yet
    key: str | None = None                                          # empty: one is made up
    host: str | None = Field(None, pattern=HOST)       # where the fresh router is now; empty: it is not there yet
    port: int = Field(22, ge=1, le=65535)

    @model_validator(mode="after")
    def _where_it_sends(self) -> "NewSite":
        if self.ssid and not self.country:
            raise ValueError("a Wi-Fi needs the country it is in, two letters")
        return self

    @field_validator("address")
    @classmethod
    def _an_address(cls, v: str) -> str:
        i = ipaddress.IPv4Interface(v)
        if i.network.prefixlen > 30 or i.ip in (i.network.network_address, i.network.broadcast_address):
            raise ValueError("an address with the size of its network, like 192.168.1.1/24")
        return str(i)


def posix(zone: str) -> str:
    """How OpenWrt writes a time zone: the last line of this computer's own file about it."""
    if zone == "UTC":
        return zone
    try:
        if not re.fullmatch(r"[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*", zone):
            raise OSError
        return (Path("/usr/share/zoneinfo") / zone).read_bytes().rstrip(b"\n").rpartition(b"\n")[2].decode()
    except OSError:
        raise ValueError(f"no time zone {zone!r} is known here, like Europe/Berlin") from None


@functools.cache
def zones() -> dict[str, str]:
    """Every time zone this computer knows, as OpenWrt writes them."""
    out = {"UTC": "UTC"}
    for z in sorted(zoneinfo.available_timezones()):
        if "/" in z and not z.startswith(("Etc/", "SystemV/", "US/")):
            with contextlib.suppress(ValueError):
                out[z] = posix(z)
    return out


def key_of(ssh: Ssh) -> str:
    """The public half of the controller's own key for the devices."""
    if not ssh.key:
        raise ValueError("the controller has no key for the devices: start it with --ssh-key")
    r = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", str(Path(ssh.key).expanduser())], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=20)
    if r.returncode:
        raise ValueError(f"the controller's key for the devices cannot be read: {r.stderr.strip()}")
    return " ".join(r.stdout.split()[:2]) + " lcc"


def widths(facts: dict | None) -> dict[str, str]:
    """The bands the router has, each as wide as OpenWrt sets it by itself."""
    uci = ((facts or {}).get("uci") or {}).get("wireless") or {}
    return {str(s["band"]): str(s["htmode"]) for s in uci.values()
            if s.get(".type", "wifi-device") == "wifi-device" and s.get("band") in ("2g", "5g", "6g") and s.get("htmode")}


def made_up() -> str:
    abc = "abcdefghijkmnpqrstuvwxyz23456789"
    return "-".join("".join(random.choice(abc) for _ in range(4)) for _ in range(4))


def document(new: NewSite, ssh_key: str, facts: dict | None = None) -> tuple[Any, dict[str, str]]:
    """site.yml and secrets.yml of a site that has nothing yet but its router."""
    d = _rt().load(TEXT.format(name=new.id, address=new.address, ip=new.address.partition("/")[0], router=new.router))
    if new.title:
        d.insert(1, "title", new.title)
    d["system"] |= {"timezone": new.timezone, "zonename": new.zonename}
    d["access"]["ssh_keys"].append(ssh_key)
    secrets = {"root_password_hash": crypt(new.password)}
    bands = widths(facts) if facts else WIDTH
    if new.ssid and bands:
        secrets["wifi_main"] = new.key or made_up()
        wifi = _rt().load("radios: {}\nwlans:\n  - {id: main, ssid: x, network: lan, key: !secret wifi_main}\n")
        wifi.insert(0, "country", new.country)
        wifi["radios"] = {b: {"htmode": w} for b, w in sorted(bands.items())}
        wifi["wlans"][0] |= {"ssid": new.ssid, "bands": sorted(bands)}
        d.insert(list(d).index("firewall"), "wifi", wifi)
    if facts:
        blank = Site.model_validate({"name": new.id, "management_network": "lan", "networks": [{"name": "lan", "vlan": 10, "address": new.address}], "access": {"root_password_hash": "x"},
                                     "devices": [{"name": new.router, "role": "gateway", "address": new.address.partition("/")[0], "ports": {}, "wan": {"port": "wan"}}]})
        d["devices"][0] = adopt.propose(blank, facts, new.router, "gateway")
    else:
        d["devices"][0]["ports"] = {p: "lan" for p in PORTS}
    return d, secrets


def write(sites: Path, new: NewSite, doc: Any, secrets: dict[str, str], vault_password_file: str | None) -> Path:
    """The whole folder at once, and only if it is a valid site."""
    folder = sites / new.id
    if folder.exists():
        raise ValueError(f"there is something called {new.id} already")
    sites.mkdir(parents=True, exist_ok=True)
    if not state.in_repo(sites):
        r = state.git(sites, "init", "-q", "-b", "main")
        if r.returncode:
            raise RuntimeError("git init failed: " + r.stderr.strip())
    work = Path(tempfile.mkdtemp(prefix=".new-", dir=sites))
    try:
        (work / "site.yml").write_text(dump_site(doc))
        (work / "secrets.yml").write_bytes(pack_secrets(secrets, bool(vault_password_file), vault_password_file))
        (work / "secrets.yml").chmod(0o600)
        load_site(work, vault_password_file)
        work.chmod(0o755)
        work.rename(folder)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return folder


def add(app: FastAPI, ctl: Any) -> None:
    @app.post("/api/sites", status_code=201)
    def make(request: Request, new: NewSite = Body(...)) -> dict:
        """A new site. With `host` the router there is read first; setting it up is
        `POST /api/sites/{id}/bootstrap`, and nothing reaches it before."""
        facts, demo = None, ctl.cfg.demo
        if (ctl.cfg.sites / new.id).exists():
            raise ValueError(f"there is something called {new.id} already")
        if new.host and not demo:
            facts, said = read_fresh(new.router, new.host, new.port)
            if facts is None:
                raise ValueError(f"no router fresh from the box answers there: {said.strip()}")
        doc, secrets = document(new, DEMO_KEY if demo else key_of(ctl.cfg.ssh), facts)
        with ctl._edit:
            had = state.in_repo(ctl.cfg.sites) if ctl.cfg.sites.is_dir() else False
            if had:
                ctl._ready(ctl.cfg.sites)
            folder = write(ctl.cfg.sites, new, doc, secrets, ctl.cfg.vault_password_file)
            if ctl._commit(folder, ["site.yml", "secrets.yml"], f"New site {new.title or new.id}", request.state.user):
                ctl._publish(folder)
        w = (doc.get("wifi") or {}).get("wlans") or [{}]
        return {"id": new.id, "router": new.router, "ssid": w[0].get("ssid"), "key": secrets.get("wifi_main"), "ports": list(doc["devices"][0]["ports"]),
                "wan": doc["devices"][0]["wan"]["port"], "read": bool(facts), "dials": adopt.dials(facts) if facts else None}
