"""Adoption: what a device reports about itself → its entry in site.yml.

`propose()` turns a device's facts (board.json's port layout, its network
interfaces, the board model) into a device entry with the default port
assignment. The entry is written into site.yml, where it is reviewed and
changed like anything else; nothing follows board.json at render time.

Default ports:
  gateway  every LAN port untagged in the management network; WAN from
           board.json, with the fixed address or VLAN it has now, else DHCP.
           A PPPoE password is never read: name and password are typed in.
  ap       every port, WAN included, a trunk: the management network
           untagged, every other network tagged.
  switch   the same: which port leads to the router is not known yet, and so
           any will do. Where somebody plugs in, the tagged ones should go.
Radios are left to the device (`radios: {}`): each band takes the radio
whose `band` the device reports.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from ruamel.yaml.comments import CommentedMap, CommentedSeq

from .model import Site


def _natural(name: str) -> list:
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", name)]


def ports(facts: dict) -> tuple[list[str], list[str]]:
    """(lan ports, wan ports) as the device describes itself."""
    net = (facts.get("board_json") or {}).get("network") or {}

    def names(entry: dict) -> list[str]:
        if entry.get("ports"):
            return list(entry["ports"])
        return [entry["device"]] if entry.get("device") else []

    lan, wan = names(net.get("lan") or {}), names(net.get("wan") or {})
    present = facts.get("netdevs")
    if present is not None:
        lan = [p for p in lan if p in present]
        wan = [p for p in wan if p in present]
        # Without a switch (x86, most VMs) board.json names only the first two
        # NICs; every other physical Ethernet port is a LAN port too.
        if not any((e or {}).get("ports") for e in net.values()):
            lan += sorted((n for n, phys in present.items() if phys and n not in lan + wan),
                          key=_natural)
    return lan, wan


def _now(facts: dict) -> dict:
    return ((facts.get("uci") or {}).get("network") or {}).get("wan") or {}


def dials(facts: dict) -> str | None:
    """The user name if it reaches the internet over PPPoE now."""
    return str(_now(facts).get("username") or "") if _now(facts).get("proto") == "pppoe" else None


def _line(facts: dict, port: str) -> dict:
    """How the router reaches the internet now, as far as it can be taken over."""
    now, out = _now(facts), {"port": port}
    if m := re.fullmatch(re.escape(port) + r"\.(\d+)", str(now.get("device") or "")):
        out["vlan"] = int(m[1])
    if now.get("proto") == "static":
        ip = now.get("ipaddr") or ""
        ip = str(ip[0] if isinstance(ip, list) and ip else ip)
        try:
            address = ipaddress.IPv4Interface(ip if "/" in ip else f"{ip}/{now.get('netmask') or '255.255.255.0'}")
            gateway = ipaddress.IPv4Address(str(now.get("gateway") or ""))
        except ValueError:
            return out
        dns = now.get("dns") or []
        out |= {"proto": "static", "address": str(address), "gateway": str(gateway)}
        out |= {"dns": dns.split() if isinstance(dns, str) else list(dns)} if dns else {}
    return out


def _flow(d: dict) -> CommentedMap:
    m = CommentedMap(d)
    m.fa.set_flow_style()
    for k, v in d.items():
        if isinstance(v, list):
            s = CommentedSeq(v)
            s.fa.set_flow_style()
            m[k] = s
    return m


def propose(site: Site, facts: dict, name: str, role: str, address: str | None = None,
            hostname: str | None = None, connect: dict | None = None) -> CommentedMap:
    mgmt = site.network(site.management_network)
    lan, wan = ports(facts)
    if role == "gateway":
        if not wan:
            raise ValueError(f"{name}: the device reports no WAN port; add the device by hand")
        address = address or mgmt.router_ip
    elif not address:
        raise ValueError(f"{name}: it needs --address in {mgmt.name}")
    entry = CommentedMap()
    entry["name"] = name
    entry["role"] = role
    model = ((facts.get("board_json") or {}).get("model") or {}).get("id")
    if model:
        entry["hardware"] = model
    if hostname:
        entry["hostname"] = hostname
    entry["address"] = str(address)
    if connect:
        entry["connect"] = _flow(connect)
    if role == "gateway":
        entry["ports"] = CommentedMap((p, mgmt.name) for p in lan)
        entry["radios"] = CommentedMap()
        entry["wan"] = CommentedMap(_line(facts, wan[0]))
    else:
        others = [n.name for n in site.networks if n.name != mgmt.name]
        def trunk() -> Any:      # one map per port, or YAML writes anchors
            return _flow({"untagged": mgmt.name, "tagged": others}) if others else mgmt.name
        entry["ports"] = CommentedMap((p, trunk()) for p in lan + wan)
        if role == "ap":
            entry["radios"] = CommentedMap()
    if not entry["ports"]:
        raise ValueError(f"{name}: the device reports no ports; add the device by hand")
    return entry


def fit(doc: Any, facts: dict, name: str, network: str) -> bool:
    """A gateway that was described before anybody had seen it gets the ports it
    really has: the first of the description is its first, and so on."""
    entry = next(d for d in doc["devices"] if d["name"] == name)
    if entry.get("hardware") or entry["role"] != "gateway":
        return False
    lan, wan = ports(facts)
    if not wan or not lan:
        return False
    model = ((facts.get("board_json") or {}).get("model") or {}).get("id")
    if model:
        entry["hardware"] = model
    if set(entry["ports"]) - set(lan) or entry["wan"]["port"] not in wan:
        was = list(entry["ports"].values())
        entry["ports"] = CommentedMap((p, was[i] if i < len(was) else network) for i, p in enumerate(lan))
        entry["wan"]["port"] = wan[0]
    return True


def add(doc: Any, entry: CommentedMap) -> None:
    """Append `entry` to the document's devices."""
    if any(d.get("name") == entry["name"] for d in doc["devices"]):
        raise ValueError(f"a device {entry['name']!r} is already in the site; if only its "
                         f"bootstrap failed, run: lcc bootstrap <site> --device {entry['name']}")
    doc["devices"].append(entry)
