"""What somebody who comes into a network is meant to get there: the list that
`files/lcc-check` goes through on the device before and after an apply.

Something missing after an apply takes it back only if it worked before and is
on this list. So whatever is not certain, like a rule that blocks a part of the
internet, is left off.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from .model import Device, Network, Site
from .render import _fw_options, _names_nobody

# Clients that `lcc-check` makes up. Nobody is to hear about them.
PROBE = "02:6c:63:"
# What it needs on the device. Without them it says that it could not look.
TOOLS = ["ip-tiny", "kmod-veth"]
SETTLE = 90                               # seconds until all is well after an apply, at most


def _words(value) -> list[str]:
    if value is None:
        return []
    return [w for v in (value if isinstance(value, list) else [value]) for w in str(v).split()]


def _has_port(value, port: int) -> bool:
    for w in _words(value):
        a, _, b = w.replace(":", "-").partition("-")
        if a.isdigit() and int(a) <= port <= int(b or a):
            return True
    return False


def _hits(o: dict, proto: str, port: int, inside: bool) -> bool | None:
    """Whether a rule is about somebody unknown who asks for this: yes, no, or
    None if it depends."""
    if str(o.get("enabled", 1)) in ("0", "False", "false", "no", "off") or o.get("family") == "ipv6":
        return False
    protos = _words(o.get("proto")) or ["tcp", "udp"]
    if not {proto, "all", "any", "*"} & set(protos):
        return False
    if o.get("dest_port") and not _has_port(o["dest_port"], port):
        return False
    macs = _words(o.get("src_mac"))
    if macs and not any(m.startswith("!") for m in macs):
        return False
    to = _words(o.get("dest_ip"))
    if to and not inside:
        try:
            if all(ipaddress.ip_network(a, strict=False).is_private for a in to):
                return False              # the page that is asked for is not at home
        except ValueError:
            pass
    known = {"name", "src", "dest", "proto", "family", "target", "dest_port", "log", "log_limit", "enabled"}
    return True if not set(o) - known else None


def _allowed(site: Site, net: Network, proto: str, port: int, dest: str | None, otherwise: bool) -> bool:
    """As fw4 goes through the rules: the first that is about it decides."""
    for r in site.firewall.rules:
        if _names_nobody(site, r):
            continue
        o = _fw_options(site, r)
        if o.get("src") not in (net.name, "*") or (o.get("dest") if dest is None else o.get("dest") not in (dest, "*")):
            continue
        hit = _hits(o, proto, port, dest is None)
        yes = o.get("target") == "ACCEPT"
        if hit:
            return yes
        if hit is None and not yes:
            return False
    return otherwise


def meant(site: Site, net: Network) -> list[str]:
    """What is meant to work in this network for somebody who comes in."""
    url = urlsplit(site.apply.internet_check_url)
    port = url.port or (80 if url.scheme == "http" else 443)
    out = ["dhcp"] if net.dhcp else []
    if out and _allowed(site, net, "udp", 53, None, net.zone.input == "ACCEPT"):
        out.append("dns")
    # Through a provider: whether that one works is not what an apply can break.
    if out and not site.exit_of_network(net.name) and _allowed(site, net, "tcp", port, "wan", any(f.src == net.name and f.dest == "wan" for f in site.firewall.forwardings)):
        out.append("internet")
    return out


def checks(site: Site, dev: Device) -> str:
    gw = site.gateway
    lines = [f"at {site.management_network}", f"name {gw.hostname or gw.name}.{site.dns.domain}", f"url {site.apply.internet_check_url}",
             f"seconds {min(SETTLE, site.apply.deadman_seconds // 3)}"]
    # An access point does not know whom the gateway lets wait.
    # And only what gets as far as it is worth asking for there.
    there = {n for p in dev.ports.values() for n in [p.untagged, *p.tagged, p.others] if n} | {w.network for w in site.sent_by(dev.name)}
    if site.meshed(dev.name):
        there = {n.name for n in site.networks}
    lines += [" ".join(["net", n.name, str(n.vlan), n.router_ip, *(meant(site, n) if dev.is_gateway or n.new_devices == "in" and not n.welcome else ["dhcp"] if n.dhcp else [])])
              for n in site.networks if dev.is_gateway or n.name in there]
    return "".join(f"{x}\n" for x in lines)
