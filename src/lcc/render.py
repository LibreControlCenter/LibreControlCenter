"""Model + device facts → the files a device should have.

`render(site, device_name, facts)` returns every managed file with its mode,
the services to reload when it changes, and whether its content is secret.
Pure: no SSH, no clock, no randomness. The same input gives the same bytes,
so a preview is a diff against what was last applied.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field, replace
from importlib import resources
from typing import Any, NamedTuple

from .logs import LIMIT
from . import ddns as ddns_scripts
from .model import APP, JOINED, OPEN, WPA2_PERSONAL, Client, Device, DnsFor, Limit, Site, in_bridge
from .uci import to_uci, ubus_uci_to_sections

NS = "lcc"                     # name of the controller's files on the device
MANAGED = "Managed by LibreControlCenter; changes here are overwritten."


@dataclass(frozen=True)
class File:
    dest: str
    content: str
    reload: list[str]
    mode: str = "0644"
    secret: bool = False


@dataclass
class Ctx:
    site: Site
    dev: Device
    uci: dict = field(default_factory=dict)   # device facts: ubus uci get values
    standing: bool = False                    # it is not the router, only takes its place

    @property
    def mgmt(self):
        return self.site.network(self.site.management_network)


def _static(name: str) -> str:
    return resources.files("lcc").joinpath("files", name).read_text()


def _json(value) -> str:
    """Ansible's to_nice_json(indent=1), plus the template's final newline."""
    return json.dumps(value, indent=1, sort_keys=True, separators=(",", ": ")) + "\n"


def _ref(site: Site, key: str, value):
    """`@client` or `@group` in an address or MAC option stands for them."""
    def one(v):
        if isinstance(v, str) and v.startswith("@"):
            out = [m for c in site.people(v) for m in c.all_macs] if key == "src_mac" else site.addresses(v)
            return out[0] if len(out) == 1 else out
        if key == "src_mac" and isinstance(v, str):
            return v.lower()
        return v
    if isinstance(value, list):
        out = []
        for v in value:
            r = one(v)
            out += r if isinstance(r, list) else [r]
        return out
    return one(value)


def _movers_macs(site: Site) -> set[str]:
    return {m for cl in site.movers for m in cl.all_macs}


def _set_of(macs: list[str]) -> str:
    """The same addresses are the same set, wherever they stand."""
    return "mac_" + hashlib.sha256(" ".join(sorted(macs)).encode()).hexdigest()[:8]


def _fw_sets(site: Site, sections: list[dict]) -> list[dict]:
    """Whoever may come with another address tomorrow stands in a set, where
    the router can add that one by itself. Everything else stays as it is."""
    theirs, sets = _movers_macs(site), {}
    for s in sections:
        o = s["options"]
        if s["type"] not in ("rule", "redirect") or "ipset" in o or not (macs := o.get("src_mac")):
            continue
        macs = [macs] if isinstance(macs, str) else macs
        but = all(m.startswith("!") for m in macs)
        macs = [m.lstrip("!") for m in macs] if but else macs
        if any(m.startswith("!") for m in macs) or not theirs & set(macs):
            continue
        name = _set_of(macs)
        sets[name] = {"type": "ipset", "name": name, "options": {"name": name, "match": ["src_mac"], "entry": sorted(set(macs))}}
        del o["src_mac"]
        o["ipset"] = f"!{name}" if but else name
    return [*sets.values(), *sections] if sets else sections


def _cut_sets(site: Site, lines: str) -> tuple[str, dict[str, list[str]]]:
    """The same for the table of cut.sh."""
    theirs, sets = _movers_macs(site), {}

    def one(m: re.Match) -> str:
        macs = sorted(set(m[2].split(", ")))
        if not theirs & set(macs):
            return m[0]
        sets[_set_of(macs)] = macs
        return f"{m[1]}@{_set_of(macs)}"
    return re.sub(r"(ether saddr (?:!= )?){ ((?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?:, (?:[0-9a-f]{2}:){5}[0-9a-f]{2})*) }", one, lines), sets


def movers_list(site: Site) -> str:
    return f"# {MANAGED}\n" + "".join(f"{cl.name} {site.client_ip(cl.name)} {f'own_{cl.section}' if cl.options else '-'} {','.join(cl.all_macs)}\n" for cl in site.movers)


def _names_nobody(site: Site, r) -> bool:
    """About a group nobody is in. Without its addresses it would be a rule
    for everybody."""
    return any((v := r.options.get(k)) and _ref(site, k, v) == [] for k in ("src_mac", "src_ip", "dest_ip"))


def _fw_options(site: Site, r) -> dict:
    out = {}
    for k, v in r.options.items():
        v = _ref(site, k, v)
        if isinstance(v, list) and k in JOINED:
            v = " ".join(str(x) for x in v)
        elif isinstance(v, list) and len(v) == 1 and k not in r.lists():
            v = v[0]
        elif isinstance(v, list) and k not in r.lists():
            raise ValueError(f"{r.id}: {k} would be {len(v)} values, and fw4 takes one")
        out[k] = v
    return out


def _fw_rules(site: Site, r) -> list[tuple[str, dict]]:
    """A rule as fw4 knows it. One with names is about a set of addresses, and a
    set is for IPv4 or for IPv6. No other rule has a capital in its id."""
    o = _fw_options(site, r)
    if o.pop("src_user", None):
        return [(r.id, o | {"ipset": f"who_{r.id}"})]
    if o.pop("dest_name", None):
        name = f"to_{r.id}_%d"
    elif r.lists_of:
        (end, which), = r.lists_of.items()
        del o[f"{end}_list"]
        name = f"list_{which}_%d {end}"
    else:
        return [(r.id, o)]
    return [(r.id if v == 4 else f"{r.id}_V6", o | {"family": f"ipv{v}", "ipset": name % v}) for v in _versions(r)]


def _leaves(c: Ctx, o: dict) -> dict:
    """fw4 writes the line of a rule before it looks where the packet is going, and only refuses
    after that. Without the device it would say so of everything that passes the rule."""
    if str(o.get("log") or "0") == "0" or not o.get("src") or {"device", "direction"} & set(o):
        return {}
    to = next((f"br-lan.{n.vlan}" for n in c.site.networks if n.name == o.get("dest")), None)
    if o.get("dest") == "wan" and len(ways := [*c.dev.ways, *ways_out(c.site)]) == 1:
        to = ways[0]
    return {"device": to, "direction": "out"} if to else {}


def _versions(r) -> list[int]:
    """Also what the addresses in it are: clients are known by their IPv4 address."""
    said = [str(x) for k in ("src_ip", "dest_ip", "src_dip") if (v := r.options.get(k)) for x in (v if isinstance(v, list) else [v])]
    return [v for v in (4, 6) if r.options.get("family", "any") in ("any", f"ipv{v}") and (not said or any((":" in x and x[0] != "@") == (v == 6) for x in said))]


def _named(site: Site) -> list[str]:
    """The sets for rules with names."""
    return [f"to_{r.id}_{v}" for r in site.firewall.rules if r.names for v in _versions(r)]


# An address stays as long after its last use: the kernel does not start anew
# when dnsmasq adds it again. And as many of them.
KEPT, MOST = 86400, 10000
SIGNED_IN = 600                            # seconds: who is signed in, if the controller does not say so again


def names_nft(c: Ctx) -> str:
    return (f"# {MANAGED}\n# An address that is used stays in its set. fw4 cannot say that itself.\n"
            + "".join(f"ct state new ip{'' if s.endswith('4') else '6'} daddr @{s} update @{s} {{ ip{'' if s.endswith('4') else '6'} daddr }}\n" for s in _named(c.site)))


def _both(site: Site, r) -> dict:
    """What our own networks ask and the router answers itself (DNS) counts for IPv6 as well.
    fw4 takes IPv4 alone if nobody says so, and whoever asks over IPv6 gets past it."""
    o = r.options
    ours = o.get("src") in {n.name for n in site.networks}
    return {"family": "any"} if ours and not {"dest_ip", "src_dip", "src_ip", "ipset"} & set(o) and o.get("target", "DNAT") == "DNAT" else {}


# --- network -------------------------------------------------------------------

# Spanning tree. A port that comes up is listened to for twice the delay before
# it is used: 8 s, short enough for whoever asks for an address meanwhile.
LOOPS = {"stp": 1, "forward_delay": 4, "hello_time": 1, "max_age": 6}
MESH = "mesh0"                             # the link by radio, a port of the bridge like the others


# Where the one that takes over listens for the router. The router's other
# addresses are its own as soon as it has taken over.
HEART, LISTENS = "169.254.253.1/30", "169.254.253.2/30"
OUTSIDE = "169.254.253.5/30"           # and at the modem, for when only the cable between the two is out


def _lone(c: Ctx) -> list[str]:
    """Ports with nothing but networks whose devices are apart: they are kept from each
    other in the switch chip as well. Never one that leads to another device of ours,
    that has the management network, too. One with a login is lcc-ports' matter."""
    return [p for p, x in c.dev.ports.items() if not x.login and (on := {*x.tagged, *([x.untagged] if x.untagged else [])})
            and all(c.site.network(n).split for n in on)]


def network(c: Ctx) -> list[dict]:
    site, dev = c.site, c.dev
    also = lambda n: ([f"{dev.address}/{n.address.network.prefixlen}", LISTENS] if c.standing else [HEART] if site.spare else []) if n.name == site.management_network else []   # noqa: E731
    # Where there is a cable as well, that would be a loop. The tree takes the
    # cable: a radio costs it 100, a cable 4 or less.
    mesh = site.meshed(dev.name)
    loops = LOOPS | {"priority": 4096 if dev.is_gateway else 32768} if dev.loops or mesh else {}
    g = (c.uci.get("network") or {}).get("globals") or {}
    globals_ = {k: g[k] for k in ("dhcp_default_duid", "ula_prefix") if k in g}
    lone = _lone(c)
    out = [
        {"type": "interface", "name": "loopback",
         "options": {"device": "lo", "proto": "static", "ipaddr": ["127.0.0.1/8"]}},
        {"type": "globals", "name": "globals", "options": {**globals_, "packet_steering": 1}},
        *({"type": "device", "name": "bundle_" + _slug(p), "options": {
            "name": in_bridge(p, x), "type": "bonding", "ports": [p, *x.beside], "policy": "802.3ad", "xmit_hash_policy": "layer2+3"} | ({"isolate": 1} if p in lone else {})} for p, x in dev.ports.items() if x.beside),
        *({"type": "device", "name": "alone_" + _slug(p), "options": {"name": p, "isolate": 1}} for p in lone if not dev.ports[p].beside),
        *({"type": "device", "name": "door_" + _slug(p), "options": {"name": p, "auth": 1}} for p in dev.doors),
        {"type": "device", "name": "br_lan",
         "options": {"name": "br-lan", "type": "bridge", "ports": [*(in_bridge(p, x) for p, x in dev.ports.items()), *([MESH] if mesh else [])], **loops}},
    ]
    for n in site.networks:
        ports = []
        for port, spec in dev.ports.items():
            if spec.login:
                continue                   # in no network until somebody signed in (lcc-ports)
            port = in_bridge(port, spec)
            if spec.untagged == n.name:
                ports.append(f"{port}:u*")
            if n.name in spec.tagged:
                ports.append(f"{port}:t")
        if mesh:
            ports.append(f"{MESH}:t")
        out.append({"type": "bridge-vlan", "name": f"vlan_{n.name}",
                    "options": {"device": "br-lan", "vlan": n.vlan, "ports": ports,
                                # A switch passes the others on and has nothing to do with them itself.
                                **({"local": 0} if dev.is_switch and n.name != site.management_network else {})}})
    if dev.is_gateway:
        for n in site.networks:
            decoys = [f"{ip}/32" for ip in sorted(site.detection.decoys) if ip in n.address.network]
            opts = {"device": f"br-lan.{n.vlan}", "proto": "static", "ipaddr": [str(n.address), *also(n), *decoys]}
            if n.ip6assign > 0:
                opts |= {"ip6assign": n.ip6assign, "ip6hint": str(n.vlan)}
            out.append({"type": "interface", "name": n.name, "options": opts})
        for name, wan in dev.lines.items():
            out += _line(name, wan, two=dev.wan2 is not None)
        if site.spare:
            out.append({"type": "interface", "name": "lcc_out", "options": {"device": dev.wan.port, "proto": "static", "ipaddr": [OUTSIDE], "delegate": 0}})
    else:
        # An access point has one address, in the management network; the
        # other networks only bridge its WLANs to the gateway.
        for n in [c.mgmt] if dev.is_switch else site.networks:
            opts = {"device": f"br-lan.{n.vlan}"}
            if n.name == site.management_network:
                opts |= {"proto": "static",
                         "ipaddr": [f"{dev.address}/{n.address.network.prefixlen}", *([LISTENS] if dev.stands_in else [])],
                         "gateway": n.router_ip, "dns": [n.router_ip]}
            else:
                opts |= {"proto": "none"}
            out.append({"type": "interface", "name": n.name, "options": opts})
    if dev.is_gateway:
        for r in site.routes:
            out.append({"type": "route", "name": "route_" + re.sub(r"[^0-9]", "_", str(r.target)),
                        "options": {"interface": r.network, "target": str(r.target),
                                    "gateway": str(r.gateway)}})
        if site.vpn:
            out += _wireguard(site.vpn)
        if site.links:
            out += _links(site)
        out += _exits(site) + _line_rules(c)
    return out


def _line(name: str, wan, two: bool) -> list[dict]:
    """One line to the internet. Of two, netifd prefers the first by its metric; lcc-lines does the rest."""
    out, dials = [], wan.proto == "pppoe"
    mtu = {"mtu": wan.mtu} if wan.mtu else {}
    if wan.mac or mtu and not dials:
        out.append({"type": "device", "name": f"{name}_port", "options": {
            "name": wan.port, **({"macaddr": wan.mac} if wan.mac else {}), **({} if dials else mtu)}})
    own_dns = {"peerdns": 0, "dns": wan.dns} if wan.dns else {}
    opts = {"device": wan.link}
    if wan.proto == "static":
        opts |= {"proto": "static", "ipaddr": [str(wan.address)],
                 "gateway": wan.gateway, "dns": wan.dns}
    elif dials:
        # Else it would ask for IPv6 itself, on an interface no zone knows.
        opts |= {"proto": "pppoe", "username": wan.username, "password": wan.password, "ipv6": 1 if wan.ipv6 else 0, **mtu, **own_dns}
    else:
        opts |= {"proto": "dhcp", **own_dns}
    if two:
        opts["metric"] = 10 if name == "wan" else 20
    out.append({"type": "interface", "name": name, "options": opts})
    if wan.ipv6:
        out.append({"type": "interface", "name": f"{name}6", "options": {
            "device": f"@{name}" if dials else wan.link, "proto": "dhcpv6", "reqaddress": "try", "reqprefix": "auto",
            **({"peerdns": 0} if own_dns else {}), **({"auto": 0} if name != "wan" else {})}})       # lcc-lines brings it up
    return out


def _wireguard(v) -> list[dict]:
    out = [{"type": "interface", "name": v.name, "options": {
        "proto": "wireguard", "private_key": v.private_key, "listen_port": v.port,
        "addresses": [str(v.address)]}}]
    for p in v.peers:
        opts = {"description": p.name, "public_key": p.public_key}
        if p.preshared_key:
            opts["preshared_key"] = p.preshared_key
        opts |= {"allowed_ips": [f"{v.address.network.network_address + p.host}/32"],
                 "route_allowed_ips": 1}
        if not p.enabled:
            opts["disabled"] = 1
        slug = _slug(p.name)
        if sum(_slug(q.name) == slug for q in v.peers) > 1:
            slug += f"_{p.host}"
        out.append({"type": f"wireguard_{v.name}", "name": f"{v.name}_{slug}", "options": opts})
    return out


def _slug(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "_", name)


def _links(site: Site) -> list[dict]:
    """The lines to other places. The router speaks there with its address in
    the first network that takes part, so its own questions are answered."""
    l = site.links
    out = [{"type": "interface", "name": l.name, "options": {
        "proto": "wireguard", "private_key": l.private_key, "listen_port": l.port,
        "addresses": [f"{site.network(l.share[0]).router_ip}/32"],
        # Else the way there stays nailed to the line it was dialled over.
        "nohostroute": 1, **({"mtu": 1412} if _dials(site) else {})}}]
    for i, p in enumerate(l.peers, 1):
        opts = {"description": p.name, "public_key": p.public_key, **({"preshared_key": p.preshared_key} if p.preshared_key else {}),
                "allowed_ips": [str(n) for n in p.networks], "route_allowed_ips": 1}
        if p.endpoint:
            opts |= {"endpoint_host": p.endpoint, "endpoint_port": p.port, "persistent_keepalive": 25}
        if not p.enabled:
            opts["disabled"] = 1
        out.append({"type": f"wireguard_{l.name}", "name": f"{l.name}_{i}_{_slug(p.name)}"[:60], "options": opts})
    return out


# Some other bits of the mark, of a packet this time, say which way out it takes.
WAYS = 0x00ff0000
TABLE, RULES = 500, 1000                   # routing tables and the rules that lead there, counted from here
ASKED = "198.18.53"                        # a provider's DNS server, by an address of our own: two may have the same


def ways_out(site: Site) -> list[tuple[int, Any]]:
    """The ways out through somebody else that are in use, with their number."""
    return [(i, e) for i, e in enumerate(site.exits, 1) if e.enabled]


def _exits(site: Site) -> list[dict]:
    """What is marked goes to our own networks as ever, else out through the
    tunnel, else nowhere. The last rule is what holds when the tunnel is down,
    and for IPv6 when the provider has none."""
    out = []
    for i, e in ways_out(site):
        out += [{"type": "interface", "name": e.name, "options": {
                    "proto": "wireguard", "private_key": e.private_key, "addresses": [str(a) for a in e.addresses],
                    "ip4table": TABLE + i, "ip6table": TABLE + i, "nohostroute": 1,
                    **({"mtu": e.mtu} if e.mtu else {"mtu": 1412} if _dials(site) else {})}},
                {"type": f"wireguard_{e.name}", "name": f"{e.name}_provider", "options": {
                    "public_key": e.public_key, **({"preshared_key": e.preshared_key} if e.preshared_key else {}),
                    "endpoint_host": e.endpoint, "endpoint_port": e.port, "persistent_keepalive": 25,
                    "allowed_ips": ["0.0.0.0/0", *(["::/0"] if e.six else [])], "route_allowed_ips": 1}}]
        mark = {"mark": f"{i << 16:#x}/{WAYS:#x}"}
        for kind, six in (("rule", ""), ("rule6", "6")):
            for n, (what, opts) in enumerate((("home", {"lookup": "main", "suppress_prefixlength": 0}), ("out", {"lookup": TABLE + i}), ("shut", {"action": "prohibit"}))):
                out.append({"type": kind, "name": f"{e.name}{six}_{what}", "options": {"priority": RULES + 10 * i + n, **mark, **opts}})
    return out


# And some of a connection's, which of the two lines it runs over: it stays
# there, whatever new ones do. Tables and rules after the ones above.
LINE, LINE_TABLE, LINE_RULES = 0x0300, 800, 4000


def _line_marks(c: Ctx) -> list[tuple[str, int, int, str]]:
    """Name, mark, number of the routing table and device of each line, if there are two."""
    return [(n, i << 8, LINE_TABLE + i, w.device(n)) for i, (n, w) in enumerate(c.dev.lines.items(), 1)] if c.dev.wan2 else []


def _line_rules(c: Ctx) -> list[dict]:
    """To our own networks as ever, else out over its line. lcc-lines keeps the
    tables, and leaves the one of a dead line empty: then it is as ever, too."""
    return [{"type": "rule", "name": f"{n}_{what}", "options": {"priority": LINE_RULES + 10 * (mark >> 8) + j, "mark": f"{mark:#x}/{LINE:#x}", **opts}}
            for n, mark, table, _ in _line_marks(c)
            for j, (what, opts) in enumerate((("home", {"lookup": "main", "suppress_prefixlength": 0}), ("out", {"lookup": table})))]


LINE_CHAINS = (("lines", "{ type filter hook prerouting priority -145; }"), ("own", "{ type route hook output priority -145; }"),
               ("stays", "{ type filter hook postrouting priority 5; }"), ("split", ""), ("first", ""), ("second", ""))


def _lines_nft(c: Ctx) -> list[str]:
    """What came in over a line is answered over it, and what went out over one
    stays there. With a share, a new connection is dealt to one of them by who
    asks whom, so that the two of them always meet over the same line."""
    marks = _line_marks(c)
    if not marks:
        return []
    rule, none = "add rule inet lcc", f"ct mark & {LINE:#x} == 0"
    back = [f"ct mark & {LINE:#x} == {m:#x} meta mark set meta mark | {m:#x}" for _, m, _, _ in marks]
    every = ", ".join(f'"{dev}"' for *_, dev in marks)
    out = [f'{rule} lines iifname "{dev}" ct state new ct mark set ct mark | {m:#x}' for _, m, _, dev in marks]
    out += [f"{rule} lines iifname {{ {every} }} return", f"{rule} lines meta nfproto != ipv4 return", f"{rule} lines meta mark & {WAYS:#x} != 0 return"]
    if c.dev.wan2.share:
        out += [f'{rule} lines iifname "br-lan.*" ct state new {none} fib daddr type unicast jump split', f"{rule} split $split"]
        out += [f"{rule} {chain} ct mark set ct mark | {m:#x}" for chain, (_, m, _, _) in zip(("first", "second"), marks)]
    out += [f"{rule} {chain} {x}" for chain in ("lines", "own") for x in back]
    return out + [f'{rule} stays meta nfproto ipv4 oifname "{dev}" {none} ct mark set ct mark | {m:#x}' for _, m, _, dev in marks]


def _ways_nft(c: Ctx) -> list[str]:
    """Who takes which way: a client's own, its group's, its network's."""
    site, out = c.site, []
    ways = ways_out(site)
    if not ways:
        return []
    macs: dict[int, list[str]] = {}
    nets = {n.name: e for n in site.networks if (e := site.exit_of_network(n.name))}
    number = {e.name: i for i, e in ways}
    for cl in site.clients:
        e = site.exit_of(cl)
        if e is not nets.get(cl.network):
            macs.setdefault(number[e.name] if e else 0, []).extend(cl.all_macs)
    rule = "add rule inet lcc ways"
    for i, l in sorted(macs.items()):
        out.append(f"{rule} ether saddr {{ {', '.join(l)} }} " + (f"meta mark set {i << 16:#x} " if i else "") + "return")
    out += [f'{rule} iifname "br-lan.{site.network(n).vlan}" meta mark set {number[e.name] << 16:#x}' for n, e in nets.items()]
    for i, e in ways:
        out.append(f'add rule inet lcc hide oifname "{e.name}" masquerade')
        for j, d in enumerate(e.dns):
            to = f"ip daddr {_asked(i, j)}"
            out += [f"add rule inet lcc ask {to} meta mark set {i << 16:#x}", f"add rule inet lcc turn {to} dnat ip to {d}"]
    real = ", ".join(f'"{w}"' for w in c.dev.ways)
    # A second lock, should a route ever be wrong. At the very end: before that, what the router asks itself still has its old way on it.
    return [*out, f"add rule inet lcc leaves meta mark & {WAYS:#x} != 0 oifname {{ {real} }} drop"]


def _asked(i: int, j: int) -> str:
    return f"{ASKED}.{2 * i - 1 + j}"


def dialled(site: Site) -> str:
    """For lcc-dial: whom we call by a name, whose address may change."""
    l = site.links
    return f"# {MANAGED}\n" + "".join(f"{l.name} {p.public_key} {p.endpoint} {p.port}\n" for p in (l.peers if l else [])
                                     if p.enabled and p.endpoint and not _number(p.endpoint)) \
        + "".join(f"{e.name} {e.public_key} {e.endpoint} {e.port}\n" for _, e in ways_out(site) if not _number(e.endpoint))


def _number(host: str) -> bool:
    return bool(re.fullmatch(r"[0-9.]+|.*:.*", host))


# Emptied by every poll, and kept small by lcc-agent while nobody polls.
NAMES_LOG = "/tmp/lcc-names.log"
ADBLOCK_SERVERS = "/var/run/adblock-fast/dnsmasq.servers"


VIEWS, DOH = 5300, 5400                # ports on the router, counted from here


class View(NamedTuple):
    port: int
    ads: bool                              # blocked
    no: str                                # which apps and websites it does not know, one of `choices`
    servers: tuple[str, ...]

    @property
    def name(self) -> str:
        return f"view_{self.port}"


def _choice(kind: str, what: dict) -> tuple[str, dict]:
    return f"{kind}_{hashlib.sha256(json.dumps(what, sort_keys=True).encode()).hexdigest()[:8]}", what


def no_for(x: DnsFor | None) -> tuple[str, dict]:
    return _choice("no", {k: sorted(set(getattr(x, k))) for k in ("apps", "categories", "blocked", "allowed")}) if x and x.filters else ("", {})


def _go(site: Site) -> tuple[str, dict]:
    """Apps that go first, or last."""
    sets = {rank: sorted({x.removeprefix(APP) for x in whom if x.startswith(APP)}) for rank, whom in (("first", site.priority.first), ("last", site.priority.last))}
    return _choice("go", {"sets": sets}) if site.ranked and any(sets.values()) else ("", {})


def choices(site: Site) -> dict[str, dict]:
    """Every list of names that apps.py puts together: under the same key the same ones."""
    return {k: c for k, c in [*(no_for(x) for x in site.dns.special), _go(site)] if k}


def named_sets(site: Site) -> list[tuple[str, str]]:
    """Which names a rule of the firewall is about, and its sets."""
    return [(n, f"to_{r.id}_{v}") for r in site.firewall.rules for n in r.names for v in _versions(r)]


class Answers(NamedTuple):
    ads: bool
    no: str
    servers: tuple[str, ...]


def _answers(site: Site, *whos: str) -> Answers:
    """`whos`: the closest one first."""
    said = [x for w in whos for x in site.dns.special if x.who == w]
    x = said[0] if said else None
    return Answers(not site.ad_blocking.enabled or (x.ads if x else True), no_for(next((y for y in said if y.filters or y.open), None))[0],
                   tuple(str(v) for v in x.servers) if x else ())


def _whos(site: Site, cl: Client) -> list[str]:
    return [f"@{cl.name}", *(f"@{g.name}" for g in site.groups if cl.name in g.members), cl.network]


def _special(site: Site) -> list[tuple[str, str, list[str], Answers]]:
    """Every entry in each network it is about: who, the network, the hardware addresses, the answers."""
    out = []
    for x in site.dns.special:
        one = next((cl for cl in site.clients if x.who == f"@{cl.name}"), None)
        out += [(x.who, zone, macs, _answers(site, *(_whos(site, one) if one else dict.fromkeys((x.who, zone))))) for zone, macs in _behind(site, x.who).items()]
    return out


def dns_views(site: Site) -> list[View]:
    """Who gets other answers than everyone. Each is a second dnsmasq that only
    looks up; the first keeps the names of the house, the addresses and everybody else."""
    # Whoever goes out through a provider asks there too.
    found = dict.fromkeys(a for a in (*(a for *_, a in _special(site)), *_asks_out(site).values(), *_nets_out(site).values()) if a != Answers(True, "", ()))
    return [View(VIEWS + i, *a) for i, a in enumerate(found, 1)]


def reads(site: Site) -> dict[str, tuple[str, list[str]]]:
    """dnsmasq → its folder for names (lcc-apps), and which are in it."""
    go = _go(site)[0]
    what = {name: [k for k in (no, go) if k] for name, no in [("main", ""), *((v.name, v.no) for v in dns_views(site))]}
    return {name: (f"/tmp/{NS}-apps/{name}." + ".".join(keys), keys) for name, keys in what.items() if keys}


def _asks_out(site: Site) -> dict[str, Answers]:
    """Known clients that go out through a provider: which answers they get."""
    asked = {e.name: tuple(_asked(i, j) for j in range(len(e.dns))) for i, e in ways_out(site)}
    return {cl.name: _answers(site, *_whos(site, cl))._replace(servers=asked[e.name]) for cl in site.clients if asked and (e := site.exit_of(cl))}


def _nets_out(site: Site) -> dict[str, Answers]:
    asked = {e.name: tuple(_asked(i, j) for j in range(len(e.dns))) for i, e in ways_out(site)}
    return {n.name: _answers(site, n.name)._replace(servers=asked[e.name]) for n in site.networks if (e := site.exit_of_network(n.name))}


def _behind(site: Site, who: str) -> dict[str, list[str]]:
    """Network → hardware addresses of `@client` or `@group`; none of a whole network."""
    if not who.startswith("@"):
        return {who: []}
    out: dict[str, list[str]] = {}
    for cl in site.people(who):
        out.setdefault(cl.network, []).extend(cl.all_macs)
    return out


def _dns_redirects(site: Site) -> list[dict]:
    """The way there: a client's own, then its group's, then its network's."""
    def rule(name, zone, port, macs=None):
        return {"type": "redirect", "name": re.sub(r"[^A-Za-z0-9]", "_", name).lower(), "options": {
            "name": name, "family": "any", "src": zone, **({"src_mac": macs} if macs else {}), "proto": ["tcp", "udp"],
            "src_dport": 53, "dest_port": port, "target": "DNAT"}}
    out: list[list[dict]] = [[], [], []]
    ways, port_of = {}, {Answers(*v[1:]): v.port for v in dns_views(site)}
    nets, named = _nets_out(site), {cl.name for x in site.dns.special if x.who.startswith("@") for cl in site.people(x.who)}
    for name, key in _asks_out(site).items():
        if key == nets.get(site.client(name).network) and name not in named:
            continue                       # what its network gets anyway
        ways.setdefault((port_of[key], site.client(name).network), []).extend(site.client(name).all_macs)
    first = [rule(f"DNS-out-{port}-in-{zone}", zone, port, macs) for (port, zone), macs in ways.items()]
    last = [rule(f"DNS-out-of-{zone}", zone, port_of[key]) for zone, key in nets.items()]
    groups = {f"@{g.name}" for g in site.groups}
    for who, zone, macs, key in _special(site) if port_of else []:
        # One who gets what everybody gets, though its group or network does not, goes to the first.
        if key in port_of or who.startswith("@"):
            out[who in groups if who.startswith("@") else 2].append(rule(f"DNS-of-{who[1:]}-in-{zone}" if macs else f"DNS-of-{who}", zone, port_of.get(key, 53), macs or None))
    if site.dns.force:
        out[2] += [rule(f"DNS-forced-{n.name}", n.name, 53) for n in site.networks]
    return [*first, *out[0], *out[1], *last, *out[2]]


# The addresses of lcc-check do not run out. dnsmasq asks for three seconds
# whether somebody has an address before it gives it to a new device, one
# network after the other: without this the first apply after a while waits.
DHCP_HOSTS = f"# {MANAGED}\n02:6c:63:*:*:*,infinite\n"


def _far(site: Site) -> list[str]:
    return [p.domain for p in site.links.peers if p.domain and p.enabled] if site.links else []


def dhcp(c: Ctx) -> list[dict]:
    site = c.site
    out = [{"type": "dnsmasq", "options": {
        "domainneeded": 1, "boguspriv": 1, "filterwin2k": 0, "localise_queries": 1,
        "rebind_protection": 1, "rebind_localhost": 1,
        "rebind_domain": site.dns.rebind_allow,
        "local": f"/{site.dns.domain}/", "domain": site.dns.domain,
        "expandhosts": 1, "nonegcache": 0, "cachesize": site.dns.cachesize,
        "authoritative": 1, "readethers": 1, "leasefile": "/tmp/dhcp.leases",
        "dhcphostsfile": f"/var/run/{NS}-hosts" if site.movers else f"/etc/{NS}/dhcp-hosts",
        "resolvfile": "/tmp/resolv.conf.d/resolv.conf.auto", "nonwildcard": 1,
        "localservice": 1, "ednspacket_max": 1232, "filter_aaaa": 0, "filter_a": 0,
    }}]
    if site.links:
        # Who asks from there is in no network of ours. The firewall says who may ask.
        out[0]["options"]["localservice"] = 0
        if far := _far(site):
            out[0]["options"]["rebind_domain"] = [*site.dns.rebind_allow, *far]
    if site.notes_names:
        out[0]["options"] |= {"logqueries": 1, "logfacility": NAMES_LOG}
    upstream = [f"127.0.0.1#{DOH + i}" for i in range(1, len(site.dns.https) + 1)] or site.dns.servers
    if upstream:
        out[0]["options"] |= {"noresolv": 1, "server": upstream}
    if site.links and (far := [f"/{p.domain}/{p.dns}" for p in site.links.peers if p.domain and p.enabled]):
        out[0]["options"]["server"] = [*far, *upstream]
    if site.ad_blocking.enabled:
        # adblock-fast would write this in itself, and every plan would show it.
        out[0]["options"]["serversfile"] = ADBLOCK_SERVERS
    views, folders = dns_views(site), reads(site)
    if views or folders:
        out[0]["name"] = "main"
    if "main" in folders:
        out[0]["options"]["confdir"] = folders["main"][0]
    for port, ads, _, servers in views:
        o = {k: v for k, v in out[0]["options"].items() if k in (
            "filterwin2k", "localise_queries", "rebind_protection", "rebind_localhost", "domain", "expandhosts",
            "nonegcache", "cachesize", "resolvfile", "nonwildcard", "localservice", "ednspacket_max", "noresolv",
            "logqueries", "logfacility", *(["serversfile"] if ads else []))}
        if servers:
            o["noresolv"] = 1
        # Names of the house are asked of the first one, which answers with
        # addresses of the house.
        home = [f"/{d}/127.0.0.1" for d in (site.dns.domain, *_far(site))]
        out.append({"type": "dnsmasq", "name": f"view_{port}", "options": o | ({"confdir": folders[f"view_{port}"][0]} if f"view_{port}" in folders else {}) | {
            "port": port, "rebind_domain": [site.dns.domain, *_far(site), *site.dns.rebind_allow], "server": home + (list(servers) or upstream)}})
    for n in site.networks:
        if n.dhcp is None:
            opts = {"interface": n.name, "ignore": 1}
        else:
            opts = {"interface": n.name, "start": n.dhcp.start, "limit": n.dhcp.limit,
                    "leasetime": n.dhcp.leasetime, "dhcpv4": "server",
                    # Else it would first ask for three seconds whether somebody
                    # else does, and give out nothing at all if so.
                    "force": 1}
            if n.ip6assign > 0:
                opts |= {"dhcpv6": "server", "ra": "server", "ra_slaac": 1,
                         "ra_flags": ["managed-config", "other-config"]}
                if n.split:
                    opts["ra_offlink"] = 1        # nobody is beside them: everything goes to the router
            if n.dhcp.options:
                opts["dhcp_option"] = n.dhcp.options
            if views or folders:
                opts["instance"] = "main"
        out.append({"type": "dhcp", "name": n.name, "options": opts})
    out += [
        *({"type": "dhcp", "name": n, "options": {"interface": n, "ignore": 1}} for n in c.dev.lines or ["wan"]),
        {"type": "odhcpd", "name": "odhcpd", "options": {
            "maindhcp": 0, "leasefile": "/tmp/odhcpd.leases",
            "leasetrigger": "/usr/sbin/odhcpd-update", "loglevel": 4,
            "piodir": "/tmp/odhcpd-piodir", "hostsdir": "/tmp/hosts"}},
    ]
    movers = {cl.name for cl in site.movers}
    for cl in site.clients:
        if cl.name in movers:              # its address comes from lcc-moves, here is only its name
            out.append({"type": "domain", "name": f"host_{cl.section}", "options": {"name": cl.name, "ip": site.client_ip(cl.name)}})
        else:
            out.append({"type": "host", "name": f"host_{cl.section}", "options": {
                "name": cl.name, "mac": cl.all_macs if cl.macs else cl.mac,
                "ip": site.client_ip(cl.name), "dns": 1, **({"tag": f"own_{cl.section}"} if cl.options else {})}})
        if cl.options:
            out.append({"type": "tag", "name": f"own_{cl.section}", "options": {"dhcp_option": cl.options}})
    # Access points and switches: a DNS name in the management network.
    for d in site.devices:
        if not d.is_gateway:
            out.append({"type": "domain", "name": "node_" + re.sub(r"[^A-Za-z0-9]", "_", d.name),
                        "options": {"name": d.name, "ip": d.address}})
    if site.stood:                                  # whoever asks for the router by its name means the one that is it now
        out.append({"type": "domain", "name": "the_router", "options": {"name": site.stood.hostname or site.stood.name, "ip": c.mgmt.router_ip}})
    for n in site.dns.names:
        out.append({"type": "domain", "name": "name_" + re.sub(r"[^A-Za-z0-9]", "_", n.name), "options": {
            "name": n.name, "ip": site.client_ip(n.client) if n.client else str(n.address)}})
    # dnsmasq goes by the longest name alone: a name below another one's has to bring that one's sets.
    by = {r.id: r for r in site.firewall.rules if r.names}
    for i, name in enumerate(sorted({n for r in by.values() for n in r.names}), 1):
        out.append({"type": "ipset", "name": f"to_{i}", "options": {
            "name": [f"to_{r.id}_{v}" for r in by.values() if any(f".{name}".endswith(f".{n}") for n in r.names) for v in _versions(r)], "domain": [name]}})
    return out


def adblock(c: Ctx) -> list[dict]:
    a = c.site.ad_blocking
    opts = {"enabled": 1 if a.enabled else 0, "dns": "dnsmasq.servers", "dnsmasq_instance": ["main" if dns_views(c.site) or reads(c.site) else "*"],
            # Redirects are rules of the site, and the file stays as written.
            "force_dns": 0, "config_update_enabled": 0, "update_config_sizes": 0,
            "download_timeout": 20, "parallel_downloads": 4, "curl_retry": 3, "verbosity": 2,
            "allowed_domain": a.allowed, "blocked_domain": a.blocked}
    return [{"type": "adblock-fast", "name": "config", "options": opts}] + [
        {"type": "file_url", "options": {"url": u, "action": "block", "enabled": 1}} for u in a.lists]


def https_dns(c: Ctx) -> list[dict]:
    return [{"type": "main", "name": "config", "options": {
        "canary_domains_icloud": 0, "canary_domains_mozilla": 0, "dnsmasq_config_update": "-", "force_dns": 0,
        "user": "nobody", "group": "nogroup", "listen_addr": "127.0.0.1"}}] + [
        {"type": "https-dns-proxy", "options": {"bootstrap_dns": "9.9.9.9,1.1.1.1,8.8.8.8", "resolver_url": u, "listen_port": DOH + i}}
        for i, u in enumerate(c.site.dns.https, 1)]


def ddns(c: Ctx) -> list[dict]:
    """For ddns-scripts, one section for each address of a name. An address that
    only counts in a private network is never sent."""
    out = [{"type": "ddns", "name": "global", "options": {"ddns_dateformat": "%F %R", "ddns_loglines": 250, "upd_privateip": 0}}]
    local = {n.name for n in c.site.dns.names}
    for x in c.site.ddns:
        # In here the name may lead to a private address; then the internet is asked what it knows.
        ours = x.name.endswith("." + c.site.dns.domain) or any(x.name == n or x.name.endswith("." + n) for n in local)
        opts = {"enabled": 1, "service_name": x.service, "update_url": x.url, "lookup_host": x.name,
                "username": x.username or ("Bearer" if x.service == "cloudflare.com-v4" else None), "password": x.password,
                **ddns_scripts.said(x.service, x.name, x.zone),
                "use_https": 1 if not x.url or x.url.startswith("https:") else 0, "dns_server": "9.9.9.9" if ours else None}
        for six in (False, True) if x.ipv6 else (False,):
            net = f"{x.line}6" if six else x.line
            out.append({"type": "service", "name": x.id + ("_v6" if six else ""), "options": opts | {
                "use_ipv6": 1 if six else 0, "interface": net,
                **({"ip_source": "web"} if x.outside and not six else {"ip_source": "network", "ip_network": net})}})
    return out


NLBW_BUFFER = 524288
COUNTS = f"/etc/sysctl.d/20-{NS}-counts.conf"


def nlbwmon(c: Ctx) -> list[dict]:
    # In memory only: the controller keeps the history.
    return [{"type": "nlbwmon", "options": {
        "netlink_buffer_size": NLBW_BUFFER, "commit_interval": "24h", "refresh_interval": "30s",
        "database_directory": "/var/lib/nlbwmon", "database_generations": 2, "database_interval": "1",
        "database_limit": 10000, "protocol_database": "/usr/share/nlbwmon/protocols",
        "local_network": [str(n.address.network) for n in c.site.networks]}}]


# --- wireless ------------------------------------------------------------------

def _wlans(c: Ctx) -> list:
    """The WLANs this device sends."""
    return c.site.sent_by(c.dev.name)


def radio_paths(c: Ctx) -> dict[str, str]:
    wifi = c.site.wifi
    mesh = c.site.meshed(c.dev.name)
    used = {b for w in _wlans(c) for b in w.bands} | ({mesh.band} if mesh else set())
    if c.dev.radios:
        found = {b: r.path for b, r in c.dev.radios.items() if b in used}
    else:
        # From the device: the radio lcc named for the band last time, else
        # the one radio that reports the band. Never a guess between two.
        radios = {n: s for n, s in (c.uci.get("wireless") or {}).items()
                  if s.get(".type") == "wifi-device" and "path" in s}
        found = {}
        for band in sorted(used):
            if f"radio_{band}" in radios:
                found[band] = radios[f"radio_{band}"]["path"]
                continue
            reporting = [s["path"] for s in radios.values() if s.get("band") == band]
            if len(reporting) > 1:
                raise ValueError(f"{c.dev.name}: several radios report {band} "
                                 f"({', '.join(sorted(reporting))}); set radios in the device")
            if reporting:
                found[band] = reporting[0]
    missing = used - set(found)
    if missing:
        raise ValueError(f"{c.dev.name}: no radio for {sorted(missing)}; "
                         "set radios in the device or refresh its facts")
    return dict(sorted(found.items()))


def in_order(wlans: list) -> list:
    """The ones that come and go last, or the others get another interface
    name each time. OpenWrt's reload also touches the one right before it
    (the comment that starts a section counts as part of the last one), and
    hostapd then drops everybody whose key is not a WPA2 one. So a WPA2 Wi-Fi
    goes there if there is one. `disturbed` in net.js knows the same."""
    if not any(w.hours or w.toggle for w in wlans):
        return wlans
    return sorted(wlans, key=lambda w: (bool(w.hours or w.toggle), w.encryption in WPA2_PERSONAL))


# Where 5 GHz from channel 149 on is for gadgets, with 14 dBm at most and not 23 and
# more (wireless-regdb). Automatic goes by how empty a channel is, not by how far it gets.
WEAK_149 = frozenset("AD AL AT BA BE BG CH CY CZ DE DK EE ES FI FR GR HR HU IE IL IS IT LI LT LU LV MC MD ME MK MT NL NO PL PT RO SE SI SK ZA".split())
WEEK = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def wireless(c: Ctx) -> list[dict]:
    wifi = c.site.wifi
    current = c.uci.get("wireless") or {}
    paths = radio_paths(c)
    out = []
    for band, path in paths.items():
        r, own = wifi.radios[band], c.dev.radio_settings.get(band)
        of = lambda k: getattr(r, k) if own is None or getattr(own, k) is None else getattr(own, k)   # noqa: E731, B023
        opts = {"type": "mac80211", "path": path, "band": band, "channel": of("channel"),
                "htmode": of("htmode"), "country": wifi.country, "cell_density": 0}
        if of("power") is not None:
            opts["txpower"] = of("power")
        if band == "5g" and of("channel") == "auto" and wifi.country in WEAK_149:
            # 132 at 80 MHz reaches into what is as weak.
            opts["channels"] = ["36-64", "100-128" if int(re.sub(r"\D", "", of("htmode")) or 20) >= 80 else "100-140"]
        if own and own.off:
            opts["disabled"] = 1
        out.append({"type": "wifi-device", "name": f"radio_{band}", "options": opts})
    # Radios no WLAN uses stay, switched off: OpenWrt appends missing ones at
    # boot, and every preview after that would show a change.
    for name, sec in sorted(current.items()):
        if sec.get(".type") == "wifi-device" and "path" in sec and sec["path"] not in paths.values():
            opts = {"type": sec.get("type", "mac80211"), "path": sec["path"]}
            if "band" in sec:
                opts["band"] = sec["band"]
            out.append({"type": "wifi-device", "name": name, "options": opts | {"disabled": 1}})
    if m := c.site.meshed(c.dev.name):
        out.append({"type": "wifi-iface", "name": "mesh", "options": {
            "device": f"radio_{m.band}", "mode": "mesh", "ifname": MESH, "mesh_id": mesh_id(c.site), "encryption": "sae", "key": m.key, "mesh_fwding": 1}})
    for w in in_order(_wlans(c)):
        for b in w.bands:
            section = f"wifi_{w.id}_{b}"
            opts = {"device": f"radio_{b}", "mode": "ap", "network": w.network,
                    "ssid": w.ssid, "encryption": w.encryption}
            if w.enterprise:
                opts |= _asks(c, w)
            elif w.key or w.encryption not in OPEN:
                opts["key"] = w.key
            if w.hidden:
                opts["hidden"] = 1
            if w.ieee80211w is not None:
                opts["ieee80211w"] = w.ieee80211w
            if w.isolate or c.site.network(w.network).split:
                opts |= {"isolate": 1, "bridge_isolate": 1}      # on its own radio, and from one radio to the other
            if w.fast_roaming and w.enterprise:
                opts |= {"ieee80211k": 1, "bss_transition": 1}
            elif w.fast_roaming:
                opts |= {"ieee80211r": 1,
                         "mobility_domain": hashlib.md5(w.ssid.encode()).hexdigest()[:4],
                         "ft_over_ds": 0,
                         # A key of WPA3 cannot be worked out on the other side: the
                         # access points ask each other, under one they derive from the password.
                         "ft_psk_generate_local": 0 if w.encryption.startswith("sae") else 1,
                         "ieee80211k": 1, "bss_transition": 1}
            if w.ppsk:
                opts["wpa_psk_file"] = f"/var/run/{NS}-{w.id}.psk"
            if w.assign_network:
                opts["dynamic_vlan"] = 1
            if w.max_clients:
                opts["maxassoc"] = w.max_clients
            banned = [x.mac for x in c.site.banned]
            macs = [m for x in w.only or w.never for cl in c.site.people(x) for m in cl.all_macs]
            if w.only:
                opts |= {"macfilter": "allow", "maclist": [m for m in macs if m not in banned]}
            elif macs or banned:
                opts |= {"macfilter": "deny", "maclist": list(dict.fromkeys(macs + banned))}
            if w.toggle or w.hours:            # the device's to say
                sec = current.get(section)
                opts["disabled"] = (sec.get("disabled", "0") if sec
                                    else "1" if w.initially_disabled else "0")
            if not w.enabled:
                opts["disabled"] = 1
            out.append({"type": "wifi-iface", "name": section, "options": opts})
    # A VLAN per user: hostapd puts the station on an interface of its own
    # (phy0-ap0-v20), and netifd that one into the network's bridge VLAN.
    for isolate in (0, 1):
        ifaces = [f"wifi_{w.id}_{b}" for w in _wlans(c) if w.assign_network and w.isolate == bool(isolate) for b in w.bands]
        for n in c.site.networks if ifaces else []:
            out.append({"type": "wifi-vlan", "name": f"vlan_{n.name}{'_isolated' if isolate else ''}", "options": {
                "iface": ifaces, "name": f"v{n.vlan}", "vid": n.vlan, "network": n.name, **dict.fromkeys(("isolate", "bridge_isolate"), 1 if isolate or n.split else 0)}})
    return out


def mesh_id(site: Site) -> str:
    """Everybody around can read it, so it does not say whose it is."""
    return "lcc-" + hashlib.sha256(f"mesh {site.name}".encode()).hexdigest()[:10]


def hours_list(c: Ctx) -> str:
    """For lcc-hours.uc. A Wi-Fi that is switched off stays off."""
    return "".join(f"wifi_{w.id}_{b} {','.join(h.days or WEEK)} {h.start} {h.stop}\n"
                   for w in _wlans(c) if w.enabled for b in w.bands for h in w.hours)


def _asks(c: Ctx, w) -> dict:
    """802.1X: whom hostapd asks, and what it calls itself there."""
    s = next((s for s in c.site.wifi.radius_servers if s.name == w.radius), None)
    if s is None:
        return {"auth_server": "127.0.0.1" if c.dev.is_gateway else c.mgmt.router_ip, "auth_port": 1812,
                "auth_secret": c.site.radius.secret, "nasid": c.dev.name}
    out = {"auth_server": str(s.address), "auth_port": s.port, "auth_secret": s.secret, "nasid": c.dev.name}
    if s.accounting_port:
        out |= {"acct_server": str(s.address), "acct_port": s.accounting_port, "acct_secret": s.secret}
    return out


def doors(c: Ctx) -> str:
    """For lcc-ports.uc."""
    vlan = lambda n: c.site.network(n).vlan if n else 0          # noqa: E731
    out = []
    for name, p in c.dev.doors.items():
        ask = _asks(c, p)
        out.append({"port": name, "vlan": vlan(p.untagged), "others": vlan(p.others), "server": ask["auth_server"], "server_port": ask["auth_port"],
                    "key": ask["auth_secret"], "name": ask["nasid"], "own": not p.radius})
    split = [n.vlan for n in c.site.networks if n.split]
    return json.dumps({"ports": out} | ({"split": split} if split else {}), indent=1) + "\n"


def radiusd(c: Ctx) -> str:
    r = c.site.radius
    quote = lambda v: "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'"   # noqa: E731
    who = [("this", "127.0.0.1", r.secret), *((f"ap-{d.name}", d.address, r.secret) for d in c.site.devices if d.role == "ap" or d.asks_own and not d.is_gateway),
           *((x.name, str(x.address), x.secret) for x in r.clients)]
    return _static("radiusd.conf").replace("@CLIENTS@", "\n".join(
        f"client {n} {{\n\tipaddr = {a}\n\tsecret = {quote(s)}\n}}" for n, a, s in who))


def _radius_rules(site: Site) -> list[dict]:
    """Only who is meant to may ask the gateway's RADIUS server."""
    zones: dict[str, list[str]] = {}
    for d in site.devices:
        if d.role == "ap" or d.asks_own and not d.is_gateway:
            zones.setdefault(site.management_network, []).append(d.address)
    for x in site.radius.clients:
        for n in site.networks:
            if x.address in n.address.network:
                zones.setdefault(n.name, []).append(str(x.address))
    return [{"type": "rule", "name": f"radius_{z}", "options": {
        "name": f"Allow-RADIUS-{z}", "src": z, "src_ip": ips, "proto": "udp", "dest_port": 1812, "target": "ACCEPT"}}
        for z, ips in zones.items()]


# --- system --------------------------------------------------------------------

def system(c: Ctx) -> list[dict]:
    s, dev = c.site.system, c.dev
    ntp = {"enabled": 1}
    if dev.serves_ntp:
        ntp["enable_server"] = 1
    ntp["server"] = s.ntp_servers
    out = [
        {"type": "system", "options": {
            "hostname": dev.hostname or dev.name, "timezone": s.timezone,
            "zonename": s.zonename, "ttylogin": 0, "log_size": s.log_size,
            "urandom_seed": 0,
            # Kernel lines below an error stay off the serial console, which
            # takes 20 ms for each: the firewall writes many.
            "conloglevel": 4,
            **({"log_ip": s.log_server.host, "log_port": s.log_server.port, "log_proto": s.log_server.proto} if s.log_server else {})}},
        {"type": "timeserver", "name": "ntp", "options": ntp},
    ]
    # The device's own sections (LEDs, buttons) stay as flashed.
    return out + ubus_uci_to_sections(c.uci.get("system") or {},
                                      drop_types=["system", "timeserver"])


def dropbear(c: Ctx) -> list[dict]:
    """Only in the management network, unless a rule lets somebody in from
    another one: then everywhere, and the firewall decides who gets there."""
    return [{"type": "dropbear", "name": "main", "options": {
        "enable": 1, "PasswordAuth": "off", "RootPasswordAuth": "off", "Port": c.dev.ssh_port,
        **({} if ssh_from_elsewhere(c) else {"Interface": c.site.management_network})}}]


def ssh_from_elsewhere(c: Ctx) -> bool:
    many = lambda v: [str(x) for x in (v if isinstance(v, list) else [v])]                       # noqa: E731
    for r in c.site.firewall.rules if c.dev.is_gateway else []:
        o = r.options
        if o.get("target") != "ACCEPT" or o.get("dest") or str(o.get("enabled", 1)) in ("0", "False") or o.get("src") in (None, c.site.management_network):
            continue
        if not {"tcp", "all", "any"} & {x for v in many(o.get("proto", "tcp")) for x in v.split()}:
            continue
        for ports in (p for v in many(o.get("dest_port", "")) for p in v.split()):
            first, _, last = ports.replace(":", "-").partition("-")
            if first.isdigit() and int(first) <= c.dev.ssh_port <= int(last or first):
                return True
    return False


# --- firewall ------------------------------------------------------------------

DEFAULTS = {"syn_flood": 1, "input": "REJECT", "output": "ACCEPT",
            "forward": "REJECT", "drop_invalid": 1}

# OpenWrt's own wan rules, needed for DHCP, IPv6 and path MTU.
ICMP6_IN = ["echo-request", "echo-reply", "destination-unreachable", "packet-too-big",
            "time-exceeded", "bad-header", "unknown-header-type", "router-solicitation",
            "neighbour-solicitation", "router-advertisement", "neighbour-advertisement"]
WAN_RULES = [
    ("wan_dhcp_renew", {"name": "Allow-DHCP-Renew", "src": "wan", "proto": "udp",
                        "dest_port": 68, "target": "ACCEPT", "family": "ipv4"}),
    ("wan_ping", {"name": "Allow-Ping", "src": "wan", "proto": "icmp",
                  "icmp_type": ["echo-request"], "family": "ipv4", "target": "ACCEPT"}),
    ("wan_igmp", {"name": "Allow-IGMP", "src": "wan", "proto": "igmp",
                  "family": "ipv4", "target": "ACCEPT"}),
    ("wan_dhcpv6", {"name": "Allow-DHCPv6", "src": "wan", "proto": "udp",
                    "dest_port": 546, "family": "ipv6", "target": "ACCEPT"}),
    ("wan_mld", {"name": "Allow-MLD", "src": "wan", "proto": "icmp", "src_ip": ["fe80::/10"],
                 "icmp_type": ["130/0", "131/0", "132/0", "143/0"], "family": "ipv6",
                 "target": "ACCEPT"}),
    ("wan_icmpv6_in", {"name": "Allow-ICMPv6-Input", "src": "wan", "proto": "icmp",
                       "icmp_type": ICMP6_IN, "limit": "1000/sec", "family": "ipv6",
                       "target": "ACCEPT"}),
    ("wan_icmpv6_fwd", {"name": "Allow-ICMPv6-Forward", "src": "wan", "dest": "*",
                        "proto": "icmp", "icmp_type": ICMP6_IN[:7], "limit": "1000/sec",
                        "family": "ipv6", "target": "ACCEPT"}),
]


GUARD, ROUTER = "lcc foreign DHCP:", "lcc foreign router:"


def guard_nft(c: Ctx) -> str:
    """What passes from port to port and claims to be a DHCP server or a router
    without being ours, or says that the router's address is its own (ARP). By its address: which port leads to the router, no
    device knows for sure. A network where we give out nothing has a server of
    its own, and Thread's border routers call out too, but lead nowhere (0 s)."""
    ours = sorted({n.router_ip if n.dhcp else str(n.address.network) for n in c.site.networks})
    log = lambda why: f'limit rate {LIMIT} log prefix "{why} "' if c.site.firewall.log else ""          # noqa: E731
    # Router calls have only a changing address: on the gateway none of them may pass, on the others none that come over the air.
    air = "" if c.dev.is_gateway else 'iifname "phy*" '
    what = [f"ip saddr != {{ {', '.join(ours)} }} udp sport 67", f"{air}icmpv6 type nd-router-advert @th,48,16 != 0", f"{air}ether type ip6 udp sport 547"]
    us = f"{air}arp saddr ip {{ {', '.join(sorted({n.router_ip for n in c.site.networks}))} }}"
    lines = lambda w, why: "".join(f"\t\t{w} {x}\n" for x in (log(why), "drop") if x)                    # noqa: E731
    rules = "".join(lines(w, GUARD) for w in what) + lines(us, ROUTER)
    # What is for everybody comes in at the router itself too, also where the switch chip passes it on.
    here = f"\tchain here {{\n\t\ttype filter hook input priority 0;\n{lines(us, ROUTER)}\t}}\n" if c.dev.is_gateway else ""
    return (f"# {MANAGED}\ntable bridge lcc\ndelete table bridge lcc\ntable bridge lcc {{\n\tchain guard {{\n\t\ttype filter hook forward priority 0;\n{rules}\t}}\n{here}}}\n")


ALONE, ALONE_ARP = f"/etc/{NS}/alone.nft", f"/etc/sysctl.d/21-{NS}-alone.conf"


def alone_nft(c: Ctx) -> str:
    """Networks whose devices are apart. An isolated port or Wi-Fi keeps them from
    each other on one device. From one device to the next they would still get
    there, through the port between the two: so whoever is not the router hears
    from the router only, and says something to nobody else. Which address the
    router has is what it says itself in the management network, where only our
    own cables lead. What two switch chips pass on by themselves never gets here."""
    site, gw = c.site, c.dev.is_gateway
    split, m = [n for n in site.networks if n.split], c.mgmt
    vlans = lambda x: "{ " + ", ".join(map(str, x)) + " }"                      # noqa: E731
    v = vlans(n.vlan for n in split)
    into = [f"vlan id {v} meta mark set 1", f"ether type != 8021q meta ibrpvid {v} meta mark set 1"]
    if gw:
        across = ["meta mark 1 drop"]
    else:
        # With the management network on it, it leads to another device of ours.
        theirs = [in_bridge(p, x) for p, x in c.dev.ports.items() if x.login or m.name not in (x.untagged, *x.tagged)] + (["phy*"] if _wlans(c) else [])
        into += [f"vlan id {m.vlan} vlan type arp arp saddr ip {m.router_ip} add @router {{ ether saddr }}",
                 f"meta ibrpvid {m.vlan} ether type arp arp saddr ip {m.router_ip} add @router {{ ether saddr }}",
                 *(f'meta mark 1 iifname "{p}" ether daddr & 01:00:00:00:00:00 == 00:00:00:00:00:00 ether daddr != @router drop' for p in theirs)]
        across = [f'meta mark 1 oifname "{p}" ether saddr != @router drop' for p in theirs]
    chain = lambda name, hook, at, rules: f"\tchain {name} {{\n\t\ttype filter hook {hook} priority {at};\n" + "".join(f"\t\t{r}\n" for r in rules) + "\t}\n"     # noqa: E731
    known = "" if gw else "\tset router {\n\t\ttype ether_addr\n\t\tsize 16\n\t\tflags dynamic\n\t}\n"
    # Not deleted first, as the others are: it would forget who the router is.
    out = (f"# {MANAGED}\ntable bridge lcc_alone\nflush table bridge lcc_alone\ntable bridge lcc_alone {{\n{known}"
           + chain("into", "prerouting", -300, into) + chain("here", "input", 0, ["meta mark 1 meta mark set 0"]) + chain("across", "forward", 0, across) + "}\n")
    if not gw:
        return out
    # Whoever names the router as the way gets no further than that. And the router does
    # not tell anybody of a shorter way.
    never = [r for n in split if n.apart == "on" for i in [f'iifname "br-lan.{n.vlan}" oifname "br-lan.{n.vlan}"']
             for r in [*([f'{i} limit rate {LIMIT} log prefix "reject {n.name} forward: "'] if site.firewall.log else []), f"{i} reject"]]
    at = "oifname { " + ", ".join(f'"br-lan.{n.vlan}"' for n in split) + " }"
    return (out + "table inet lcc_alone\ndelete table inet lcc_alone\ntable inet lcc_alone {\n" + chain("forward", "forward", -5, never)
            + chain("output", "output", 0, [f"{at} icmp type redirect drop", f"{at} icmpv6 type nd-redirect drop"]) + "}\n")


def alone_arp(site: Site) -> str:
    """The router answers for everybody in there, so that they send it to the router."""
    return f"# {MANAGED}\n" + "".join(f"net.ipv4.conf.br-lan.{n.vlan}.proxy_arp_pvlan=1\nnet.ipv4.neigh.br-lan.{n.vlan}.proxy_delay=0\n" for n in site.networks if n.apart == "rules")


DECOY = "lcc decoy:"


def decoy_nft(c: Ctx) -> str:
    """Nobody has these addresses. It stands before everything else, or the
    router's own doors would open there for whom they are open."""
    at = f'iifname != "lo" ip daddr {{ {", ".join(map(str, sorted(c.site.detection.decoys)))} }}'
    return f'# {MANAGED}\n{at} limit rate {LIMIT} log prefix "{DECOY} "\n{at} meta l4proto tcp counter reject with tcp reset\n{at} counter reject\n'


def firewall(c: Ctx) -> list[dict]:
    site, dev = c.site, c.dev
    guard = [{"type": "include", "name": "lcc_guard", "options": {"type": "nftables", "path": f"/etc/{NS}/guard.nft", "position": "ruleset-append"}}] if site.firewall.only_our_dhcp else []
    if any(n.split for n in site.networks):
        guard.append({"type": "include", "name": "lcc_alone", "options": {"type": "nftables", "path": ALONE, "position": "ruleset-append"}})
    log = {"log": 1, "log_limit": LIMIT} if site.firewall.log else {}
    if not dev.is_gateway:
        # An access point forwards nothing and is reachable from the
        # management network only; the gateway filters.
        m = c.mgmt
        return [
            {"type": "defaults", "options": dict(DEFAULTS)},
            {"type": "zone", "name": m.name, "options": {
                "name": m.name, "network": [m.name], "input": m.zone.input,
                "output": m.zone.output, "forward": "REJECT", **log}},
            *guard]
    wan = dev.wan
    sqm = any(w.sqm and w.sqm.enabled for w in dev.lines.values())
    # Software offloading would bypass SQM, a client's own limit, and whoever looks for attacks.
    out = [{"type": "defaults", "options": DEFAULTS | {"flow_offloading": 0 if sqm or _slowed(site) or site.intrusion.mode != "off" else 1}}]
    for n in site.networks:
        out.append({"type": "zone", "name": n.name, "options": {
            "name": n.name, "network": [n.name], "input": n.zone.input,
            "output": n.zone.output, "forward": n.zone.forward, **log}})
    out.append({"type": "zone", "name": "wan", "options": {
        "name": "wan", "network": ["wan", "wan6", *(["wan2", *(["wan26"] if dev.wan2.ipv6 else [])] if dev.wan2 else []), *(e.name for _, e in ways_out(site))], "input": "REJECT", "output": "ACCEPT",
        "forward": "REJECT", "masq": 1 if wan.nat else 0, "mtu_fix": 1, **log}})
    if site.vpn:
        v = site.vpn
        out.append({"type": "zone", "name": v.name, "options": {
            "name": v.name, "network": [v.name], "input": v.zone.input,
            "output": v.zone.output, "forward": v.zone.forward, **log}})
    if site.links:
        l = site.links
        out.append({"type": "zone", "name": l.name, "options": {
            "name": l.name, "network": [l.name], "input": l.zone.input,
            "output": l.zone.output, "forward": l.zone.forward, "mtu_fix": 1, **log}})
    for f in site.firewall.forwardings:
        out.append({"type": "forwarding", "name": f"{f.src}_{f.dest}",
                    "options": {"src": f.src, "dest": f.dest}})
    for ident, opts in WAN_RULES:
        out.append({"type": "rule", "name": ident, "options": opts})
    if site.vpn:
        out.append({"type": "rule", "name": "wan_wireguard", "options": {
            "name": "Allow-WireGuard", "src": "wan", "proto": "udp", "dest_port": site.vpn.port,
            "target": "ACCEPT"}})
    if site.links:
        # They call us, may ask for names here, and see that we are there.
        l = site.links
        out += [{"type": "rule", "name": ident, "options": {"name": name, "src": src, **what, "target": "ACCEPT"}} for ident, name, src, what in (
            ("wan_links", "Allow-Sites", "wan", {"proto": "udp", "dest_port": l.port}),
            ("links_dns", "Allow-Sites-DNS", l.name, {"proto": ["tcp", "udp"], "dest_port": 53}),
            ("links_ping", "Allow-Sites-Ping", l.name, {"proto": "icmp", "icmp_type": ["echo-request"], "family": "ipv4"}))]
    if site.own_radius:
        out += _radius_rules(site)
    out += [{"type": "rule", "name": f"welcome_{n.name}", "options": {
        "name": f"Allow-Welcome-{n.name}", "src": n.name, "proto": "tcp", "dest_port": WELCOME, "family": "ipv4", "target": "ACCEPT"}}
        for n in site.networks if n.welcome]
    if site.dns.force:
        out += [{"type": "rule", "name": f"dns_tls_{n.name}", "options": {
            "name": f"DNS-over-TLS-{n.name}", "src": n.name, "dest": "wan", "proto": ["tcp", "udp"], "dest_port": 853, "target": "REJECT",
            **({"log": f"dns_tls_{n.name}: ", "log_limit": LIMIT} if log else {})}}
            for n in site.networks]
    else:
        # Or the filter for apps would be off as soon as a phone asks somebody else, encrypted.
        for who, zone, macs, key in _special(site):
            if key.no:
                but = [f"!{m}" for cl in site.clients if cl.network == zone and not _answers(site, *_whos(site, cl)).no for m in cl.all_macs] if not macs else macs
                out.append({"type": "rule", "name": re.sub(r"[^A-Za-z0-9]", "_", f"dns_tls_of_{who}_in_{zone}").lower(), "options": {
                    "name": f"DNS-over-TLS-of-{who.lstrip('@')}-in-{zone}", "src": zone, "dest": "*", **({"src_mac": but} if but else {}), "proto": ["tcp", "udp"], "dest_port": 853, "target": "REJECT"}})
    for r in site.firewall.rules:
        if not _names_nobody(site, r):
            # By name: the zone alone would not say which rule it was.
            own = {"log": f"{r.id}: ", "log_limit": LIMIT} if log and r.options.get("target") in ("DROP", "REJECT") and "log" not in r.options else {}
            out += [{"type": "rule", "name": ident, "options": o | own | _leaves(c, o | own)} for ident, o in _fw_rules(site, r)]
    out += _dns_redirects(site)
    for r in site.firewall.redirects:
        if not _names_nobody(site, r):
            out += [{"type": "redirect", "name": ident, "options": _both(site, r) | o} for ident, o in _fw_rules(site, r)[:1]]
    out += guard
    out += [{"type": "ipset", "name": s, "options": {
        "name": s, "family": f"ipv{s[-1]}", "match": ["dest_ip"], "timeout": KEPT, "maxelem": MOST}} for s in _named(site)]
    # Filled by the controller (signed_in.py).
    out += [{"type": "ipset", "name": f"who_{r.id}", "options": {
        "name": f"who_{r.id}", "match": ["src_mac"], "timeout": SIGNED_IN, "maxelem": MOST}} for r in site.firewall.rules if r.users]
    # Filled by files/lcc-sets.
    out += [{"type": "ipset", "name": s, "options": {"name": s, "family": f"ipv{v}", "match": ["net"]}} for x in site.firewall.used for v in (4, 6) for s in [f"list_{x.name}_{v}"]]
    if _named(site):
        out.append({"type": "include", "name": "lcc_names", "options": {"type": "nftables", "path": f"/etc/{NS}/names.nft", "position": "chain-prepend", "chain": "forward"}})
    if site.detection.decoys:
        out.append({"type": "include", "name": "lcc_decoy", "options": {"type": "nftables", "path": f"/etc/{NS}/decoy.nft", "position": "chain-prepend", "chain": "input"}})
    out.append({"type": "include", "name": "lcc_cut", "options": {
        "type": "script", "path": f"/etc/{NS}/cut.sh", "fw4_compatible": 1}})
    if log:
        closed = [n.name for n in site.networks if n.zone.input != "ACCEPT"] + ["wan"]
        out += [{"type": "include", "name": f"lcc_quiet_{z}", "options": {
            "type": "nftables", "path": f"/etc/{NS}/fw4-quiet.nft", "position": "chain-append", "chain": f"input_{z}"}} for z in closed]
    ha = site.integrations.homeassistant
    if ha and ha.blocking:
        out += [
            {"type": "ipset", "name": "ha_blocked", "options": {
                "name": "ha_blocked", "match": ["src_mac"],
                "loadfile": f"/etc/{NS}/blocked-macs"}},
            {"type": "include", "name": "ha_blocked_forward", "options": {
                "type": "nftables", "path": f"/etc/{NS}/fw4-forward-pre.nft",
                "position": "chain-prepend", "chain": "forward"}},
        ]
    return _fw_sets(site, out)


def quiet_nft(c: Ctx) -> str:
    return (f"# {MANAGED}\n# What is called out to everybody and nobody here wants is no attempt at anything:\n# it is dropped as before, without a line in the log.\n"
            'meta pkttype { broadcast, multicast } counter drop comment "lcc: for everybody"\n')


def _out(c: Ctx) -> str:
    """The way to the internet for nft, or both."""
    names = [f'"{w}"' for w in [*c.dev.ways, *(e.name for _, e in ways_out(c.site))]]
    return names[0] if len(names) == 1 else f"{{ {', '.join(names)} }}"


# How much of a connection is looked at: attacks stand at its beginning, and
# every packet of a big download would cost more than any router has.
LOOKED_AT = 40
# KB of memory: what Snort needs without any rules, for each rule, and what has to stay
# free beside the long list. Measured with 729, 9,984 and 20,772 rules.
SNORT, A_RULE, SPARE = 81920, 9, 204800
ATTACKS = "https://www.snort.org/downloads/community/snort3-community-rules.tar.gz"


def intrusion(c: Ctx) -> list[File]:
    """Snort with the free rules, with a configuration of our own: the
    package's knows neither the networks nor what is to happen."""
    i, at = c.site.intrusion, f"/etc/{NS}/intrusion"
    nets = [str(n.address.network) for n in c.site.networks] + ([str(c.site.vpn.address.network)] if c.site.vpn else [])
    inside = ", ".join(f'"{x}"' for x in [*(f"br-lan.{n.vlan}" for n in c.site.networks), *([c.site.vpn.name] if c.site.vpn else [])])
    conf = (f"# {MANAGED}\nMODE={i.mode}\nIGNORE=\"{' '.join(map(str, sorted(set(i.ignore))))}\"\nURL={ATTACKS}\nWAYS='{_out(c)}'\n"
            f"FIRST={LOOKED_AT}\nROOM={SNORT}\nEACH={A_RULE}\nSPARE={SPARE}\nLEAST=1000\nOWN={1 if i.key else ''}\nBETWEEN='{f'{{ {inside} }}' if i.between else ''}'\nHOME4=\"{' '.join(nets)}\"\nDEVICES=\"{' '.join(f'br-lan.{n.vlan}' for n in c.site.networks)}\"\n")
    return [File(at, conf, ["intrusion"]), File(f"{at}.sh", _static(f"{NS}-intrusion"), ["intrusion"], "0755"),
            File(f"{at}.lua", _static(f"{NS}-intrusion.lua"), ["intrusion"]), File(f"{at}.caps", _static(f"{NS}-intrusion.caps"), ["intrusion"]),
            File(f"/etc/init.d/{NS}-intrusion", _static(f"{NS}-intrusion.init"), ["intrusion"], "0755")]


def forward_pre_nft(c: Ctx) -> str:
    log = f'ether saddr @ha_blocked oifname {_out(c)} limit rate 1/second log prefix "lcc ha blocked: "\n' if c.site.firewall.log else ""
    return (
        f"# {MANAGED}\n"
        '# Before "established, related → accept", so a block also ends\n'
        "# connections that are already running.\n"
        f'{log}ether saddr @ha_blocked oifname {_out(c)} counter reject comment '
        f'"{NS}: blocked by Home Assistant"\n'
    )


# Some bits of a connection's mark say whose limit it falls under.
LIMITED, REST = 0x7f000000, 0x80ffffff
BURST = 65536                              # bytes: the router puts packets together, up to this size


def _slowed(site: Site) -> list[tuple[Limit, list[str]]]:
    """Every limit for the speed, with the addresses it is about."""
    return [(x, sorted(macs)) for x in site.limits if x.speed and (macs := {m for cl in site.people(x.who) for m in cl.all_macs})]


def _speed_rules(site: Site) -> list[str]:
    """What a client sends says whose it is, and marks its connection; what
    comes back is known by that. No names here: this runs through a shell."""
    slowed = _slowed(site)
    if not slowed:
        return []
    rule = "add rule inet lcc forward"
    every = ", ".join(m for _, macs in slowed for m in macs)
    out = [f"{rule} oifname $wan ether saddr != {{ {every} }} ct mark & {LIMITED:#x} != 0 ct mark set ct mark & {REST:#x}"]
    for i, (x, macs) in enumerate(slowed, 1):
        mine = f"ct mark & {LIMITED:#x} == {i << 24:#x}"
        out.append(f"{rule} oifname $wan ether saddr {{ {', '.join(macs)} }} ct mark set ct mark & {REST:#x} | {i << 24:#x}")
        out += [f"{rule} {way} $wan {mine} limit rate over {kbit * 125} bytes/second burst {BURST} bytes drop"
                for way, kbit in (("oifname", x.up_kbit), ("iifname", x.down_kbit)) if kbit]
    return out


WAY_CHAINS = (("ways", "filter hook prerouting priority -150"), ("ask", "route hook output priority -150"), ("turn", "nat hook output priority -100"),
              ("hide", "nat hook postrouting priority 100"), ("leaves", "filter hook postrouting priority 0"))


# And some more of it who goes first: CAKE takes the class from here (its
# numbers for diffserv4: 1 last, 2 everyday, 3 video, 4 first).
CLASS, FIRST, LAST = 0x7000, 0x4000, 0x1000
# Remote UDP ports of calls and meetings: STUN and TURN, which most of them go
# through (Teams, WhatsApp, FaceTime, Signal), Meet, Zoom, Webex, SIP, and calls
# over the Wi-Fi of a mobile provider (4500).
CALLS = "3478-3481, 4500, 5004, 5060-5061, 8801-8810, 9000, 16384-16403, 19302-19309"


def _ranks(site: Site) -> list[str]:
    """Written into the connection by what the client sends, so that what
    comes back is known by it as well (lcc.qos)."""
    if not site.ranked:
        return []
    out, p = [], site.priority
    to = lambda what, n: f"add rule inet lcc forward oifname $wan {what} ct mark set ct mark & {0xffffffff ^ CLASS:#x} | {n:#x}"   # noqa: E731
    for whom, n in ((p.last, LAST), (p.first, FIRST)):
        out += [to(f'iifname "br-lan.{site.network(w).vlan}"', n) for w in whom if not w.startswith(("@", APP))]
        if macs := sorted({m for w in whom if w.startswith("@") for cl in site.people(w) for m in cl.all_macs}):
            out.append(to(f"ether saddr {{ {', '.join(macs)} }}", n))
    # An app before whoever uses it. An address stays in its set as long as it is used.
    for rank in sorted(k for k, apps in _go(site)[1].get("sets", {}).items() if apps)[::-1]:
        for ip, v in (("ip", 4), ("ip6", 6)):
            out += [f"add rule inet lcc forward ct state new {ip} daddr @app_{rank}_{v} update @app_{rank}_{v} {{ {ip} daddr }}",
                    to(f"{ip} daddr @app_{rank}_{v}", {"first": FIRST, "last": LAST}[rank])]
    if p.calls:
        out.append(to(f"udp dport {{ {CALLS} }}", FIRST))
    # Who was in one of the lists and is not any more: its open connections, too.
    out.insert(0, to(f"ct mark & {CLASS:#x} != 0", 0))
    return out + [f"add rule inet lcc rank oifname $wan ct mark & {CLASS:#x} == {n:#x} meta mark set meta mark | {n:#x}" for n in (FIRST, LAST)]


WELCOME = 2080                             # where the page for guests is; lcc-welcome.uc and its start script know it too


def _greet(site: Site) -> list[str]:
    """Networks with a welcome page: whoever has not passed it and is nobody
    we know gets the page for every other, and nothing else from beyond the
    router. A connection that is in the fast path outlives its time there
    until it is quiet for a moment."""
    out = []
    for n in site.networks:
        if n.welcome:
            who = f'iifname "br-lan.{n.vlan}" ether saddr != @in_{n.vlan} ether saddr != @known'
            out += [f"add rule inet lcc greet {who} ip daddr != {n.router_ip} tcp dport 80 redirect to :{WELCOME}",
                    f"add rule inet lcc forward {who} meta l4proto tcp reject with tcp reset", f"add rule inet lcc forward {who} reject"]
    return out


def welcome_json(site: Site) -> str:
    return json.dumps({str(n.vlan): {"title": n.welcome.title or site.title or site.name, "text": n.welcome.text or "", "vouchers": n.welcome.vouchers,
                                     "hours": n.welcome.hours, "address": n.router_ip, "color": n.color or "#1b1d1f"}
                       for n in site.networks if n.welcome}, indent=1, ensure_ascii=False) + "\n"


def _span(a: int, b: int) -> str:
    return f"{a}-{b}" if a < b else f"{a}"


SPLIT = """split)
	nft list chain inet lcc split >/dev/null 2>&1 || build
	printf 'flush chain inet lcc split\\nadd rule inet lcc split %s\\n' "$split" | nft -f -
	exit ;;
"""


def _asked_anew(site: Site) -> str:
    """The sets for names are empty after fw4 has started anew, and dnsmasq only
    fills them from answers it fetches: what it remembers has to go. Beside
    fw4, which waits for us and holds its lock."""
    if not (sets := [s for s in _named(site) if s.endswith("4")] or _named(site)):
        return ""
    names = sorted({n for r in site.firewall.rules for n in r.names})
    return f"""[ -z "$what" ] && for s in {' '.join(sets)}; do
	nft list set inet fw4 $s 2>/dev/null | grep -q elements && continue
	( killall -HUP dnsmasq; sleep 1; for n in {' '.join(names)}; do nslookup $n 127.0.0.1; done ) </dev/null >/dev/null 2>&1 1000>&- &
	break
done
"""


def cut_sh(c: Ctx) -> str:
    """Who is kept out, in a table next to fw4's: `lcc.people` calls it, and
    so does every start of the firewall. An address added on the spot stays
    until the site says otherwise (`reset`)."""
    site = c.site
    fill = lambda name, macs: f"add element inet lcc {name} {{ {', '.join(macs)} }}" if macs else ""   # noqa: E731
    waiting = [n for n in site.networks if n.new_devices == "wait"]
    say = lambda why: f'limit rate 1/second log prefix "lcc {why}: "'   # noqa: E731
    told = lambda chain, whom, why: f"add rule inet lcc {chain} {whom} {say(why)}\n" if site.firewall.log else ""   # noqa: E731
    gates = []
    for n in waiting:
        # Its address, and then nothing until somebody lets it in.
        dev = f'iifname "br-lan.{n.vlan}" ether saddr != @known'
        gates += [*([f'add rule inet lcc forward {dev} {say("waiting")}'] if c.site.firewall.log else []),
                  f"add rule inet lcc input {dev} udp dport != {{ 67, 547 }} drop",
                  f"add rule inet lcc input {dev} meta l4proto tcp drop", f"add rule inet lcc forward {dev} drop"]
    timed = any(x.minutes for x in site.limits)
    spent = f"{told('forward', 'oifname $wan ether saddr @spent', 'time used up')}add rule inet lcc forward oifname $wan ether saddr @spent reject" if timed else ""
    ways = _ways_nft(c)
    # Whoever changes over loses what is open: it would go on the old way, or nowhere.
    chains = [f"add chain inet lcc {n} {{ type {what}; }}" + chr(10) + f"flush chain inet lcc {n}" for n, what in WAY_CHAINS] if ways else []
    greet = _greet(site)
    guests = [n.vlan for n in site.networks if n.welcome]
    if greet:
        chains = [*chains, "add chain inet lcc greet { type nat hook prerouting priority -105; }", "flush chain inet lcc greet"]
    ranks = _ranks(site)
    if ranks:
        chains = [*chains, "add chain inet lcc rank { type filter hook postrouting priority 10; }", "flush chain inet lcc rank"]
    two, share = _lines_nft(c), c.dev.wan2.share if c.dev.wan2 else None
    if two:
        chains = [*chains, *(x for n, what in LINE_CHAINS for x in (f"add chain inet lcc {n} {what}".strip(), f"flush chain inet lcc {n}"))]
    sign = hashlib.sha256("\n".join(ways + greet).encode()).hexdigest()[:12] if ways or greet else ""
    sets = "".join(f"add set inet lcc in_{v} {{ type ether_addr; flags timeout; }}\n" for v in guests)
    sets += "".join(f"add set inet lcc app_{rank}_{v} {{ type ipv{v}_addr; flags timeout; timeout {KEPT}s; size {MOST}; }}\n"
                    for rank, apps in _go(site)[1].get("sets", {}).items() if apps for v in (4, 6))
    gone = [*([] if ways else [n for n, _ in WAY_CHAINS]), *([] if greet else ["greet"]), *([] if ranks else ["rank"]),
            *([] if two else [n for n, _ in LINE_CHAINS])]
    lines = "\n".join(x for x in [spent, *chains, *ways, *two, *_speed_rules(site), *ranks, *gates, *greet, fill("banned", [b.mac for b in site.banned]),
                                  fill("known", [m for cl in site.clients for m in cl.all_macs])] if x)
    lines, who = _cut_sets(site, lines)
    sets += "".join(f"add set inet lcc {n} {{ type ether_addr; }}\nadd element inet lcc {n} {{ {', '.join(macs)} }}\n" for n, macs in who.items())
    after = """	for x in $(nft list table inet lcc 2>/dev/null | sed -n 's/^[[:space:]]*set \\(mac_[0-9a-f]*\\) {.*/\\1/p'); do
		case " %s " in *" $x "*) ;; *) nft delete set inet lcc "$x" 2>/dev/null ;; esac
	done
	ucode /etc/lcc/moves.uc sets
""" % " ".join(who) if site.movers else ""
    door = """	welcome) nft delete element inet lcc "in_$vlan" "{ $m }" 2>/dev/null
	       nft add element inet lcc "in_$vlan" "{ $m timeout ${secs}s }" ;;
	unwelcome) nft delete element inet lcc "in_$vlan" "{ $m }" 2>/dev/null ;;
"""
    more = """	spent) nft delete element inet lcc spent "{ $m }" 2>/dev/null
	       nft add element inet lcc spent "{ $m timeout ${secs}s }" ;;
	more)  nft delete element inet lcc spent "{ $m }" 2>/dev/null ;;
"""
    # lcc-lines says which lines there are just now. Before it does, the first.
    # With a seed of its own, or each start of the firewall would deal anew.
    split = f"""case "$(cat /var/run/lcc-lines.way 2>/dev/null)" in
both) split='jhash ip saddr . ip daddr mod 100 seed 0x6c6363 vmap {{ {_span(0, 99 - share)} : goto first, {_span(100 - share, 99)} : goto second }}' ;;
wan2) split='goto second' ;;
*)    split='goto first' ;;
esac
""" if share else ""
    return f"""#!/bin/sh
# {MANAGED}
wan='{_out(c)}'
{split}build() {{
	nft -f - <<EOF
add table inet lcc
add set inet lcc banned {{ type ether_addr; }}
add set inet lcc known {{ type ether_addr; }}
add set inet lcc paused {{ type ether_addr; flags timeout; }}
{"add set inet lcc spent { type ether_addr; flags timeout; }" + chr(10) if timed else ""}{sets}add chain inet lcc input {{ type filter hook input priority -5; }}
add chain inet lcc forward {{ type filter hook forward priority -5; }}
$1
flush chain inet lcc input
flush chain inet lcc forward
add rule inet lcc input ether saddr @banned drop
{told("forward", "ether saddr @banned", "banned")}add rule inet lcc forward ether saddr @banned drop
{told("forward", 'oifname $wan ether saddr @paused', "paused")}add rule inet lcc forward oifname $wan ether saddr @paused reject
{lines}
EOF
}}
what="${{1:-}}"
[ $# -gt 0 ] && shift
case "$what" in
reset)
	build "flush set inet lcc banned
flush set inet lcc known"
	{"for x in " + " ".join(gone) + "; do nft delete chain inet lcc $x 2>/dev/null; done" + chr(10) + chr(9) if gone else ""}{after.lstrip() + chr(9) if after else ""}if [ "$(cat /var/run/lcc-ways 2>/dev/null)" != "{sign}" ]; then
		echo "{sign}" > /var/run/lcc-ways
		fw4 -q reload
		echo f > /proc/net/nf_conntrack
	fi
	exit ;;
{SPLIT if share else ""}pause{"|spent" if timed else ""}) secs="$1"; shift ;;
{"welcome) vlan=$1 secs=$2; shift 2 ;;" + chr(10) + "unwelcome) vlan=$1; shift ;;" + chr(10) if guests else ""}esac
nft list table inet lcc >/dev/null 2>&1 && [ -n "$what" ] || build
{'[ -n "$what" ] || ucode /etc/lcc/moves.uc sets' + chr(10) if after else ""}for m in "$@"; do
	case "$what" in
	ban)   nft add element inet lcc banned "{{ $m }}" ;;
	allow) nft add element inet lcc known "{{ $m }}" ;;
	pause) nft delete element inet lcc paused "{{ $m }}" 2>/dev/null
	       nft add element inet lcc paused "{{ $m timeout ${{secs}}s }}" ;;
	free)  nft delete element inet lcc banned "{{ $m }}" 2>/dev/null
	       nft delete element inet lcc paused "{{ $m }}" 2>/dev/null ;;
{more if timed else ""}{door if guests else ""}	esac
done
# A connection handed to the fast path never comes by here again; reloading
# the firewall brings it back.
case "$what" in ban|pause{"|spent" if timed else ""}{"|unwelcome" if guests else ""}) fw4 -q reload ;; esac
{_asked_anew(site)}{'[ -z "$what" ] && /etc/lcc/sets.sh fill 1000>&-' + chr(10) if site.firewall.used else ""}exit 0
"""


def banip(c: Ctx) -> list[dict]:
    t, wan = c.site.threat_blocking, c.dev.wan
    opts = {"ban_enabled": 1 if t.enabled else 0, "ban_debug": 0, "ban_autodetect": 0,
            "ban_feed": t.feeds + (["country"] if t.countries else [])}
    if t.countries:
        opts["ban_country"] = t.countries
    six = [f"{n}6" for n, w in c.dev.lines.items() if w.ipv6]
    # Who tried to log in, and not who only opened a connection: a look whether the
    # port answers is no attack. One line for each connection, or it counts double.
    opts |= {"ban_logterm": ["Exit before auth from .*(user ", "Login attempt for nonexistent user from", "luci: failed login"],
             "ban_logcount": 3, "ban_nftexpiry": "24h",
             "ban_fetchcmd": "uclient-fetch", "ban_protov4": 1, "ban_ifv4": list(c.dev.lines),
             "ban_protov6": 1 if six else 0, "ban_ifv6": six,
             "ban_dev": [*c.dev.ways, *(e.name for _, e in ways_out(c.site))], "ban_loginbound": 1 if c.site.firewall.log else 0, "ban_logoutbound": 1 if c.site.firewall.log else 0}
    return [{"type": "banip", "name": "global", "options": opts}]


def sqm(c: Ctx) -> list[dict]:
    return [{"type": "queue", "name": n, "options": {
        "enabled": 1 if q.enabled else 0, "interface": wan.device(n),
        "download": q.download_kbit, "upload": q.upload_kbit, "qdisc": q.qdisc,
        "script": f"{NS}.qos" if c.site.ranked and q.qdisc == "cake" else q.script, "qdisc_advanced": 0, "linklayer": q.linklayer,
        "overhead": q.overhead}} for n, wan in c.dev.lines.items() if (q := wan.sqm)]


def lines(c: Ctx) -> str:
    """For lcc-lines: whom it asks, the lines in their order, and whether both are used."""
    return f"# {MANAGED}\n" + "".join(f"probe {a}\n" for a in c.site.alerts.probe) + "".join(f"line {n}\n" for n in c.dev.lines) + (
        f"share {c.dev.wan2.share}\n" if c.dev.wan2.share else "")


def asks(c: Ctx) -> str:
    """For lcc-asks: whom a ping goes to, and where the helpers for encrypted DNS listen."""
    return f"# {MANAGED}\n" + "".join(f"probe {a}\n" for a in c.site.alerts.probe) + "".join(f"port {DOH + i}\n" for i in range(1, len(c.site.dns.https) + 1))


def avahi(c: Ctx) -> str:
    ifaces = ",".join(f"br-lan.{c.site.network(n).vlan}" for n in c.site.mdns_reflector)
    nets = ", ".join(c.site.mdns_reflector)
    return f"""# {MANAGED}
# Mirrors mDNS between {nets}.
[server]
use-ipv4=yes
use-ipv6=no
allow-interfaces={ifaces}
check-response-ttl=no
use-iff-running=no

[publish]
disable-publishing=yes

[reflector]
enable-reflector=yes
reflect-ipv=no

[rlimits]
rlimit-core=0
rlimit-data=4194304
rlimit-fsize=0
rlimit-nofile=30
rlimit-stack=4194304
rlimit-nproc=3
"""


# --- Home Assistant ------------------------------------------------------------

def bridge_json(c: Ctx) -> str:
    site, ha = c.site, c.site.integrations.homeassistant
    counters = []
    if c.dev.is_gateway:
        for ct in ha.counters:
            r = site.rule(ct.rule)
            counters.append({
                "topic": ct.topic, "chain": f"forward_{r.options['src']}",
                "comment": f"!fw4: {r.options['name']}",
                "log_prefix": str(r.options["log"]).rstrip(": ")})
    return _json({
        "prefix": ha.topic_prefix,
        "host": c.dev.name,
        "ssid_net": {w.ssid: w.network for w in (site.wifi.wlans if site.wifi else [])},
        "networks": [f"{n.address.network} {n.name}" for n in site.networks],
        "counter_interval": ha.counter_interval,
        "counters": counters,
        "gateway": c.dev.is_gateway,
        "blocking": c.dev.is_gateway and ha.blocking,
        "report_unknown": ha.report_unknown,
        "toggles": _toggles(site),
    })


def clients_json(site: Site) -> str:
    return _json({m: {"name": cl.name, "net": cl.network} for cl in site.clients for m in cl.all_macs})


def _toggles(site: Site) -> list[dict]:
    out: dict[str, list[str]] = {}
    for w in site.wifi.wlans if site.wifi else []:
        if w.toggle:
            out.setdefault(w.toggle, []).extend(f"wifi_{w.id}_{b}" for b in w.bands)
    return [{"name": k, "sections": v} for k, v in out.items()]


def mqtt_options(c: Ctx) -> str:
    ha = c.site.integrations.homeassistant
    broker = ha.mqtt_tls or c.dev.mqtt_broker or c.site.client_ip(ha.client)
    tls = "--cafile /etc/ssl/certs/ca-certificates.crt\n" if ha.mqtt_tls else ""
    return f"-h {broker}\n-p {ha.mqtt_port}\n-u {ha.mqtt_user}\n-P {ha.mqtt_password}\n{tls}"


def acl_json(c: Ctx) -> str:
    """Nothing that answers with a password: `network.wireless status` and
    `luci-rpc getWirelessDevices` have the ones of the Wi-Fis in them, and the
    settings `network` and `wireless` those and the keys of the VPN."""
    ha = c.site.integrations.homeassistant
    return _json({ha.rpcd_user: {
        "description": "Home Assistant (ha-openwrt): nur lesen",
        "read": {
            "ubus": {
                "system": ["info", "board"],
                "network.interface": ["dump", "status"],
                "network.device": ["status"],
                "iwinfo": ["devices", "info", "assoclist"],
                "dhcp": ["ipv4leases", "ipv6leases"],
                "hostapd.*": ["get_clients", "get_status"],
                "luci-rpc": ["getHostHints", "getDHCPLeases", "getNetworkDevices",
                             "getBoardJSON"],
                "service": ["list"],
                "rc": ["list"],
                "uci": ["get"],
            },
            "uci": ["dhcp", "system"],
        },
    }})


def rpcd(c: Ctx) -> list[dict]:
    ha = c.site.integrations.homeassistant
    return [
        {"type": "rpcd", "options": {"socket": "/var/run/ubus/ubus.sock", "timeout": 30}},
        {"type": "login", "options": {"username": "root", "password": "$p$root",
                                      "read": ["*"], "write": ["*"]}},
        {"type": "login", "options": {"username": ha.rpcd_user,
                                      "password": ha.rpcd_password_hash,
                                      "read": [ha.rpcd_user]}},
    ]


SERVICES = {f"/etc/init.d/{NS}-bridge": f"/etc/rc.d/S99{NS}-bridge", f"/etc/init.d/{NS}-credentials": f"/etc/rc.d/S18{NS}-credentials",
            f"/etc/init.d/{NS}-moves": f"/etc/rc.d/S18{NS}-moves", f"/etc/init.d/{NS}-hours": f"/etc/rc.d/S18{NS}-hours", f"/etc/init.d/{NS}-lines": f"/etc/rc.d/S21{NS}-lines",
            f"/etc/init.d/{NS}-dial": f"/etc/rc.d/S22{NS}-dial", f"/etc/init.d/{NS}-ports": f"/etc/rc.d/S97{NS}-ports",
            f"/etc/init.d/{NS}-welcome": f"/etc/rc.d/S95{NS}-welcome", f"/etc/init.d/{NS}-stand": f"/etc/rc.d/S98{NS}-stand",
            f"/etc/init.d/{NS}-intrusion": f"/etc/rc.d/S96{NS}-intrusion", f"/etc/init.d/{NS}-lists": f"/etc/rc.d/S97{NS}-lists", f"/etc/init.d/{NS}-asks": f"/etc/rc.d/S98{NS}-asks",
            f"/etc/init.d/{NS}-names": f"/etc/rc.d/S18{NS}-names", f"/etc/init.d/{NS}-apps": f"/etc/rc.d/S18{NS}-apps"}


def sysupgrade_conf(files: list[File]) -> str:
    """What a firmware upgrade and `sysupgrade -b` keep: the controller's own
    files (/etc/config is kept anyway)."""
    own = (f"/etc/{NS}/", f"/usr/share/{NS}/")
    keep = set(own)
    keep |= {f.dest for f in files
             if not f.dest.startswith("/etc/config/") and not f.dest.startswith(own)}
    # A new firmware starts only its own services: ours keep their links.
    keep |= {link for dest, link in SERVICES.items() if dest in keep}
    return f"## {MANAGED}\n" + "".join(f"{p}\n" for p in sorted(keep))


# --- anything else OpenWrt can do -------------------------------------------------

def lay_over(sections: list[dict], extra: list) -> list[dict]:
    """The site's own sections over the rendered ones. One without a name
    means the first of its type, and is added if there is none."""
    out = [dict(s, options=dict(s.get("options") or {})) for s in sections]
    for e in extra:
        same = [s for s in out if s["type"] == e.type and (e.name is None or s.get("name") == e.name)]
        hit = same[0 if e.name else e.index] if len(same) > (0 if e.name else e.index) else None
        if hit is None:
            if any(e.name and s.get("name") == e.name for s in out):
                raise ValueError(f"extra: there is already a section {e.name!r} of another type")
            hit = {"type": e.type, "name": e.name, "options": {}}
            out.append(hit)
        hit["options"] |= e.options
    return out


def uci_batch(config: str, extra: list) -> str:
    """Options of a configuration the controller does not write: changed one by
    one on the device (`uci_set` in lcc-reload), so everything else in it stays."""
    text = lambda v: [str(x) for x in v] if isinstance(v, list) else None if v is None else str(v)   # noqa: E731
    return json.dumps([{"type": e.type, "name": e.name, "index": e.index, "options": {k: text(v) for k, v in e.options.items()}}
                       for e in extra], indent=1) + "\n"


# What a feature brought along and nobody else asked for stops with it.
def _sqm(site: Site) -> bool:
    return any(w.sqm for d in site.devices for w in d.lines.values())


def _share(site: Site) -> bool:
    return any(d.wan2 and d.wan2.share for d in site.devices)


def _dials(site: Site) -> bool:
    return any(w.proto == "pppoe" for d in site.devices for w in d.lines.values())


FEATURE_SERVICES = {"adblock-fast": lambda s: s.ad_blocking.enabled, "sqm": _sqm, "avahi-daemon": lambda s: bool(s.mdns_reflector), "nlbwmon": lambda s: s.counts, "https-dns-proxy": lambda s: bool(s.dns.https), "radiusd": lambda s: s.own_radius, "ddns": lambda s: bool(s.ddns)}


def own_list(c: Ctx, files: list[File]) -> str:
    """What `lcc-reload own` goes by: files of the site's own (one that is
    gone from here goes from the device) and services that run or do not."""
    mine = {x.path for x in c.dev.files} | {f"/etc/{NS}/credentials.sh", f"/etc/{NS}/credentials.uc", f"/etc/init.d/{NS}-credentials",
                                            f"/etc/{NS}/movers", f"/etc/{NS}/moves.uc", f"/etc/init.d/{NS}-moves",
                                            f"/etc/{NS}/radius/radiusd.conf", "/etc/default/radiusd",
                                            f"/etc/{NS}/hours", f"/etc/{NS}/hours.uc", f"/etc/init.d/{NS}-hours", f"/etc/hotplug.d/ntp/90-{NS}-clock",
                                            f"/etc/{NS}/lines", f"/etc/{NS}/lines.sh", f"/etc/init.d/{NS}-lines",
                                            f"/etc/{NS}/dial", f"/etc/{NS}/dial.sh", f"/etc/init.d/{NS}-dial",
                                            f"/etc/{NS}/ports.json", f"/etc/{NS}/ports.uc", f"/etc/init.d/{NS}-ports",
                                            f"/etc/{NS}/welcome.json", f"/etc/{NS}/welcome.uc", f"/etc/init.d/{NS}-welcome",
                                            f"/usr/lib/sqm/{NS}.qos", *(f"/etc/{NS}/intrusion{x}" for x in ("", ".sh", ".lua", ".caps")), f"/etc/init.d/{NS}-intrusion",
                                            f"/etc/{NS}/lists.sh", f"/etc/init.d/{NS}-lists", f"/etc/{NS}/asks", f"/etc/{NS}/asks.sh", f"/etc/init.d/{NS}-asks", f"/etc/{NS}/names.sh", f"/etc/init.d/{NS}-names",
                                            f"/etc/{NS}/guard.nft", ALONE, ALONE_ARP, f"/etc/{NS}/decoy.nft", f"/etc/{NS}/names.nft", f"/etc/{NS}/sets", f"/etc/{NS}/sets.sh", f"/etc/{NS}/apps", f"/etc/{NS}/apps.sh", f"/etc/init.d/{NS}-apps", COUNTS, f"/etc/{NS}/stand.sh", f"/etc/init.d/{NS}-stand", f"/etc/hotplug.d/iface/90-{NS}-here"}
    out = [f"file {f.dest}" for f in files if f.dest in mine or f.dest.startswith((f"/etc/{NS}/uci.d/", f"/etc/{NS}/spare/"))]
    pk = c.site.packages.get(c.dev.role)
    theirs = tuple(p.partition("-")[0] for p in (pk.install if pk else []))      # what the site has for itself stays
    off = {n for n, on in FEATURE_SERVICES.items() if c.dev.is_gateway and not on(c.site) and n.partition("-")[0] not in theirs}
    # What is there for the day it takes over, and until then does nothing.
    others = {*FEATURE_SERVICES, "dnsmasq", "odhcpd", "banip"}
    if c.site.intrusion.mode != "off":
        off |= {"snort"}                    # the package's own start script; ours is another
    services = {n: False for n in (off | others if c.dev.stands_in else off)} | ({n: True for n in others - off} if c.standing else {}) | c.dev.services
    return "".join(f"{x}\n" for x in [*sorted(out), *(f"service {n} {'on' if v else 'off'}" for n, v in sorted(services.items()))])


def _own_reload(path: str) -> list[str]:
    return ["firewall"] if path.startswith("/etc/nftables.d/") else ["service:cron"] if path.startswith("/etc/crontabs/") else \
        ["sysctl"] if path.startswith("/etc/sysctl.d/") else []


FULL_WPAD = {"wpad", "wpad-mbedtls", "wpad-openssl", "wpad-wolfssl", "hostapd", "hostapd-mbedtls", "hostapd-openssl", "hostapd-wolfssl"}
RADIUS = ["freeradius3", *(f"freeradius3-mod-{m}" for m in (
    "eap", "eap-tls", "eap-peap", "eap-ttls", "eap-mschapv2", "mschap", "pap", "files", "expiration"))]


def _whole_hostapd(install: list[str], remove: list[str]) -> tuple[list[str], list[str]]:
    """The small one every image has knows neither 802.1X nor VLANs, nor a mesh."""
    if FULL_WPAD & set(install):
        return install, remove
    small = ("wpad-basic", "wpad-basic-mbedtls", "wpad-basic-openssl", "wpad-basic-wolfssl", "wpad-mini")
    return [*install, "wpad-mbedtls"], [*remove, *(p for p in small if p not in remove)]


def packages_of(site: Site, device: str) -> tuple[list[str], list[str]]:
    """The same for one device. The one that takes over has the router's as well."""
    dev = site.device(device)
    install, remove = packages(site, dev.role)
    if any(p.beside for p in dev.ports.values()):
        install = [*install, *(p for p in ["kmod-bonding"] if p not in install)]
    if dev.doors:
        install, remove = _whole_hostapd(install, remove)
        install = [*install, *(p for p in ["hostapd-utils"] if p not in install)]
    if dev.stands_in or site.spare and dev.is_gateway:
        install = [*install, *(p for p in ["iputils-arping"] if p not in install)]
    if not dev.stands_in:
        return install, remove
    more, less = packages(site.stood_in(), "gateway")
    install += [p for p in more if p not in install]
    install += [p for p, others in (("dnsmasq", ("dnsmasq-full", "dnsmasq-dhcpv6")), ("odhcpd-ipv6only", ("odhcpd",)))
                if p not in install and p not in less and not set(others) & set(install)]
    return install, [p for p in dict.fromkeys([*remove, *less]) if p not in install]


def packages(site: Site, role: str) -> tuple[list[str], list[str]]:
    """What to install and remove: the site's lists, and what its features need."""
    pk = site.packages.get(role)
    install, remove = list(pk.install) if pk else [], list(pk.remove) if pk else []
    needs = {"gateway": [("ppp-mod-pppoe", _dials(site)),
                         ("conntrack", _share(site)),
                         ("ucode-mod-socket", bool(site.detection.ports)),
                         ("wireguard-tools", bool(site.vpn or site.links or ways_out(site))),
                         ("adblock-fast", site.ad_blocking.enabled),
                         ("banip", site.threat_blocking.enabled),
                         ("sqm-scripts", _sqm(site)),
                         *((p, site.intrusion.mode != "off") for p in ("snort3", "procd-ujail")),
                         ("kmod-sched-ctinfo", site.ranked),
                         ("avahi-nodbus-daemon", bool(site.mdns_reflector) and not any(p.startswith("avahi") for p in install)),
                         ("etherwake", site.wake_on_lan),
                         ("nlbwmon", site.counts),
                         ("https-dns-proxy", bool(site.dns.https)),
                         *((p, any(n.welcome for n in site.networks)) for p in ("uhttpd", "uhttpd-mod-ucode")),
                         ("ddns-scripts", bool(site.ddns)),
                         ("ddns-scripts-services", any(x.service in ddns_scripts.OTHERS for x in site.ddns)),
                         *((f"ddns-scripts-{p}", any(x.service == n for x in site.ddns)) for n, (p, _) in ddns_scripts.OWN.items()),
                         *((p, site.own_radius) for p in RADIUS)],
             # Who is at which port: the switch chip knows, the kernel's own list does not.
             "switch": [("ucode-mod-rtnl", True)]}
    wlans = site.wifi.wlans if site.wifi and role != "switch" else []
    full = any(w.enterprise or w.assign_network for w in wlans) or role != "switch" and bool(site.wifi and site.wifi.mesh)
    both = [("kmod-nft-bridge", any(n.split for n in site.networks) or site.firewall.only_our_dhcp or site.detection != type(site.detection)()), ("hostapd-utils", any(w.enterprise or w.ppsk for w in wlans))]
    for name, wanted in [*needs.get(role, []), *both]:
        if wanted and name not in install:
            install.append(name)
    if full:
        install, remove = _whole_hostapd(install, remove)
    if role == "gateway" and (_named(site) or _go(site)[0]) and "dnsmasq-full" not in install:      # the small one knows no sets
        install, remove = [*install, "dnsmasq-full"], [*remove, *(p for p in ("dnsmasq", "dnsmasq-dhcpv6") if p not in remove)]
    if site.integrations.homeassistant and site.integrations.homeassistant.mqtt_tls and "mosquitto-client-nossl" in install:
        install = [*dict.fromkeys("mosquitto-client-ssl" if p == "mosquitto-client-nossl" else p for p in install), "ca-bundle"]
        remove = [*remove, "mosquitto-client-nossl"]
    # The check brings ip-tiny along, and only one of the two fits.
    if "ip-full" in install and "ip-tiny" not in remove:
        remove.append("ip-tiny")
    return install, [p for p in remove if p not in install]


# --- all files of a device -----------------------------------------------------

ORDER = ["own", "sysctl", "system", "dropbear", "network", "credentials", "radius", "wireless", "ports", "hours", "apps", "moves", "dhcp", "firewall", "cut", "lines", "dial", "welcome",
         "adblock-fast", "rpcd", "avahi", "banip", "sqm", "bridge", "intrusion", "lists", "asks", "names", "stand"]      # what lcc-reload restarts, one after the other


def _words(files: list[File]) -> str:
    """What to restart for all of them."""
    all_ = {w for f in files for w in f.reload}
    return " ".join([*(w for w in ORDER if w in all_), *sorted(all_ - set(ORDER))]) + "\n"


def stand_in(site: Site, device: str, facts: dict | None, as_ap: list[File]) -> list[File]:
    """What an access point has with it to take the router's place (lcc-stand)."""
    as_router = _files(site.stood_in(), device, facts, standing=True)
    there, at = {f.dest for f in as_ap}, f"/etc/{NS}/spare"
    out = [File(f"{at}/files{f.dest}", f.content, [], f.mode, f.secret) for f in as_router if f.dest.startswith("/etc/")]
    # Programs outside /etc do nothing by being there.
    out += [File(f.dest, f.content, [], f.mode, f.secret) for f in as_router if not f.dest.startswith("/etc/") and f.dest not in there]
    out += [File(f"{at}/take", _words(as_router), []), File(f"{at}/back", _words(as_ap), []), File(f"{at}/reload", _static(f"{NS}-reload"), []),
            File(f"{at}/line", site.device(device).stands_in.port + "\n", []),
            File(f"/etc/{NS}/stand.sh", _static(f"{NS}-stand"), ["stand"], "0755"), File(f"/etc/init.d/{NS}-stand", _static(f"{NS}-stand.init"), ["stand"], "0755")]
    # What it is made of stays while it is the router, or it would clear itself away.
    mine = "".join(f"file {f.dest}\n" for f in out if f.dest.startswith("/etc/"))
    return [replace(f, content=f.content + mine) if f.dest == f"{at}/files/etc/{NS}/own" else f for f in out]


def render(site: Site, device: str, facts: dict | None = None) -> list[File]:
    files = _files(site, device, facts)
    if site.device(device).stands_in:
        c = Ctx(site, site.device(device))
        files = [f for f in files if f.dest not in (f"/etc/{NS}/own", "/etc/sysupgrade.conf")]
        files += stand_in(site, device, facts, files)
        files.append(File(f"/etc/{NS}/own", own_list(c, files), ["own"]))
        files.append(File("/etc/sysupgrade.conf", sysupgrade_conf(files), []))
    return files


def _files(site: Site, device: str, facts: dict | None = None, standing: bool = False) -> list[File]:
    c = Ctx(site, site.device(device), (facts or {}).get("uci") or {}, standing)
    gw = c.dev.is_gateway
    # What it hears about is Wi-Fi clients, and a switch has none.
    ha = site.integrations.homeassistant is not None and not c.dev.is_switch

    left = dict(c.dev.extra)
    guard = [File(f"/etc/{NS}/guard.nft", guard_nft(c), ["firewall"])] if site.firewall.only_our_dhcp else []
    if any(n.split for n in site.networks):
        guard.append(File(ALONE, alone_nft(c), ["firewall"]))
    if gw and any(n.apart == "rules" for n in site.networks):
        guard.append(File(ALONE_ARP, alone_arp(site), ["firewall"]))

    def uci(dest, sections, reload, secret=False):
        # What the site adds may be a secret nobody marked as one: the file
        # stays out of logs and answers.
        own = left.pop(dest.rsplit("/", 1)[1], None)
        return File(dest, to_uci(lay_over(sections, own) if own else sections), reload,
                    secret=secret or bool(own))

    files = [uci("/etc/config/network", network(c), ["network"], secret=gw and bool(site.vpn or site.links or ways_out(site) or _dials(site)))]
    if gw:
        files.append(uci("/etc/config/dhcp", dhcp(c), ["dhcp"]))
        files.append(File(f"/etc/{NS}/dhcp-hosts", DHCP_HOSTS, ["dhcp"]))
    if _wlans(c):
        files.append(uci("/etc/config/wireless", wireless(c), ["wireless"], secret=True))
    files += [
        uci("/etc/config/system", system(c), ["system"]),
        uci("/etc/config/dropbear", dropbear(c), ["dropbear"]),
        # Under the dead man's switch like everything else: a key list that
        # locks the controller out rolls back.
        File("/etc/dropbear/authorized_keys",
             "".join(f"{k}\n" for k in site.access.ssh_keys), [], "0600"),
    ]
    files += guard
    if gw:
        if ha and site.integrations.homeassistant.blocking:
            files.append(File(f"/etc/{NS}/fw4-forward-pre.nft", forward_pre_nft(c), ["firewall"]))
        if site.firewall.log:
            files.append(File(f"/etc/{NS}/fw4-quiet.nft", quiet_nft(c), ["firewall"]))
        if site.detection.decoys:
            files.append(File(f"/etc/{NS}/decoy.nft", decoy_nft(c), ["firewall"]))
        if named := site.firewall.used:
            files += [File(f"/etc/{NS}/sets", f"# {MANAGED}\n" + "".join(f"{x.name}\n" for x in named), ["firewall"]),
                      File(f"/etc/{NS}/sets.sh", _static(f"{NS}-sets"), ["firewall"], "0755")]
        if folders := reads(site):
            files += [File(f"/etc/{NS}/apps", f"# {MANAGED}\n" + "".join(f"{name} {at} {' '.join(keys)}\n" for name, (at, keys) in folders.items()), ["apps"]),
                      File(f"/etc/{NS}/apps.sh", _static(f"{NS}-apps"), ["apps"], "0755"),
                      File(f"/etc/init.d/{NS}-apps", _static(f"{NS}-apps.init"), ["apps"], "0755")]
        if _named(site):
            files.append(File(f"/etc/{NS}/names.nft", names_nft(c), ["firewall"]))
        files.append(File(f"/etc/{NS}/cut.sh", cut_sh(c), ["cut"], "0755"))
        if site.movers:
            files += [File(f"/etc/{NS}/movers", movers_list(site), ["moves"]), File(f"/etc/{NS}/moves.uc", _static(f"{NS}-moves.uc"), ["moves"]),
                      File(f"/etc/init.d/{NS}-moves", _static(f"{NS}-moves.init"), ["moves"], "0755")]
        files.append(uci("/etc/config/firewall", firewall(c), ["firewall"]))
        files.append(uci("/etc/config/banip", banip(c), ["banip"]))
        if site.ad_blocking != type(site.ad_blocking)():
            files.append(uci("/etc/config/adblock-fast", adblock(c), ["adblock-fast"]))
        if site.dns.https:
            files.append(uci("/etc/config/https-dns-proxy", https_dns(c), ["service:https-dns-proxy"]))
        if site.ddns:
            files.append(uci("/etc/config/ddns", ddns(c), ["service:ddns"], True))
        if site.counts:
            files += [File(COUNTS, f"# {MANAGED}\n# As much as nlbwmon asks for. With less it misses connections.\nnet.core.rmem_max={NLBW_BUFFER}\n", ["sysctl", "service:nlbwmon"]),
                      uci("/etc/config/nlbwmon", nlbwmon(c), ["service:nlbwmon"])]
        if c.dev.wan2:
            files += [File(f"/etc/{NS}/lines", lines(c), ["lines"]), File(f"/etc/{NS}/lines.sh", _static(f"{NS}-lines"), ["lines"], "0755"),
                      File(f"/etc/init.d/{NS}-lines", _static(f"{NS}-lines.init"), ["lines"], "0755")]
        if any(n.welcome for n in site.networks):
            files += [File(f"/etc/{NS}/welcome.json", welcome_json(site), []), File(f"/etc/{NS}/welcome.uc", _static(f"{NS}-welcome.uc"), ["welcome"]),
                      File(f"/etc/init.d/{NS}-welcome", _static(f"{NS}-welcome.init"), ["welcome"], "0755")]
        if dialled(site).count("\n") > 1:
            files += [File(f"/etc/{NS}/dial", dialled(site), ["dial"]), File(f"/etc/{NS}/dial.sh", _static(f"{NS}-dial"), ["dial"], "0755"),
                      File(f"/etc/init.d/{NS}-dial", _static(f"{NS}-dial.init"), ["dial"], "0755")]
        if site.intrusion.mode != "off":
            files += intrusion(c)
        if site.threat_blocking.enabled or site.ad_blocking.enabled:
            files += [File(f"/etc/{NS}/lists.sh", _static(f"{NS}-lists"), ["lists"], "0755"),
                      File(f"/etc/init.d/{NS}-lists", _static(f"{NS}-lists.init"), ["lists"], "0755")]
        files += [File(f"/etc/{NS}/asks", asks(c), ["asks"]), File(f"/etc/{NS}/asks.sh", _static(f"{NS}-asks"), ["asks"], "0755"),
                  File(f"/etc/init.d/{NS}-asks", _static(f"{NS}-asks.init"), ["asks"], "0755")]
        if site.notes_names:
            files += [File(f"/etc/{NS}/names.sh", _static(f"{NS}-names"), ["names"], "0755"),
                      File(f"/etc/init.d/{NS}-names", _static(f"{NS}-names.init"), ["names"], "0755")]
        if _sqm(site):
            files.append(uci("/etc/config/sqm", sqm(c), ["sqm"]))
        if site.ranked:
            files.append(File(f"/usr/lib/sqm/{NS}.qos", _static(f"{NS}.qos"), ["sqm"]))
    else:
        files.append(uci("/etc/config/firewall", firewall(c), ["firewall"]))
    if (site.wifi and any(w.ppsk or w.enterprise and not w.radius for w in _wlans(c))) or c.dev.asks_own or gw and (site.own_radius or site.movers):
        files += [File(f"/etc/{NS}/credentials.uc", _static(f"{NS}-credentials.uc"), ["credentials"]),
                  File(f"/etc/{NS}/credentials.sh", _static(f"{NS}-credentials.sh"), ["credentials"], "0755"),
                  File(f"/etc/init.d/{NS}-credentials", _static(f"{NS}-credentials.init"), ["credentials"], "0755")]
    if c.dev.doors:
        files += [File(f"/etc/{NS}/ports.json", doors(c), ["ports"], "0600", True), File(f"/etc/{NS}/ports.uc", _static(f"{NS}-ports.uc"), ["ports"]),
                  File(f"/etc/init.d/{NS}-ports", _static(f"{NS}-ports.init"), ["ports"], "0755")]
    if site.wifi and (hours := hours_list(c)):
        files += [File(f"/etc/{NS}/hours", hours, ["hours"]),
                  File(f"/etc/{NS}/hours.uc", _static(f"{NS}-hours.uc"), ["hours"]),
                  File(f"/etc/init.d/{NS}-hours", _static(f"{NS}-hours.init"), ["hours"], "0755"),
                  File(f"/etc/hotplug.d/ntp/90-{NS}-clock", _static(f"90-{NS}-clock.hotplug"), ["hours"])]
    if gw and site.own_radius:
        files += [File(f"/etc/{NS}/radius/radiusd.conf", radiusd(c), ["radius"], "0600", True),
                  # Read by its start script. Without its certificate, which comes after the first apply, it would crash over and over.
                  File("/etc/default/radiusd", f'# {MANAGED}\n[ -s /etc/{NS}/radius/server.pem ] || exit 0\nOPTIONS="-d /etc/{NS}/radius"\n', ["radius"])]
    if ha:
        files += [
            File(f"/usr/share/{NS}/bridge.uc", _static("bridge.uc"), ["bridge"]),
            File(f"/usr/libexec/{NS}-command", _static(f"{NS}-command"), ["bridge"], "0755"),
            File(f"/etc/init.d/{NS}-bridge", _static(f"{NS}-bridge.init"), ["bridge"], "0755"),
        ]
        if gw:
            files.append(File(f"/etc/hotplug.d/dhcp/90-{NS}", _static(f"90-{NS}.hotplug"), ["dhcp"]))
        files += [
            File(f"/etc/{NS}/bridge.json", bridge_json(c), ["bridge"], "0600"),
            # The listener sees by itself when it changes.
            File(f"/etc/{NS}/clients.json", clients_json(site), [], "0600"),
            File(f"/etc/{NS}/mqtt/mosquitto_pub", mqtt_options(c), ["bridge"], "0600", True),
            File(f"/etc/{NS}/mqtt/mosquitto_sub", mqtt_options(c), ["bridge"], "0600", True),
            File("/usr/share/rpcd/acl.d/homeassistant.json", acl_json(c), ["rpcd"]),
            uci("/etc/config/rpcd", rpcd(c), ["rpcd"], secret=True),
        ]
    if gw and site.spare:
        files.append(File(f"/etc/hotplug.d/iface/90-{NS}-here", _static(f"90-{NS}-here.hotplug"), []))
    if gw and site.mdns_reflector:
        files.append(File("/etc/avahi/avahi-daemon.conf", avahi(c), ["avahi"]))
    # Configurations the controller has nothing of its own in.
    for config in sorted(left):
        files.append(File(f"/etc/{NS}/uci.d/{config}", uci_batch(config, left[config]), [f"uci:{config}"], "0600", True))
    for f in c.dev.files:
        if any(x.dest == f.path for x in files):
            raise ValueError(f"{c.dev.name}: the controller writes {f.path} itself")
        files.append(File(f.path, f.content if f.content.endswith("\n") else f.content + "\n", _own_reload(f.path),
                          "0755" if f.executable else "0644", True))
    files.append(File(f"/etc/{NS}/own", own_list(c, files), ["own"]))
    files.append(File("/etc/sysupgrade.conf", sysupgrade_conf(files), []))
    return files
