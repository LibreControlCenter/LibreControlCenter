"""What a device reports, before anything goes by it.

A device may be in other hands: an access point hangs in a hallway. What it
says about itself and about who is there ends up on the page, in the store and
in commands for the *other* devices, the router first. So a hardware address
has to be one, and so have an address, the name of an interface and a number.
What is not becomes nothing, or its entry goes if it is about nothing else;
the rest of the answer stays. An answer without any sense is no answer.

Only what every device says is held against this. The rest is asked of the
router alone, and that one is the network; from any other it goes.
"""

from __future__ import annotations

import ipaddress
import math
import re
from typing import Any, Callable

from .model import MAC

FACE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:@+-]{0,31}\Z")        # what a network device can be called
MOST = 1e18
LONG, MANY = 1000, 20_000                      # characters of a text, entries of a list


class Nonsense(ValueError):
    pass


Shape = Callable[[Any], Any]


def mac(x: Any) -> str:
    if not isinstance(x, str) or not MAC.match(x):
        raise Nonsense
    return x.lower()


def face(x: Any) -> str:
    if not isinstance(x, str) or not FACE.match(x):
        raise Nonsense
    return x


def ip(x: Any) -> str:
    if not isinstance(x, str) or "%" in x:
        raise Nonsense
    try:
        ipaddress.ip_address(x)
    except ValueError:
        raise Nonsense from None
    return x


def number(x: Any) -> float:
    if isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(x) or abs(x) > MOST:
        raise Nonsense
    return x


def whole(x: Any) -> int:
    return int(number(x))


def words(x: Any) -> str:
    if not isinstance(x, str):
        raise Nonsense
    return x[:LONG]


def maybe(shape: Shape, instead: Any = None) -> Shape:
    """Nothing, where it is not such."""
    def fit(x: Any) -> Any:
        try:
            return shape(x)
        except Nonsense:
            return instead
    return fit


def each(shape: Shape) -> Shape:
    """A list; an entry that is not such goes."""
    def fit(x: Any) -> list:
        if not isinstance(x, list):
            raise Nonsense
        out = []
        for e in x[:MANY]:
            try:
                out.append(shape(e))
            except Nonsense:
                pass
        return out
    return fit


def under(key: Shape, shape: Shape) -> Shape:
    """name → something; an entry that is not such goes."""
    def fit(x: Any) -> dict:
        if not isinstance(x, dict):
            raise Nonsense
        out = {}
        for k, e in [*x.items()][:MANY]:
            try:
                out[key(k)] = shape(e)
            except Nonsense:
                pass
        return out
    return fit


def one(**shapes: Shape) -> Shape:
    """Something with these fields. One that is missing stays so, unless it has to be there."""
    def fit(x: Any) -> dict:
        if not isinstance(x, dict):
            raise Nonsense
        out = {k: v for k, v in x.items() if k not in shapes and (v is None or isinstance(v, (str, int, float)))}
        for k, shape in shapes.items():
            if k in x or shape in (mac, ip, number, whole):
                out[k] = shape(x.get(k))
        return out
    return fit


def row(*shapes: Shape) -> Shape:
    def fit(x: Any) -> list:
        if not isinstance(x, list) or len(x) != len(shapes):
            raise Nonsense
        return [shape(e) for shape, e in zip(shapes, x)]
    return fit


def let_in(stations: Any) -> list:
    """Whoever only knocks at a Wi-Fi is not in it, whatever name it gives."""
    return [x for x in each(one(mac=mac, signal=_n, rx=_n, tx=_n, connected=_n, key=_s, user=_s, vlan=_n))(stations) if x.get("authorized") is not False]


_n, _s, _mac = maybe(number), maybe(words), maybe(mac)
_space = maybe(one(total=_n, available=_n, free=_n), {})

SAID: dict[str, Shape] = {
    "log": maybe(one(last=whole, missed=maybe(whole, 0), lines=maybe(each(row(number, whole, words)), []))),
    "system": maybe(one(uptime=_n, load=maybe(each(number), []), memory=_space, storage=_space, tmp=_space, temperature=_n,
                        connections=maybe(one(count=_n, max=_n), {}), cpu=maybe(one(busy=_n, all=_n), {})), {}),
    "programs": maybe(under(words, one(memory=number, ticks=number, count=number)), {}),
    "netdevs": maybe(under(face, one(mac=_mac, rx=_n, tx=_n, speed=_n)), {}),
    "fdb": maybe(under(face, each(one(mac=mac, port=maybe(face), age=number))), {}),
    "wifi": maybe(each(one(iface=maybe(face), ssid=_s, band=_s, bssid=_mac, freq=_n, channel=_n,
                           stations=maybe(let_in, []))), []),
    "doors": maybe(under(face, one(mac=_mac, user=_s, vlan=_n)), {}),
    "mesh": maybe(each(one(mac=mac, signal=_n, quiet=_n)), []),
    "interfaces": maybe(under(words, one(device=maybe(face), uptime=_n, ipv4=maybe(each(words), []))), {}),
    "leases": maybe(each(one(expires=_n, mac=mac, ip=ip, name=_s)), []),
    "neighbours": maybe(each(one(mac=mac, ip=ip, device=maybe(face))), []),
    "apart": maybe(one(macs=maybe(under(mac, number), {}), ports=maybe(under(face, bool), {})), {}),
    "standing": _n, "credentials": _s, "asker": maybe(ip), "not_apart": maybe(each(face)),
}
# What only the router is asked for, and what the monitor itself writes into.
ROUTER: dict[str, Shape] = {"intrusion": maybe(one()), "sets": maybe(under(words, words)), "apps": maybe(under(words, words))}


def checked(snap: Any, router: bool = True) -> dict:
    """The answer of `monitor.uc`, without what cannot be."""
    try:
        if not isinstance(snap, dict):
            raise Nonsense
        number(snap.get("time"))
    except Nonsense:
        raise RuntimeError("its answer makes no sense") from None
    rest = snap if router else {"time": snap["time"]}
    return rest | {k: shape(snap[k]) for k, shape in (SAID | ROUTER if router else SAID).items() if k in snap}
