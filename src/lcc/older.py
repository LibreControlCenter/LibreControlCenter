"""Going back to an older version: what it does not understand, and the data as
it knows it. `lcc older VERSION SITES` says it, `--do` does it.

It runs with this version, while the controller is stopped and before the older
one is installed. Nothing is thrown away without a copy: each database that
changes is kept beside itself, and a site file is never touched here, because
only its owner knows what should be there instead.
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
from pathlib import Path
from typing import Any, Iterator

from . import __version__
from .access import BACK as ACCOUNTS_BACK
from .access import STEPS as ACCOUNTS
from .db import back
from .model import APP, DIALS
from .rollouts import OPEN
from .store import BACK as SITE_BACK
from .store import STEPS as SITE

# What a site file could say for the first time with a version, "=" for a value
# that is new; everything below is new with it. `tests/test_versions.py`
# compares it with what the released versions knew.
NEW = {
    "0.5.0": {
        "devices[].role=switch": "a switch as a device",
        "devices[].wan.vlan": "a VLAN tag on the internet line",
        "devices[].wan.proto=pppoe": "PPPoE",
        "devices[].wan.username": "PPPoE",
        "devices[].wan.password": "PPPoE",
        "devices[].wan2": "a second internet line",
        "devices[].wan2.share": "both internet lines at once",
        "packages.switch": "packages for switches",
        "alerts.mail": "alerts by mail",
        "alerts.language": "alerts in another language",
        "alerts.kinds[]=dhcp": "alerts about foreign DHCP servers",
        "alerts.kinds[]=agree": "alerts about a second person who has to agree",
        "devices[].stands_in": "an access point that takes over for the router",
        "devices[].ports.*.beside": "several cables as one",
        "devices[].ports.*.login": "a login at a port",
        "devices[].ports.*.others": "a login at a port",
        "devices[].ports.*.radius": "a login at a port",
        "devices[].loops": "protection against loops",
        "follows": "settings from another site",
        "history.presence": "not keeping who was there when",
        "firewall.only_our_dhcp": "stopping foreign DHCP servers",
        "priority": "calls and chosen clients first",
        "limits": "limits for speed and time",
        "ddns": "dynamic DNS",
        "intrusion": "looking for known attacks",
        "links": "connections between sites",
        "wifi.mesh": "access points linked by radio",
        "networks[].welcome": "a welcome page",
        "exits": "the way out through a VPN provider",
    },
    "0.7.0": {
        "detection": "what is done with findings",
        "alerts.kinds[]=blind": "alerts about a detector that sees nothing",
        "intrusion.key": "more rules for known attacks, with a key of one's own",
        "intrusion.between": "known attacks from one network to another",
        "detection.names": "looking at the names that are looked up",
        "detection.connections": "looking at the connections",
        "detection.ports": "looking which ports the devices offer",
        "detection.lists": "lists of dangerous names",
        "detection.isolate": "isolating a device by itself",
        "detection.hours": "how long a device is isolated",
        "detection.never": "devices that are never isolated",
        "detection.decoys": "addresses that are only there as a decoy",
        "firewall.lists": "lists of addresses for rules",
        "networks[].apart": "keeping the devices of a network apart",
        "dns.special[].apps": "blocked apps",
        "dns.special[].categories": "blocked kinds of websites",
        "dns.special[].blocked": "blocked names for some",
        "dns.special[].allowed": "blocked names for some",
        "dns.special[].open": "nothing blocked for some",
    },
    "0.8.1": {
        "integrations.homeassistant.mqtt_tls": "MQTT with encryption",
    },
}
# The steps of accounts.db and of a site's database that a version has.
DATABASES = {"0.4.0": (1, 1), "0.4.1": (1, 1), "0.4.2": (1, 1), "0.4.3": (1, 1), "0.5.0": (2, 1), "0.5.1": (2, 1), "0.5.2": (2, 1), "0.5.4": (2, 1), "0.5.5": (2, 1), "0.5.6": (2, 1), "0.7.0": (2, 2), "0.8.0": (2, 3), "0.8.1": (3, 3), "0.8.2": (3, 3), "0.8.3": (3, 3), "0.9.0": (3, 4), "0.9.1": (3, 4)}


def number(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in version.split("."))


def _said(node: Any, path: str = "") -> Iterator[tuple[str, str]]:
    """Every (path, where) of a site file: the path as in NEW, where for people."""
    def walk(n: Any, path: str, where: str) -> Iterator[tuple[str, str]]:
        if isinstance(n, dict):
            for k, v in n.items():
                yield from walk(v, f"{path}.{k}" if path else str(k), f"{where}.{k}" if where else str(k))
        elif isinstance(n, list):
            for i, v in enumerate(n):
                name = v.get("name") or v.get("id") if isinstance(v, dict) else None
                yield from walk(v, f"{path}[]", f"{where} {name or i + 1}")
        elif n is not None:
            yield f"{path}={n}", where
        if path and n is not None:
            yield path, where
    yield from walk(node, path, "")


def not_understood(raw: dict[str, Any], version: str) -> list[str]:
    """What a site file has that `version` would refuse, in words."""
    new = {p: words for v, paths in NEW.items() if number(v) > number(version) for p, words in paths.items()}
    out = [f"{where}: {new[path]}" for path, where in _said(raw) if path in new]
    if number(version) < (0, 7, 0):
        fw = raw.get("firewall") or {}
        said = [(f"group {g['name']}", g.get("members") or []) for g in raw.get("groups") or []]
        said += [(f"rule {r['id']}", [str(x).lstrip("@") for k in ("src_ip", "dest_ip") for x in (r.get(k) if isinstance(r.get(k), list) else [r.get(k)])])
                 for r in [*(fw.get("rules") or []), *(fw.get("redirects") or [])]]
        out += [f"rule {r['id']}: the names of websites" for r in fw.get("rules") or [] if r.get("dest_name")]
        out += [f"rule {r['id']}: users" for r in fw.get("rules") or [] if r.get("src_user")]
        out += [f"priority: the app {x.removeprefix(APP)}" for k in ("first", "last") for x in (raw.get("priority") or {}).get(k) or [] if str(x).startswith(APP)]
        out += [f"{where}: a device of the VPN" for where, names in said if any(n.startswith(DIALS) for n in names)]
    if number(version) < (0, 5, 0):
        for n in raw.get("networks") or []:
            if ipaddress.ip_interface(str(n["address"])).network.prefixlen != 24:
                out.append(f"network {n['name']}: {n['address']}, it knows only /24")
    return sorted(set(out))


def look(sites: Path, data: Path, version: str, load: Any) -> tuple[list[str], list[str], list[tuple[Path, int, list[str], list[str]]]]:
    """(what has to be done first, what is lost, the databases to change)."""
    if version not in DATABASES:
        raise ValueError(f"the way back leads to {', '.join(v for v in DATABASES if v != __version__)}")
    if number(version) >= number(__version__):
        raise ValueError(f"this is {__version__}")
    first: list[str] = []
    lost: list[str] = []
    names = sorted(p.parent.name for p in sites.glob("*/site.yml"))
    for name in names:
        first += [f"site {name}: {x}" for x in not_understood(load(sites / name), version)]
    old = number(version) < (0, 5, 0)
    if old and (data / "standing.json").exists():
        first.append("there is a second controller. The older version would not notice when that one takes over: part the two first")
    if old and (data / "rollouts.json").exists():
        alive = [r for r in json.loads((data / "rollouts.json").read_text()) if r.get("state") in OPEN]
        if alive:
            lost.append(f"{len(alive)} rollout(s) that are not finished stay as they are")
    accounts, site = DATABASES[version]
    todo = []
    for path, to, steps, way in [(data / "accounts.db", accounts, ACCOUNTS, ACCOUNTS_BACK), *((data / f"{n}.db", site, SITE, SITE_BACK) for n in names)]:
        if not path.exists():
            continue
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            have = db.execute("pragma user_version").fetchone()[0]
            if have > to:
                todo.append((path, to, steps, way))
                if steps is ACCOUNTS and to < 2 <= have:
                    lost += [f"{n} gets in with the password alone, without the second factor" for (n,) in db.execute("select name from users where factor is not null order by name")]
                    lost += [f"{n} cannot sign in with a passkey" for (n,) in db.execute("select distinct user from passkeys order by user")]
                    lost += [f"{n} cannot sign in with the company's login" for (n,) in db.execute("select name from users where company is not null order by name")]
                    lost += ["nobody has to agree to changes any more"] if db.execute("select 1 from second").fetchone() else []
                if steps is SITE and to < 4 <= have:
                    lost += [f"{n} is paused, which the older version does not know: revoked there" for (n,) in db.execute("select name from credentials where id in (select id from paused) order by name")]
        finally:
            db.close()
    return first, lost, todo


def go(todo: list[tuple[Path, int, list[str], list[str]]]) -> list[Path]:
    return [back(path, to, steps, way) for path, to, steps, way in todo]
