"""Things a device does right now, without changing its configuration.

A fixed list: the API passes a name and checked arguments, never a command.
"""

from __future__ import annotations

import re
import shlex
import subprocess
from pathlib import Path

from . import limit
from .firmware import OWUT
from .model import MAC, Site
from .transport import Ssh, plain, target

HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}\Z")


def _host(args: dict) -> str:
    v = str(args.get("host") or "")
    if not HOST.match(v):
        raise ValueError("needs a host name or address")
    return shlex.quote(v)


def _client(site: Site, args: dict):
    try:
        return site.client(str(args.get("client")))
    except StopIteration:
        raise ValueError(f"no client {args.get('client')!r}") from None


def _wake(site: Site, _: str, args: dict) -> str:
    if not site.wake_on_lan:
        raise ValueError("waking devices is not set up; switch it on and apply it first")
    c = _client(site, args)
    # Into the network it is set up for, and those it was last seen in: asleep
    # it can only be reached where it is.
    nets = dict.fromkeys([c.network, *(n for n in args.get("seen_in") or [] if n in {x.name for x in site.networks})])
    return "; ".join(f"etherwake -b -i br-lan.{site.network(n).vlan} {m}" for n in nets for m in c.all_macs) + "; echo sent"


def _kick(site: Site, _: str, args: dict) -> str:
    mac = str(args.get("mac") or "").lower()
    if not MAC.match(mac):
        raise ValueError("needs a MAC address")
    data = shlex.quote('{"addr":"%s","reason":5,"deauth":true,"ban_time":0}' % mac)
    return f"for o in $(ubus list 'hostapd.*'); do ubus call $o del_client {data}; done; echo sent"


def _reboot(*_) -> str:
    return "(sleep 2; reboot) >/dev/null 2>&1 & echo restarting"


# name → (what it is, command, needs the gateway, seconds)
ACTIONS = {
    "reboot": ("Restart the device", _reboot, False, 15),
    "wifi": ("Restart its Wi-Fi", lambda *_: "(sleep 1; wifi) >/dev/null 2>&1 & echo restarting", False, 15),
    "log": ("Its log", lambda *_: "logread -l 300", False, 20),
    "ping": ("Ping from it", lambda s, d, a: f"ping -c 4 -W 2 {_host(a)} 2>&1", False, 25),
    "trace": ("The way there", lambda s, d, a: f"traceroute -n -w 1 -q 1 -m 15 {_host(a)} 2>&1", False, 45),
    "lookup": ("Look a name up", lambda s, d, a: f"nslookup {_host(a)} 127.0.0.1 2>&1", True, 20),
    "firmware": ("Look for new firmware", lambda *_: f"{OWUT}; owut check 2>&1", False, 180),
    "wake": ("Wake a device", _wake, True, 15),
    "kick": ("Drop a Wi-Fi client", _kick, False, 15),
    "leases": ("Addresses handed out", lambda *_: "cat /tmp/dhcp.leases", True, 15),
    "vpn": ("VPN state", lambda s, d, a: f"wg show {s.vpn.name}" if s.vpn else "echo no VPN", True, 15),
}


def command(site: Site, device: str, action: str, args: dict) -> tuple[str, int]:
    if action not in ACTIONS:
        raise ValueError(f"no action {action!r}")
    _, make, gateway, seconds = ACTIONS[action]
    if gateway and not site.device(device).is_gateway:
        raise ValueError(f"only the gateway can do that, not {device}")
    return make(site, device, args), seconds


def shell(site: Site, device: str, cmd: str, seconds: int, ssh: Ssh, given: str | None = None,
          most: int = 60000) -> str:
    """Never with anything from outside that was not checked. `given` goes to
    the command's input, where no list of processes shows it."""
    host, port, extra = target(site, site.device(device), ssh)
    argv = ["ssh", "-p", str(port), *extra]
    if ssh.key:
        argv += ["-i", str(Path(ssh.key).expanduser())]
    argv += ["-o", "BatchMode=yes", "-o", "ConnectTimeout=6", f"root@{host}", ssh.only(cmd)]
    try:
        r = limit.answer(argv, seconds, None if given is None else given.encode())
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{device} did not answer in time") from None
    out = r.stdout.decode(errors="replace")
    ssh.heard(r.returncode, r.stderr.decode(errors="replace"))
    if r.returncode == 255:
        raise RuntimeError(f"{device}: " + plain(r.stderr.decode(errors="replace")))
    return out[-most:]


def run(site: Site, device: str, action: str, args: dict, ssh: Ssh) -> str:
    return shell(site, device, *command(site, device, action, args), ssh)
