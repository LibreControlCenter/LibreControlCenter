"""Talking to devices: plain SSH, and nothing on them but their own shell.

An apply is one package (bundle.py). The script in it does the work on the
device, all or nothing, and goes back by itself unless the controller gets
through to it again afterwards and says so. The controller only sends, watches
and confirms. Only the first contact with a fresh device is still Ansible's.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Callable

from . import limit
from .bundle import pack
from .checks import TOOLS, checks
from .load import put_whole
from .mesh import Gate
from .model import Device, Site
from .render import NS, ORDER, packages_of, render

PLAYBOOKS = resources.files("lcc").joinpath("ansible")
RELOAD_ORDER = ORDER


class Unreachable(RuntimeError):
    """No connection, or no answer in time."""


TAKEN = 97
FENCE = """( n=%s; me='%s'; t=$(cat /etc/lcc/turn 2>/dev/null); was=${t%%%% *}; was=${was:-0}
if [ "$was" -lt "$n" ]; then mkdir -p /etc/lcc && echo "$me" >/etc/lcc/turn
elif [ "$t" != "$me" ]; then echo "lcc-turn $was" >&2; exit 97; fi ) || exit 97
"""


@dataclass
class Ssh:
    key: str | None = None                 # private key file
    args: list[str] = field(default_factory=list)   # e.g. host key options for a lab
    turn: str | None = None                # of two controllers (second.py): "3 9f2c…", the number of this one's turn and who it is
    lost: Callable[[int], None] | None = None              # hears of a later turn than ours

    def only(self, cmd: str) -> str:
        """`cmd`, unless another controller has taken over since: the device
        knows whose turn it is. The first command of a new turn tells it."""
        return FENCE % (self.turn.split()[0], self.turn) + cmd if self.turn else cmd

    def heard(self, rc: int, said: str) -> None:
        """Every answer of a device comes by here."""
        if self.turn and rc == TAKEN and (m := re.search(r"lcc-turn (\d+)", said)):
            if self.lost:
                self.lost(int(m[1]))
            raise Unreachable("another controller has taken over")

    def base(self) -> list[str]:
        out = list(self.args)
        if self.key:
            out += ["-i", str(Path(self.key).expanduser())]
        return out


@dataclass
class Result:
    ok: bool
    plans: dict[str, dict]                 # device → {write, reload}
    changed: dict[str, int]                # device → how many files
    log: str
    errors: dict[str, str] = field(default_factory=dict)      # device → what went wrong, in words


def target(site: Site, dev: Device, ssh: Ssh) -> tuple[str, int, list[str]]:
    """Where and how to reach a device: host, port and ssh options (a
    ProxyCommand through `connect.jump`), without the key."""
    conn = dev.connect
    host = conn.host if conn else dev.address
    port = conn.port if conn else 22
    args = list(ssh.args)
    if conn and conn.jump:
        j = site.device(conn.jump)
        jhost = j.connect.host if j.connect else j.address
        jport = j.connect.port if j.connect else 22
        proxy = ["ssh", "-p", str(jport), *ssh.base(), "-W", "%h:%p", f"root@{jhost}"]
        args += ["-o", "ProxyCommand=" + shlex.join(proxy)]
    return host, port, args


# What SSH says, and what it means for somebody who looks after a network.
MEANS = (("No .* host key is known for",
          "its SSH key is not known here yet, and this SSH takes no new one by itself: put it into the known_hosts file, or allow it with StrictHostKeyChecking=accept-new"),
         ("IDENTIFICATION HAS CHANGED|Host key verification failed",
          "another device answers at its address, or it was set up anew: its SSH key is not the one it had. If it was replaced, accept the new key"),
         ("Permission denied|Too many authentication failures", "it does not accept the controller's SSH key"),
         ("Connection refused", "it is there, but nothing listens for SSH"),
         ("timed out|not responding", "no answer in time"),
         ("No route to host|Network is unreachable|Host is unreachable", "there is no way to it: it is off, or its cable is out"),
         ("Could not resolve hostname", "its name is not known"),
         ("closed by|Connection reset|Broken pipe", "it broke the connection off"))


OTHER_KEY = MEANS[1][1]


def plain(said: str) -> str:
    """SSH's own words made plain. What is not known stays as it is."""
    for what, words in MEANS:
        if re.search(what, said, re.I):
            return words
    return (said.strip().splitlines() or ["no connection"])[-1]


def _known(site: Site, name: str, ssh: Ssh) -> tuple[Path, str]:
    """Where SSH keeps the keys of devices, and what this one is called there."""
    host, port, _ = target(site, site.device(name), ssh)
    m = re.search(r"UserKnownHostsFile[= ]([^ ]+)", " ".join(ssh.args))
    return Path(m.group(1)).expanduser() if m else Path.home() / ".ssh/known_hosts", host if port == 22 else f"[{host}]:{port}"


def forget_key(site: Site, name: str, ssh: Ssh) -> None:
    """The device was replaced on purpose: the next key it shows is taken."""
    file, called = _known(site, name, ssh)
    if file.is_file():
        subprocess.run(["ssh-keygen", "-R", called, "-f", str(file)], capture_output=True, timeout=10)


HOST_KEYS = "for k in /etc/dropbear/dropbear_*_host_key; do dropbearkey -y -f $k 2>/dev/null; done | grep -E '^(ssh|ecdsa)-'"


def fingerprint(key: str) -> str:
    """As `ssh-keygen -l` says it, for somebody who looks at the device itself."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(key.split()[1])).digest()).decode().rstrip("=")


def _keep_keys(site: Site, name: str, ssh: Ssh, keys: list[str]) -> None:
    """What was set up over the cable is what has to answer at its address."""
    forget_key(site, name, ssh)
    file, called = _known(site, name, ssh)
    if str(file) == "/dev/null":
        return
    file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    had = file.read_text() if file.is_file() else ""
    with file.open("a") as f:
        f.write(("\n" if had and not had.endswith("\n") else "") + "".join(f"{called} {k}\n" for k in keys))


def remote(site: Site, name: str, ssh: Ssh, cmd: str, given: bytes | None = None, seconds: float = 20) -> tuple[int, str, str]:
    """One command on a device: its exit code, output and errors. Always over
    a connection of its own: an old one outlives what keeps new ones out."""
    host, port, args = target(site, site.device(name), ssh)
    if ssh.key:
        args += ["-i", str(Path(ssh.key).expanduser())]
    rc, said, err = _ssh(host, port, args, ssh.only(cmd), given, seconds)
    ssh.heard(rc, err)
    return rc, said, err


def _ssh(host: str, port: int, args: list[str], cmd: str, given: bytes | None = None, seconds: float = 20) -> tuple[int, str, str]:
    argv = ["ssh", "-p", str(port), *args, "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", "-o", "ControlPath=none",
            "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3", f"root@{host}", cmd]
    try:
        r = limit.answer(argv, seconds, given)
    except subprocess.TimeoutExpired:
        raise Unreachable("no answer in time") from None
    err = r.stderr.decode(errors="replace")
    if r.returncode == 255:
        raise Unreachable(plain(err))
    return r.returncode, r.stdout.decode(errors="replace"), err


def _run(playbook: str, inv: Path, check: bool) -> tuple[int, str]:
    with resources.as_file(PLAYBOOKS) as books:
        env = os.environ | {"ANSIBLE_CONFIG": str(books / "ansible.cfg"),
                            "PYTHONWARNINGS": "ignore"}
        cmd = [_ansible_playbook(), "-i", str(inv), str(books / playbook)]
        if check:
            cmd.append("--check")
        rc, said = limit.run(cmd, 1200, env)
    return (rc, said) if rc is not None else (1, said + "\nstopped: it took longer than 20 minutes\n")


def _ansible_playbook() -> str:
    """The one next to this Python (a venv), else the one on PATH."""
    local = Path(sys.executable).parent / "ansible-playbook"
    return str(local) if local.exists() else "ansible-playbook"


# What a device says about itself: the uci sections the controller keeps
# (radios, DUID, LEDs), the board, its ports and radios, and which network
# interfaces exist (name, and whether it is a physical Ethernet port).
FACTS = r"""
for c in system network wireless; do echo "@@ $c"; ubus call uci get "{\"config\":\"$c\"}" 2>/dev/null; done
echo "@@ board"; ubus call system board 2>/dev/null
echo "@@ board_json"; cat /etc/board.json 2>/dev/null
echo "@@ netdevs"; for d in /sys/class/net/*; do
	[ -e "$d" ] || continue
	p=0; [ -e "$d/device" ] && [ ! -e "$d/phy80211" ] && [ "$(cat "$d/type")" = 1 ] && p=1
	echo "${d##*/} $p"
done
echo "@@ end"
"""


def _facts(said: str) -> dict:
    """From what FACTS printed. Raises if it is not whole."""
    parts = {}
    for part in said.split("@@ ")[1:]:
        name, _, text = part.partition("\n")
        parts[name] = text
    if "end" not in parts:
        raise Unreachable("it broke off while it was talking")
    doc = lambda k: json.loads(parts[k]) if parts[k].strip() else {}       # noqa: E731
    return {"uci": {c: doc(c).get("values") or {} for c in ("system", "network", "wireless")}, "board": doc("board"), "board_json": doc("board_json"),
            "netdevs": {n: p == "1" for n, p in (line.split() for line in parts["netdevs"].splitlines() if line.strip())}}


def _write_facts(path: Path, facts: dict) -> None:
    """Without its passwords, and in one go: somebody may be reading it."""
    put_whole(path, (json.dumps(_without_secrets(facts), indent=1, sort_keys=True) + "\n").encode(), private=True)


def _each(names: list[str], work) -> dict:
    """The same for several devices at once: name → what `work` returned."""
    with ThreadPoolExecutor(max_workers=max(1, min(8, len(names)))) as ex:
        return dict(zip(names, ex.map(work, names)))


def gather_facts(site: Site, names: list[str], facts_dir: Path, ssh: Ssh) -> Result:
    facts_dir.mkdir(parents=True, exist_ok=True)

    def one(name: str) -> str | None:
        try:
            _, said, _ = remote(site, name, ssh, FACTS, seconds=30)
            _write_facts(facts_dir / f"{name}.json", _facts(said))
        except (Unreachable, json.JSONDecodeError) as e:
            return str(e)
        return None
    errors = {n: e for n, e in _each(names, one).items() if e}
    return Result(not errors, {}, {}, "".join(f"{n}: {errors.get(n) or 'said what it is'}\n" for n in names), errors)


def asking(site: Site, facts_dir: Path, ssh: Ssh, log=lambda text: None):
    """For `push`: what a device says about itself at the moment it has its turn."""
    def ask(name: str) -> dict:
        r = gather_facts(site, [name], facts_dir, ssh)
        log(r.log)
        if not r.ok:
            raise Unreachable(r.errors[name])
        return json.loads((facts_dir / f"{name}.json").read_text())
    return ask


# Options in the device's uci that hold secrets. Rendering never reads them
# from facts, so they are not kept on disk.
SECRET_OPTIONS = {"key", "password", "sae_password", "auth_secret", "acct_secret",
                  "priv_key_pwd", "private_key", "preshared_key"}


def _without_secrets(facts: dict) -> dict:
    for config in (facts.get("uci") or {}).values():
        for sec in config.values():
            for k in SECRET_OPTIONS & set(sec):
                del sec[k]
    return facts


def package(site: Site, name: str, facts: dict | None, ident: str, hold: bool = False) -> bytes:
    dev, files = site.device(name), render(site, name, facts)
    install, remove = packages_of(site, name)
    ha = site.integrations.homeassistant
    own = sorted({r for f in files for r in f.reload if r.startswith(("service:", "uci:", "sysctl"))})
    return pack(ident, files, order=RELOAD_ORDER + own, install=install, remove=remove,
                seeds=[f"/etc/{NS}/blocked-macs"] if dev.is_gateway and ha and ha.blocking else [],
                wish=[p for p in TOOLS if p not in remove], checks=checks(site, dev), root_hash=site.access.root_password_hash, seconds=site.apply.deadman_seconds, confirm=site.apply.confirm_seconds, now=time.time(), hold=hold)


SEND = 'umask 077; d=$(mktemp -d /tmp/lcc-in.XXXXXX) && tar xz -C "$d" 2>/dev/null; sh "$d/lcc-apply" %s "$d"; rc=$?; rm -rf "$d"; exit $rc'
ASK = f"for s in /tmp/{NS}-apply/new/{NS}-apply /usr/sbin/{NS}-apply; do [ -f $s ] && exec sh $s %s; done; exit 9"


@dataclass
class Status:
    """What `lcc-apply status` says."""
    id: str = ""                           # the last package that arrived
    stage: str = ""
    text: str = ""
    good: bool = False                     # it waits for the controller
    disk: tuple[str, str] = ("", "")       # (open | undo | back | kept, of which package)
    why: str = ""
    ended: tuple[str, str] = ("", "")      # (nothing | refused, words)
    plan: dict = field(default_factory=dict)
    was: dict[str, str] = field(default_factory=dict)      # "network what" → ok | no | ?, before
    now: dict[str, str] = field(default_factory=dict)      # and afterwards

    @classmethod
    def parse(cls, said: str) -> "Status":
        s, plan = cls(), {"write": [], "reload": [], "install": [], "remove": []}
        for line in said.splitlines():
            what, _, rest = line.partition(" ")
            if what in plan:
                plan[what].append(rest)
            elif what == "disk":
                how, _, of = rest.partition(" ")
                s.disk = (how, of)
            elif what == "stage":
                s.stage, _, s.text = rest.partition("\t")
            elif what == "ended":
                how, _, words = rest.partition(" ")
                s.ended = (how, words)
            elif what in ("was", "now"):
                of, _, how = rest.rpartition(" ")
                getattr(s, what)[of] = how
            elif what == "good":
                s.good = True
            elif what in ("id", "why"):
                setattr(s, what, rest)
        s.plan = plan
        return s


def _plan(site: Site, name: str, facts: dict | None, ssh: Ssh) -> tuple[dict | None, str | None]:
    try:
        rc, said, err = remote(site, name, ssh, SEND % "plan", package(site, name, facts, "plan"), 90)
    except Unreachable as e:
        return None, str(e)
    if rc:
        return None, (said + err).strip()[-300:] or f"exit {rc}"
    return Status.parse(said).plan, None


def look(site: Site, name: str, facts: dict | None, ssh: Ssh) -> Status:
    """What works on a device now (`was`), and what the site has that is not there."""
    rc, said, err = remote(site, name, ssh, SEND % "look", package(site, name, facts, "look"), 90)
    if rc:
        raise Unreachable((said + err).strip()[-200:] or f"exit {rc}")
    return Status.parse(said)


def lost(was: Status, now: Status) -> str:
    """What worked and does not any more, and packages that went, in words."""
    out: dict[str, list[str]] = {}
    for k, v in was.was.items():
        of, _, what = k.rpartition(" ")
        if v == "ok" and now.was.get(k) == "no":
            out.setdefault(of.replace("wifi_", "Wi-Fi ", 1), []).append(WORDS.get(what, what))
    gone = [p for p in now.plan["install"] if p not in was.plan["install"]]
    return "; ".join([f"{of}: no {', no '.join(w)}" for of, w in out.items()] + ([f"these packages are missing: {', '.join(gone)}"] if gone else []))


WORDS = {"dhcp": "an address", "dns": "names", "internet": "the internet", "air": "on the air", "join": "getting in"}


def _looked(now: dict[str, str]) -> dict[str, list[list[str]]]:
    """The same for the page: ok | no | ? → [[network, or wifi_ and its name, what], …]"""
    out: dict[str, list[list[str]]] = {}
    for k, v in now.items():
        of, _, what = k.rpartition(" ")
        out.setdefault(v, []).append([of, WORDS.get(what, what)])
    return out


def _seen(name: str, s: Status) -> str:
    """What the check found, a line each for what is well, what is not, and
    what nobody could look at."""
    out = ""
    for how, words in (("ok", "works"), ("no", "does not work, and did not before"), ("?", "could not be looked at")):
        got: dict[str, list[str]] = {}
        for k, v in s.now.items():
            of, _, what = k.rpartition(" ")
            if v == how:
                got.setdefault(of.replace("wifi_", "Wi-Fi ", 1), []).append(WORDS.get(what, what))
        if got:
            out += f"{name}: {words}: " + "; ".join(f"{of}: {', '.join(w)}" for of, w in got.items()) + "\n"
    return out


BACK_AGAIN = 240                          # seconds a device may take to start


def _apply(site: Site, name: str, facts: dict | None, ssh: Ssh, ident: str, tell, log, gate: Gate | None = None) -> tuple[dict | None, str | None]:
    """Send it and see it through. Returns what it changed, and what went
    wrong: then the device is as it was before, or about to be."""
    try:
        rc, said, err = remote(site, name, ssh, SEND % "start", package(site, name, facts, ident, hold=gate is not None), 90)
    except Unreachable as e:
        return None, f"It does not answer: {e}. Nothing was changed."
    if rc:
        if "standing" in said:
            return None, "It stands in for the router right now, and can only be changed when that one is back. Nothing was changed."
        return None, "Another change there is not finished yet. Nothing was changed." if "busy" in said else f"It did not take the package: {(said + err).strip()[-200:]}"
    return _watch(site, name, ssh, ident, tell, log, gate=gate)


def _watch(site: Site, name: str, ssh: Ssh, ident: str, tell, log, missed: str = "It restarted before anything was changed.", gate: Gate | None = None) -> tuple[dict | None, str | None]:
    """Until it has come to an end there, and confirm it on the way. `missed`
    is what to say if the device does not know of it. `gate`: those it has to
    wait for, before it begins and before it stays."""
    def word(what: str) -> int:
        rc, said, _ = remote(site, name, ssh, ASK % f"{what} {ident}", seconds=30)
        log(f"{name}: {what}, it says {said.strip()!r}\n")
        return rc
    end = time.monotonic() + site.apply.deadman_seconds + 900          # fetching packages may take its time
    plan, last, seen, late = None, "", time.monotonic(), False
    while time.monotonic() < end:
        try:
            _, said, _ = remote(site, name, ssh, ASK % "status", seconds=15)
            s, seen = Status.parse(said), time.monotonic()
        except Unreachable as e:
            if last != "gone":
                log(f"{name}: not to be reached: {e}\n")
                last = "gone"
            if time.monotonic() - seen > site.apply.deadman_seconds + BACK_AGAIN:
                return plan, "It has not come back. It goes back to the old settings by itself; if it stays away, it needs a look on site."
            time.sleep(1)
            continue
        if any(s.plan.values()) or (s.id == ident and s.ended[0] == "nothing"):
            plan = s.plan
        if s.text and s.text != last:
            last = s.text
            log(f"{name}: {s.text}\n")
            tell(s.stage, s.text)
        if s.disk == ("kept", ident):
            log(_seen(name, s))
            return (plan or {}) | {"now": s.now}, None
        if s.disk == ("back", ident):
            log(_seen(name, s))
            return (plan or {}) | {"now": s.now}, f"{s.why or 'It did not work'}. The old settings are back."
        if s.id == ident and s.ended[0]:
            return plan, None if s.ended[0] == "nothing" else s.ended[1]
        if ident not in (s.disk[1], s.id):
            return plan, missed
        good = s.good and s.disk == ("open", ident)
        if good and not late or gate and (s.stage == "hold" or s.disk == ("open", ident)):
            step = "good" if good else "hold" if s.stage == "hold" else None
            how = gate.at(step, name) if gate and step else "back" if gate and gate.why else "go" if good else "wait"
            try:
                if how == "back":
                    word("back" if s.disk == ("open", ident) else "off")
                elif how == "go":
                    heard = word("confirm" if good else "go") == 0
                    late = good and not heard
                    if gate and heard and not good:
                        gate.told(name)
            except Unreachable:
                pass                                                   # asked again, it may have heard it
            if how == "wait":
                time.sleep(1)
            continue
        time.sleep(1)
    return plan, "It does not come to an end. It goes back to the old settings by itself."


def push(site: Site, names: list[str], facts, ssh: Ssh, check: bool, tell=lambda device, stage, text: None, ident: str | None = None, together: list[str] = ()) -> Result:
    """Render and send. With check=True only the plan, nothing written. The
    gateway first: if it goes back, the others are not touched. Then the
    switches one by one, for one may carry the next, and then the access
    points. One that is off holds up nobody else. `facts`: name → facts, or
    `asking(...)`, which asks each when it has its turn: the way to an access
    point may only be there once the gateway has its changes.
    `tell(device, stage, words)` hears where it is; `ident` is the number under
    which the devices know this one. `together`: those that all have to change
    at the same moment or not at all (mesh.py)."""
    ident, lines = ident or new_ident(), []

    def one(name: str) -> tuple[dict | None, str | None]:
        try:
            about = known(name)
        except Unreachable as e:
            return None, f"It does not answer: {e}. " + ("Nothing was changed." if not wrote else "The gateway has the changes, this one gets them with the next apply.")
        if check:
            return _plan(site, name, about, ssh)
        return _apply(site, name, about, ssh, ident, lambda *a: tell(name, *a), lines.append)

    def at_once(name: str) -> tuple[dict | None, str | None]:
        return gate.through(name, lambda: _apply(site, name, about[name], ssh, ident, lambda *a: tell(name, *a), lines.append, gate))

    def known(name: str) -> dict | None:
        if not callable(facts):
            return facts.get(name)
        # What the gateway has just opened up may take a moment.
        end = time.monotonic() + (20 if wrote and not check else 0)
        while True:
            try:
                return facts(name)
            except Unreachable:
                if time.monotonic() >= end:
                    raise
                time.sleep(1)
    wrote = False
    if together and not check:
        about, away = {}, []
        for n in together:
            try:
                about[n] = known(n)
            except Unreachable as e:
                away.append(f"{n} does not answer: {e}")
        if away:
            return _result(names, {n: (None, f"Nothing was changed: the radio link has to change on all of them at once, and {'; '.join(away)}.") for n in names}, "")
        gate = Gate(together, site.gateway.name)
        with ThreadPoolExecutor(max_workers=len(together)) as ex:      # all of them at once, or they wait for ever
            got = dict(zip(together, ex.map(at_once, together)))
        rest = [n for n in names if n not in got]
        if gate.why:
            return _result(names, got | {n: (None, "Not touched, because the others did not take their changes.") for n in rest}, "".join(lines))
        wrote = True
        return _result(names, got | _each(rest, one), "".join(lines))
    first = [n for n in names if site.device(n).is_gateway]
    got = _each(first, one)
    rest = [n for n in names if n not in first]
    if check or not any(e for _, e in got.values()):
        wrote = any(p and p["write"] for p, _ in got.values())
        if not check:
            for n in [n for n in rest if site.device(n).is_switch]:
                got |= _each([n], one)
                wrote = wrote or bool(got[n][0] and got[n][0]["write"])
        got |= _each([n for n in rest if n not in got], one)
    else:
        got |= {n: (None, "Not touched, because the gateway did not take its changes.") for n in rest}
    return _result(names, got, "".join(lines))


def new_ident() -> str:
    return uuid.uuid4().hex[:12]


def resume(site: Site, names: list[str], ssh: Ssh, ident: str, tell=lambda device, stage, text: None, together: list[str] = ()) -> Result:
    """The rest of a push whose controller was stopped: how it went meanwhile,
    and the confirmation if a device is still waiting for it."""
    lines: list[str] = []
    missed = "The controller was stopped before this one had its turn. Nothing was changed."
    gate = Gate(together, site.gateway.name) if together else None

    def one(n: str) -> tuple[dict | None, str | None]:
        go = lambda g=None: _watch(site, n, ssh, ident, lambda *a: tell(n, *a), lines.append, missed, g)   # noqa: E731
        return gate.through(n, lambda: go(gate)) if gate and n in together else go()
    with ThreadPoolExecutor(max_workers=max(1, len(names))) as ex:
        return _result(names, dict(zip(names, ex.map(one, names))), "".join(lines))


def _result(names: list[str], got: dict[str, tuple[dict | None, str | None]], log: str) -> Result:
    errors = {n: e for n, (_, e) in got.items() if e}
    plans = {n: {k: p.get(k, []) for k in ("write", "reload")} | ({"looked": _looked(p["now"])} if p.get("now") else {}) | ({"packages": p["install"] + [f"-{x}" for x in p["remove"]]} if p.get("install") or p.get("remove") else {})
             for n, (p, _) in got.items() if p is not None}
    log += "".join(f"{n}: {errors.get(n) or 'ok'}\n" for n in names)
    return Result(not errors, plans, {n: len(p["write"]) for n, p in plans.items()}, log, errors)


FRESH = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "PubkeyAuthentication=no",
         "-o", "PreferredAuthentications=none,password"]


def _fresh(host: str, port: int, known: Path) -> dict:
    """Host vars for a freshly flashed device: root without a password, and the
    keys it showed when it was asked first."""
    return {"ansible_host": host, "ansible_port": port, "ansible_user": "root", "ansible_ssh_common_args": shlex.join([*FRESH[4:], "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}"])}


def as_it_is(x: Any) -> str:
    """For Ansible, as YAML. A text in there is only that: `{{ … }}` in a
    site's settings would otherwise be run, here, on the controller."""
    if isinstance(x, dict):
        return "{" + ", ".join(f"{json.dumps(k)}: {as_it_is(v)}" for k, v in x.items()) + "}"
    if isinstance(x, (list, tuple)):
        return "[" + ", ".join(map(as_it_is, x)) + "]"
    return f"!unsafe {json.dumps(x)}" if isinstance(x, str) else json.dumps(x)


def _single(group: str, name: str, hv: dict, playbook: str) -> tuple[int, str]:
    with tempfile.TemporaryDirectory(prefix="lcc-") as t:
        inv = Path(t) / "inventory"
        (inv / "host_vars").mkdir(parents=True)
        (inv / "hosts.json").write_text(json.dumps({"all": {"children": {group: {"hosts": {name: None}}}}}))
        p = inv / "host_vars" / f"{name}.yml"
        p.write_text(as_it_is(hv))
        p.chmod(0o600)
        return _run(playbook, inv, check=False)


def read_fresh(name: str, host: str, port: int = 22) -> tuple[dict | None, str]:
    """Facts of a freshly flashed device at host:port, before bootstrap."""
    with tempfile.TemporaryDirectory(prefix="lcc-") as t:
        try:
            _, said, _ = _ssh(host, port, list(FRESH), FACTS, seconds=30)
            _write_facts(Path(t) / "it.json", _facts(said))
        except (Unreachable, json.JSONDecodeError) as e:
            return None, f"{host}: {e}\n"
        return json.loads((Path(t) / "it.json").read_text()), f"{host}: said what it is\n"


def bootstrap(site: Site, name: str, host: str, port: int = 22, ssh: Ssh | None = None) -> Result:
    """First contact with a freshly flashed device at host:port (no password).
    With `ssh` its keys are remembered: from here on only this one is it."""
    try:
        _, said, _ = _ssh(host, port, list(FRESH), HOST_KEYS, seconds=30)
    except Unreachable as e:
        return Result(False, {}, {}, f"{host}: {e}\n", {name: str(e)})
    keys = [" ".join(x.split()[:2]) for x in said.splitlines() if re.match(r"(ssh|ecdsa)-\S+ [A-Za-z0-9+/=]{40,}(\s|$)", x)]
    if not keys:
        return Result(False, {}, {}, f"{host}: it does not say what its SSH keys are\n", {name: "it does not say what its SSH keys are"})
    with tempfile.TemporaryDirectory(prefix="lcc-") as t:
        known = Path(t) / "known_hosts"
        known.write_text("".join(f"{host if port == 22 else f'[{host}]:{port}'} {k}\n" for k in keys))
        r = _bootstrap(site, name, host, port, known)
    if r.ok and ssh:
        _keep_keys(site, name, ssh, keys)
    r.log += "".join(f"{name}: its SSH key is {fingerprint(k)}\n" for k in keys)
    return r


def _bootstrap(site: Site, name: str, host: str, port: int, known: Path) -> Result:
    dev = site.device(name)
    mgmt = site.network(site.management_network)
    address = mgmt.router_ip if dev.is_gateway else dev.address
    hv = _fresh(host, port, known) | {
        "lcc_is_gateway": dev.is_gateway,
        "lcc_ssh_keys": site.access.ssh_keys,
        "lcc_root_password_hash": site.access.root_password_hash,
        "lcc_lan": {"address": address, "netmask": str(mgmt.address.network.netmask),
                    "gateway": mgmt.router_ip},
    }
    rc, log = _single("gateway" if dev.is_gateway else "ap", name, hv, "bootstrap.yml")
    return Result(rc == 0, {}, {}, log, {name: _said(log)} if rc else {})


def _said(log: str) -> str:
    """What was wrong, out of all that Ansible writes around it."""
    m = re.search(r"^fatal: .*?^    msg: (.+?)(?=^\S|^    \w+: |^\s*$)", log, re.M | re.S)
    if m:
        return " ".join(m[1].split()).strip("'\"").replace("''", "'")
    m = re.search(r"^\[ERROR\]: (.+)$", log, re.M)
    return m[1] if m else "the setup did not work"
