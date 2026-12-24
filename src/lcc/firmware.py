"""New firmware for a device, step by step.

OpenWrt's own server (ASU) builds an image with exactly the packages the device
has; `owut` on the device asks for it, loads and checks it. The settings stay.
A copy of them is taken to the controller first. There is no going back by
itself here: the dead man's switch restores settings, not a system that does
not start.
"""

from __future__ import annotations

import re
import subprocess
import time
from pathlib import Path
from typing import Callable

from . import limit
from .model import Site
from .transport import Status, Ssh, Unreachable, lost, target

STEPS = ["check", "backup", "build", "install", "restart", "look"]
# The tool itself is fetched once, when somebody first asks.
OWUT = "command -v owut >/dev/null || { apk update && apk add owut; } >/dev/null 2>&1"
WAITS = 120                            # minutes
VERSION = re.compile(r"^\d+\.\d+(\.\d+)?(-rc\d+)?\Z")


def parse(text: str) -> dict:
    """What `owut check` says, as data."""
    ver = lambda k: next(iter(re.findall(rf"^{k}\s+(\S+)", text, re.M)), None)     # noqa: E731
    now, to = ver("Version-from"), ver("Version-to")
    problem = next(iter(re.findall(r"^(?:ERROR|WARNING): (.+)$", text, re.M)), None)
    return {"now": now, "new": to if to != now else None, "downgrade": "DOWNGRADE" in text, "packages": int(next(iter(re.findall(
        r"^(\d+) packages are out-of-date", text, re.M)), 0)), "ok": "It is safe to proceed" in text, "problem": problem}


def ssh(site: Site, device: str, conf: Ssh, cmd: str, seconds: int, out: Path | None = None) -> tuple[int, str]:
    host, port, extra = target(site, site.device(device), conf)
    argv = ["ssh", "-p", str(port), *extra, *(["-i", str(Path(conf.key).expanduser())] if conf.key else []),
            "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", "-o", "ServerAliveInterval=10", f"root@{host}", conf.only(cmd)]
    try:
        if out:
            r = limit.answer(argv, seconds)
            out.write_bytes(r.stdout)
            said = r.stderr.decode(errors="replace")
            conf.heard(r.returncode, said)
            return r.returncode, said
        r = limit.answer(argv, seconds, together=True)
        said = r.stdout.decode(errors="replace")
        conf.heard(r.returncode, said)
        return r.returncode, said
    except subprocess.TimeoutExpired:
        return 124, "no answer in time"


def _gone(before: Status, look: Callable[[], Status], log: Callable[[str], None], sleep) -> str:
    """What it had and does not have now, after some minutes to come up."""
    gone = ""
    for _ in range(6):
        try:
            gone = lost(before, look())
        except Unreachable as e:
            gone = f"it cannot be looked at ({e})"
        if not gone:
            return ""
        log(f"not yet: {gone}\n")
        sleep(10)
    return gone


def upgrade(site: Site, device: str, version: str | None, conf: Ssh, backups: Path, step: Callable[[str, str], None],
            log: Callable[[str], None], run=ssh, sleep=time.sleep, clock=time.monotonic, look: Callable[[], Status] | None = None) -> dict:
    """`step(name, words)` is told where it is. Raises with what went wrong;
    until the step "install" nothing on the device has changed. `look` says what
    works on it: with what came back is compared, and what is lost is in
    `problem` of the answer."""
    if version and not VERSION.match(version):
        raise ValueError(f"{version!r} is not a version")
    to = f"-V {version}" if version else ""          # without one: the newest of its series

    def do(cmd: str, seconds: int) -> str:
        rc, text = run(site, device, conf, cmd, seconds)
        log(f"{device}$ {cmd}\n{text}\n")
        if rc:
            raise RuntimeError(f"{device}: " + (re.findall(r"^ERROR: *(.+)$", text, re.M) or text.strip().splitlines() or [f"exit {rc}"])[-1])
        return text

    if "/etc/lcc-apply/" in run(site, device, conf, "ls /etc/lcc-apply/open /etc/lcc-apply/undo 2>/dev/null", 15)[1]:
        raise RuntimeError(f"{device}: a change there is not finished yet. Nothing was changed.")
    step("check", "Asking what is new")
    found = parse(do(f"{OWUT}; owut check {to}", 180))
    if not found["new"]:
        return {"from": found["now"], "to": found["now"], "changed": False}
    if not found["ok"]:
        raise RuntimeError(f"{device}: {found['problem'] or 'this version does not fit'}. Nothing was changed.")
    step("backup", "Keeping a copy of its settings here")
    backups.mkdir(parents=True, exist_ok=True, mode=0o700)
    copy = backups / f"{device}-{time.strftime('%Y%m%d-%H%M%S')}.tar.gz"
    copy.touch(mode=0o600)
    rc, err = run(site, device, conf, "sysupgrade -b - 2>/dev/null", 60, copy)
    if rc or copy.stat().st_size < 100:
        raise RuntimeError(f"{device}: its settings could not be copied. Nothing was changed. {err.strip()}")
    step("build", f"Building {found['new']} with its packages")
    until, waited = clock() + WAITS * 60, False
    while True:
        try:
            do(f"{'killall owut 2>/dev/null; ' if waited else ''}owut download {to} -T 5000", 1500)
            break
        except RuntimeError as e:
            # OpenWrt's public server turns builds away while its queue is full,
            # and lets one wait in it longer than a call may take. It keeps what
            # it has built, so asking again picks up where it was.
            waited = "no answer in time" in str(e)
            if not waited and "529" not in str(e) and "429" not in str(e):
                raise
            if clock() > until:
                raise RuntimeError(f"{device}: OpenWrt's build server is too busy right now. Nothing was changed, try again later.") from None
            step("build", "OpenWrt's build server is busy, still waiting for its turn")
            sleep(5 if waited else 60)
    do("owut verify", 60)
    try:
        before = look() if look else None
    except Unreachable as e:
        log(f"{device}: what works now could not be looked at: {e}\n")
        before = None
    was = do("cat /proc/sys/kernel/random/boot_id", 15).strip()
    step("install", "Writing it. Keep the power on")
    run(site, device, conf, "(sleep 1; owut install) >/tmp/lcc-firmware.log 2>&1 &", 20)
    step("restart", "Waiting for it to come back")
    idle = 0
    for _ in range(90):
        sleep(10)
        rc, text = run(site, device, conf, "cat /proc/sys/kernel/random/boot_id; . /etc/openwrt_release; echo $DISTRIB_RELEASE; pgrep -f 'o[w]ut|s[y]supgrade' >/dev/null || echo idle", 15)
        lines = text.split()
        if rc == 0 and len(lines) >= 2 and lines[0] == was:
            # Still the old one. If nobody is at it any more, it was refused.
            idle = idle + 1 if "idle" in lines[2:] else 0
            if idle > 1:
                said = run(site, device, conf, "tail -n 15 /tmp/lcc-firmware.log", 15)[1]
                log(f"{device}: {said}\n")
                why = (re.findall(r"^ERROR: *(.+)$", said, re.M) or said.strip().splitlines() or ["it did not say why"])[-1]
                raise RuntimeError(f"{device} would not write it: {why}. It goes on with {lines[1]}")
        elif rc == 0 and len(lines) >= 2:
            step("look", "Looking whether it is all there")
            if lines[1] != found["new"]:
                raise RuntimeError(f"{device} came back with {lines[1]}, not with {found['new']}")
            out = {"from": found["now"], "to": lines[1], "changed": True, "backup": copy.name}
            gone = _gone(before, look, log, sleep) if before else ""
            return out | ({"problem": f"{device} runs {lines[1]} now, but not everything came back: {gone}. Its settings from before are in {copy.name} on the controller"} if gone else {})
    raise RuntimeError(f"{device} has not come back for 15 minutes. It may need a look on site; its settings are in {copy.name} on the controller")
