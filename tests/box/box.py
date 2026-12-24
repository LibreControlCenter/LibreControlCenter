"""The router's own system in a folder: its real shell, tools, `apk` and
`ucode`, started within milliseconds. No kernel of its own, no services, no
network: what a script does to the disk can be looked at here, and cut off at
any moment. Everything else is for tests/lab.

The system comes out of the lab's image once and stays in ~/.cache/lcc-lab.
"""
from __future__ import annotations

import hashlib
import os
import random
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import zlib
from pathlib import Path

CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "lcc-lab"
SYSTEM = CACHE / "system"              # bin, etc, lib, … as they are on the router
FETCH = ["nano", "wpad-basic-mbedtls", "dnsmasq", "dnsmasq-full", "ip-tiny", "ip-full"]
PACKAGES = CACHE / f"packages-{zlib.crc32(' '.join(FETCH).encode()):08x}"          # the server's index and these, as fetched
FILES = Path(__file__).parents[2] / "src" / "lcc" / "files"

# In front of the tools that write: counts, and at the wanted one the power is
# gone. `sync` keeps in /box/disk what is safe by then.
SHIM = r"""#!/bin/sh
n=${0##*/}
host() { p=$1; shift; /host/lib64/ld-linux-x86-64.so.2 --library-path /host/usr/lib "/host/usr/bin/$p" "$@"; }
if [ -f /box/shim/cut ] && [ "$n" != sleep ] && [ "$n" != logger ]; then
	echo "$n $*" >> /box/shim/log
	if [ "$(/bin/busybox wc -l < /box/shim/log)" = "$(/bin/busybox cat /box/shim/cut)" ]; then kill -9 -1; host sleep 9; fi
fi
case "$n" in
sync) if [ -f /box/shim/cut ]; then
		# The new copy takes the place of the old one in one step: whoever is
		# cut off in here has not synced yet.
		host cp -a /box/upper /box/disk.$$; /bin/ln -s disk.$$ /box/link.$$; host mv -T /box/link.$$ /box/disk
	fi ;;
sleep) host sleep 0.05 ;;
reboot) echo 1 > /box/shim/rebooted ;;
logger) ;;
apk) case " $* " in
	*" update "*) [ -d /packages ] && mkdir -p /var/cache/apk && /bin/cp /packages/APKINDEX* /var/cache/apk/ ;;
	*" fetch "*) shift; for p; do /bin/cp /packages/"$p"-[0-9]*.apk . || exit 1; done ;;
	*) exec /usr/bin/apk "$@" ;;
	esac ;;
*) exec /bin/busybox "$n" "$@" ;;
esac
"""
WRITES = ["cp", "mv", "rm", "ln", "mkdir", "rmdir", "tar", "chmod", "sync", "apk"]
MARKS = {f"etc/lcc-apply/{x}" for x in ("open", "undo", "back", "kept")}
POINTS = ("opt", "packages", "host", "box", "dev", "proc", "tmp")


PREFIX = "lcc-box-of-"


def folder() -> Path:
    """For one box, with the test run it belongs to in its name. /tmp is memory:
    what runs that were killed have left there goes."""
    for old in Path(tempfile.gettempdir()).glob(PREFIX + "*"):
        if not Path("/proc", old.name.removeprefix(PREFIX).split("-")[0]).exists():
            clear(old)
    return Path(tempfile.mkdtemp(prefix=f"{PREFIX}{os.getpid()}-"))


def clear(d: Path) -> None:
    subprocess.run(["chmod", "-R", "u+rwX", str(d)], check=False, stderr=subprocess.DEVNULL)
    shutil.rmtree(d, ignore_errors=True)


def ready() -> bool:
    return SYSTEM.is_dir() and PACKAGES.is_dir() and bool(shutil.which("bwrap"))


class Box:
    """What is different from SYSTEM lies in `upper`, as on a real router's
    flash: a file, or a mark (a device 0/0) that it is gone."""
    def __init__(self) -> None:
        self.dir = folder()
        self._paths()
        for d in (self.upper, self.shim):
            d.mkdir()
        for d in POINTS:
            (SYSTEM / d).mkdir(exist_ok=True)
        self.power_on()
        for n in [*WRITES, "reboot", "logger", "sleep"]:
            (self.shim / n).write_text(SHIM)
            (self.shim / n).chmod(0o755)

    def _paths(self) -> None:
        self.upper, self.shim, self.disk, self.tmp = (self.dir / x for x in ("upper", "shim", "disk", "tmp"))

    def twin(self) -> "Box":
        """Another one that is exactly as this is now."""
        out = Box.__new__(Box)
        out.dir = folder()
        shutil.rmtree(self.dir / "work", ignore_errors=True)
        subprocess.run(["cp", "-a", f"{self.dir}/.", str(out.dir)], check=True)
        out._paths()
        return out

    def close(self) -> None:
        clear(self.dir)

    def power_on(self) -> None:
        """What was in memory is gone."""
        shutil.rmtree(self.tmp, ignore_errors=True)
        (self.tmp / "cache/apk").mkdir(parents=True)
        (self.tmp / "run").mkdir()

    def write(self, name: str, text: str) -> None:
        p = self.upper / name.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def path(self, name: str) -> Path | None:
        """Where a file of the running system really lies."""
        name = name.lstrip("/")
        if os.path.lexists(self.upper / name):
            return None if gone(self.upper / name) else self.upper / name
        return SYSTEM / name if name in look(self.upper) else None

    def read(self, name: str) -> str | None:
        p = self.path(name)
        return p.read_text() if p else None

    def _system(self) -> list[str]:
        (self.dir / "work").mkdir(exist_ok=True)
        return [str(a) for a in (
            "bwrap", "--overlay-src", SYSTEM, "--overlay", self.upper, self.dir / "work", "/", "--dev", "/dev", "--proc", "/proc", "--bind", self.tmp, "/tmp",
            "--bind", self.dir, "/box", "--ro-bind", PACKAGES, "/packages", "--ro-bind", "/", "/host", "--unshare-all", "--die-with-parent", "--uid", "0", "--gid", "0",
            "--clearenv", "--setenv", "PATH", "/box/shim:/usr/sbin:/usr/bin:/sbin:/bin", "/bin/sh")]

    def sh(self, cmd: str, cut: int | None = None, count: bool = False, given: bytes | None = None, seconds: int = 20) -> subprocess.CompletedProcess:
        for f in ("cut", "log", "rebooted"):
            (self.shim / f).unlink(missing_ok=True)
        if count or cut:
            (self.shim / "cut").write_text(f"{cut or 0}\n")
            for old in self.dir.glob("disk*"):
                old.unlink() if old.is_symlink() else shutil.rmtree(old)
            subprocess.run(["cp", "-a", str(self.upper), str(self.dir / "disk.0")], check=True)
            self.disk.symlink_to("disk.0")
        r = subprocess.run([*self._system(), "-c", cmd], capture_output=True, input=given, timeout=seconds)
        subprocess.run(["chmod", "-R", "u+rwx", str(self.dir / "work")], check=False, stderr=subprocess.DEVNULL)
        shutil.rmtree(self.dir / "work", ignore_errors=True)
        return r

    def log(self) -> list[str]:
        p = self.shim / "log"
        return p.read_text(errors="replace").splitlines() if p.exists() else []

    @property
    def rebooted(self) -> bool:
        return (self.shim / "rebooted").exists()

    def lose(self, how: str, seed: int = 0) -> None:
        """The power is gone: of what was written since the last `sync` all is
        kept, nothing, or some files."""
        if how != "all":
            luck = random.Random(seed)
            marks = luck.random()
            disk = self.disk.resolve()
            names = sorted({str(p.relative_to(d)) for d in (self.upper, disk) for p in d.rglob("*") if p.is_symlink() or not p.is_dir()})
            for f in names:
                here, there = self.upper / f, disk / f
                # To rename is one thing: never only half of it.
                if how == "some" and (marks if f in MARKS else luck.random()) < 0.5:
                    continue
                if here.is_dir() and not here.is_symlink():
                    if os.path.lexists(there):                   # gone then, made again since
                        shutil.rmtree(here)
                elif os.path.lexists(here):
                    here.unlink()
                if os.path.lexists(there):
                    for up in reversed(here.relative_to(self.upper).parents):
                        if os.path.lexists(self.upper / up) and gone(self.upper / up):
                            (self.upper / up).unlink()
                    here.parent.mkdir(parents=True, exist_ok=True)
                    subprocess.run(["cp", "-a", str(there), str(here)], check=True) if gone(there) else shutil.copy2(there, here, follow_symlinks=False)
        self.power_on()


# Runs what lies in /box/ask, each by itself, as an SSH server would. It looks for the
# test run too: one that is killed while bwrap starts does not take it along.
SERVE = """
while [ -d /host/proc/$RUN ]; do
	for a in /box/ask/*.go; do
		[ -f "$a" ] || continue
		a=${a%.go}; /bin/rm "$a.go"
		( /bin/busybox setsid /bin/sh "$a.cmd" < "$a.in" > "$a.out" 2> "$a.err"; echo $? > "$a.rc" ) &
	done
	/box/shim/sleep 1
done
"""


class Running(Box):
    """One that stays up between two commands, and starts again when it is
    told to. `down` is a cable that is out."""
    def __init__(self) -> None:
        super().__init__()
        self.down, self.boots, self._n, self._lock = False, 0, 0, threading.Lock()
        (self.dir / "ask").mkdir()
        self._on()

    def _on(self) -> None:
        self.boots += 1
        (self.shim / "rebooted").unlink(missing_ok=True)
        self.proc = subprocess.Popen([*self._system(), "-c", "if [ -e /etc/rc.d/S01lcc-apply ]; then /etc/rc.d/S01lcc-apply boot; fi\n" + f"RUN={os.getpid()}" + SERVE], stdin=subprocess.DEVNULL, start_new_session=True)

    def off(self) -> None:
        self.proc.kill()
        self.proc.wait()
        for p in (self.dir / "ask").iterdir():
            p.unlink()
        subprocess.run(["chmod", "-R", "u+rwx", str(self.dir / "work")], check=False, stderr=subprocess.DEVNULL)
        shutil.rmtree(self.dir / "work", ignore_errors=True)
        self.power_on()

    def restart(self) -> None:
        self.off()
        self._on()

    def ask(self, cmd: str, given: bytes | None = None, seconds: float = 20) -> tuple[int, str, str] | None:
        """None if nobody answers."""
        with self._lock:
            # Whoever pulled the cable out also waits for the restart.
            if self.down:
                return None
            if self.rebooted:
                self.restart()
            self._n += 1
            a = self.dir / "ask" / str(self._n)
        a.with_suffix(".cmd").write_text(cmd)
        a.with_suffix(".in").write_bytes(given or b"")
        a.with_suffix(".go").touch()
        end = time.time() + seconds
        while time.time() < end and not self.rebooted:
            if a.with_suffix(".rc").exists() and a.with_suffix(".rc").read_text().strip():
                return int(a.with_suffix(".rc").read_text()), a.with_suffix(".out").read_text(), a.with_suffix(".err").read_text()
            time.sleep(0.02)
        return None

    def close(self) -> None:
        self.proc.kill()
        self.proc.wait()
        super().close()


def gone(p: Path) -> bool:
    return stat.S_ISCHR(p.lstat().st_mode)


TOPS = ("etc", "usr", "lib", "bin", "sbin", "www", "opt", "root")


def _all(root: Path) -> dict[str, str | None]:
    """Every file with its rights and content; None for one that is gone."""
    out: dict[str, str | None] = {}
    for top in TOPS:
        for d, folders, files in os.walk(root / top):
            for f in [*files, *(x for x in folders if (Path(d) / x).is_symlink())]:
                p = Path(d) / f
                out[str(p.relative_to(root))] = None if gone(p) else "-> " + os.readlink(p) if p.is_symlink() else \
                    f"{p.stat().st_mode & 0o7777:o} {hashlib.sha1(p.read_bytes()).hexdigest()}"
    return out


BELOW: dict[str, str | None] = {}


def look(upper: Path) -> dict[str, str]:
    """Every file of the system as it is with these changes."""
    if not BELOW:
        BELOW.update(_all(SYSTEM))
    out = dict(BELOW)
    for d, _, _ in os.walk(upper):
        if "user.overlay.opaque" in os.listxattr(d) and d != str(upper):          # emptied and made again
            rel = str(Path(d).relative_to(upper)) + "/"
            out = {k: v for k, v in out.items() if not k.startswith(rel)}
    return {k: v for k, v in (out | _all(upper)).items() if v is not None}


def make() -> None:
    """Once: the system out of the lab's router, and packages from OpenWrt."""
    from ..lab import vm
    r = vm.running(vm.CACHE / "running" / f"system-{os.getpid()}")
    new = CACHE / f"system-{os.getpid()}"
    new.mkdir()
    try:
        ssh = subprocess.Popen(["ssh", *vm.SSH_ARGS, "-i", str(vm.KEY), "-p", str(r.port), "root@127.0.0.1", "tar cz -C / bin sbin lib usr etc www root"], stdout=subprocess.PIPE)
        subprocess.run(["tar", "xz", "-C", str(new), "--no-same-owner"], stdin=ssh.stdout, check=True)
        if ssh.wait():
            raise RuntimeError("the system did not come over whole")
    finally:
        r.close()
    new.rename(SYSTEM)
    packages()


def packages() -> None:
    """The server's index and the packages that the tests install."""
    new = CACHE / f"packages-{os.getpid()}"
    with tempfile.TemporaryDirectory(dir=CACHE) as t:
        for d in (new, Path(t) / "upper", Path(t) / "work"):
            d.mkdir()
        # apk writes to its database, so the system gets a layer on top.
        subprocess.run(["bwrap", "--overlay-src", str(SYSTEM), "--overlay", f"{t}/upper", f"{t}/work", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
                        "--ro-bind", "/etc/resolv.conf", "/tmp/resolv.conf", "--bind", str(new), "/tmp/out", "--unshare-user", "--uid", "0", "--gid", "0", "/bin/sh", "-c",
                        f"mkdir /tmp/c && cd /tmp/out && apk --cache-dir /tmp/c update && apk --cache-dir /tmp/c fetch {' '.join(FETCH)} && cp /tmp/c/APKINDEX* ."],
                       check=True, capture_output=True)
        subprocess.run(["chmod", "-R", "u+rwx", t], check=True)          # the overlay's own folder is closed to its owner
    new.rename(PACKAGES)


if __name__ == "__main__":
    packages() if SYSTEM.is_dir() else make()
