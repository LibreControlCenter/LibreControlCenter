"""A home for the lab: a router, the controller as its own process, and the
git server it pushes to."""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from lcc import state
from lcc.load import load_facts, load_site
from lcc.render import render

from . import vm

# What the router changes by itself all the time.
OF_ITS_OWN = ("/etc/lcc/uci.was/", "/etc/lcc/own.was", "/etc/urandom.seed", "/etc/board.json", "/etc/apk/", "/etc/resolv.conf", "/etc/config/luci",
              "/etc/lcc/radius/", "/etc/config/ucitrack", "/etc/lcc-apply/")
# These alone: what lies beside them is ours.
LOGINS = "/etc/lcc/credentials"
RADIUS = "/etc/lcc/radius/radiusd.conf"


class Home:
    def __init__(self, tmp: Path, cold: bool = False, source: Path | None = None, ssh: list[str] | None = None, ap: bool = False, sw: bool = False, spare: bool = False) -> None:
        self.tmp, self.net, self.source, self.proc = tmp, vm.Internet(), source, None
        self.more, self.token = [], None
        self.ssh = ssh or vm.SSH_ARGS
        self.router = vm.running(vm.CACHE / "running" / f"{os.getpid()}-{tmp.name}", cold, trunk := vm.free_port() if ap or sw else None)
        beside = lambda what: vm.CACHE / "running" / f"{os.getpid()}-{tmp.name}-{what}"   # noqa: E731
        self.sw = vm.between(self.router, beside("sw"), trunk, trunk := vm.free_port()) if sw else None
        self.ap = vm.beside(self.router, beside("ap"), trunk, spare) if ap else None
        vm.make_site(tmp / "first" / "lab", self.router.port, self.net.url)
        self.git(tmp / "first", "init", "-q", "-b", "main")
        self.git(tmp / "first", "add", ".")
        self.git(tmp / "first", "commit", "-qm", "start")
        self.git(tmp, "clone", "-q", "--bare", "first", "server.git")
        self.git(tmp, "clone", "-q", "server.git", "sites")
        self.site = tmp / "sites" / "lab"
        state.record(self.site, ["gw"], state.head(self.site))        # the image has exactly this
        self.git(tmp / "sites", "push", "-q", "origin", "refs/lcc/*:refs/lcc/*")
        self.serve()

    @staticmethod
    def git(d: Path, *args: str) -> str:
        return subprocess.run(["git", "-C", str(d), "-c", "user.name=t", "-c", "user.email=t@t", *args], check=True, capture_output=True, text=True).stdout.strip()

    # --- the controller ---
    def serve(self) -> None:
        self.port = vm.free_port()
        cmd = [sys.executable, "-m", "lcc.cli", "serve", str(self.tmp / "sites"), "--listen", f"127.0.0.1:{self.port}", "--ssh-key", str(vm.KEY),
               *(f"--ssh-arg={a}" for a in self.ssh), "--git-push", "--monitor-interval", "5", "--data", str(self.tmp / "data"), *self.more]
        env = os.environ | ({"PYTHONPATH": str(self.source)} if self.source else {})
        self.proc = subprocess.Popen(cmd, stdout=open(self.tmp / "serve.log", "a"), stderr=subprocess.STDOUT, env=env, start_new_session=True)
        end = time.time() + 30
        while time.time() < end:
            try:
                self.api("GET", "")
                return
            except OSError:
                time.sleep(0.3)
        raise RuntimeError("the controller does not start: " + (self.tmp / "serve.log").read_text()[-800:])

    def kill(self) -> None:
        """The controller and everything it has running, at once."""
        if self.proc and self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGKILL)
            self.proc.wait()

    def api(self, method: str, path: str, body: object = None, seconds: float = 60, full: bool = False) -> dict:
        url = f"http://127.0.0.1:{self.port}/api/" + (path if full else f"sites/lab{path}")
        q = urllib.request.Request(url, method=method, data=None if body is None else json.dumps(body).encode(), headers={"content-type": "application/json"} | ({"authorization": f"Bearer {self.token}"} if self.token else {}))
        try:
            with urllib.request.urlopen(q, timeout=seconds) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            raise AssertionError(f"{method} {path}: {e.code} {e.read().decode()[:400]}") from None

    def change(self, *, gw: dict | None = None, **clients: dict) -> None:
        """Clients to add, and what is different about the router."""
        ops = [{"op": "put", "collection": "clients", "key": k, "value": v} for k, v in clients.items()]
        if gw:
            now = next(d for d in self.api("GET", "")["devices"] if d["name"] == "gw")
            ops.append({"op": "put", "collection": "devices", "key": "gw", "value": {k: v for k, v in (now | gw).items() if k != "name"}})
        self.api("POST", "/changes", {"ops": ops, "message": "lab"})

    def add_access_point(self) -> None:
        """It is on its cable already; now the site knows it."""
        ap = vm.ap_device(self.router.ap_port)
        self.api("POST", "/changes", {"message": "lab", "ops": [{"op": "put", "collection": "devices", "key": "ap", "value": {k: v for k, v in ap.items() if k != "name"}}]})
        self.change(gw={"ports": {"eth0": "lan", "eth2": {"untagged": "lan", "tagged": ["things", "visitors"]}}})

    def add_switch(self) -> None:
        sw = vm.switch_device(self.sw.port)
        self.api("POST", "/changes", {"message": "lab", "ops": [{"op": "put", "collection": "devices", "key": "sw", "value": {k: v for k, v in sw.items() if k != "name"}}]})

    def start(self) -> str:
        return self.api("POST", "/apply", {})["id"]

    def ended(self, job: str, seconds: float = 600) -> dict:
        end = time.time() + seconds
        while time.time() < end:
            j = self.api("GET", f"jobs/{job}?log=1", full=True)
            if j["state"] != "running":
                if "has not come back" in j["log"]:
                    j["log"] += "".join(m.why_silent() for m in (self.router, self.ap, self.sw) if m)
                return j
            time.sleep(1)
        raise AssertionError("the apply never ends")

    def apply(self) -> dict:
        return self.ended(self.start())

    # --- the router ---
    def files(self) -> dict[str, str]:
        out = self.router.ssh("find /etc /usr/share/lcc /usr/share/rpcd/acl.d /usr/libexec/lcc* /usr/sbin/lcc* /usr/bin/lcc* \\( -type f -o -type l \\) 2>/dev/null | sort | while read -r f; do "
                              "[ -L \"$f\" ] && echo \"$(readlink \"$f\") $f\" || sha256sum \"$f\"; done", 120)
        got = dict(reversed(line.split(maxsplit=1)) for line in out.splitlines() if line.strip())
        return {k: v for k, v in got.items() if k == RADIUS or not k.startswith(OF_ITS_OWN) and k != LOGINS}

    def wanted(self) -> dict[str, str]:
        """The hash of every file as the site has it now, for `files` to be compared with."""
        import hashlib
        site = load_site(self.site, None)
        return {f.dest: hashlib.sha256(f.content.encode()).hexdigest() for f in render(site, "gw", load_facts(self.site).get("gw"))}

    def packages(self) -> list[str]:
        return sorted(self.router.ssh("apk info").split())

    def probe(self, **who) -> dict[str, bool]:
        return self.router.probe(self.net.url, **who)

    def close(self) -> None:
        self.kill()
        self.router.close()
        for r in (self.ap, self.sw):
            if r:
                r.close()
        self.net.dead()


def differs(a: dict[str, str], b: dict[str, str]) -> list[str]:
    return sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))


def released(tmp: Path, version: str) -> Path:
    """The code of a version that was released, all but the fonts."""
    import tarfile
    with tarfile.open(vm.REPO / "tests/versions" / version / "lcc.tar.gz") as t:
        t.extractall(tmp / version, filter="data")
    return tmp / version / "src"


def broken_version(tmp: Path, name: str, *mistakes: tuple[str, str]) -> Path:
    """This controller with a mistake in one of the files it puts on routers."""
    out = tmp / "broken"
    shutil.copytree(vm.REPO / "src" / "lcc", out / "lcc", ignore=shutil.ignore_patterns("__pycache__"))
    p = out / "lcc" / "files" / name
    text = p.read_text()
    for old, new in mistakes:
        assert old in text
        text = text.replace(old, new)
    p.write_text(text)
    return out
