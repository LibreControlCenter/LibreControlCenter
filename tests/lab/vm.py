"""A virtual OpenWrt router to break on purpose.

It is prepared once (packages, simulated radios, LCC's configuration) and kept
as an image with a running machine in it; each test gets a copy of its own that
goes on from there within seconds. Everything stays on this computer: the
router is reached at a forwarded port of 127.0.0.1 only, with a key made here,
and its networks (10.77.x and 10.78.0.x) are none that a home uses by default.

    eth0  lan, where the controller is (10.77.10.2 on this computer's side)
    eth1  wan, "the internet" is this computer at 10.78.0.2
    third simulated radio: the Wi-Fi client of the probe

An access point is a second machine on a cable of its own to the router (eth2
there, eth0 here), and reached through it. Each has air of its own: somebody
can join either, but not walk from one to the other.
"""
from __future__ import annotations

import fcntl
import hashlib
import http.server
import inspect
import json
import os
import random
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

from ruamel.yaml import YAML

VERSION = "25.12.7"
IMAGE = f"openwrt-{VERSION}-x86-64-generic-ext4-combined.img"
SHA256 = "968ef1e1c9aaa312048a13f175c9fe98de758b304fffa08cb9e61e182fca4821"      # of the .gz
URL = f"https://downloads.openwrt.org/releases/{VERSION}/targets/x86/64/{IMAGE}.gz"

HERE = Path(__file__).parent
REPO = HERE.parent.parent
CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "lcc-lab"
KEY = CACHE / "id_lab"
LAN, WAN = "10.77.10", "10.78.0"
AP, SWITCH = f"{LAN}.4", f"{LAN}.5"
KVM = os.access("/dev/kvm", os.W_OK)          # without it everything takes several times as long
DEADMAN = 60 if KVM else 120
SSH_ARGS = ["-oStrictHostKeyChecking=no", "-oUserKnownHostsFile=/dev/null", "-oLogLevel=ERROR", "-oConnectTimeout=6",
            "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oServerAliveInterval=5", "-oServerAliveCountMax=3"]
PACKAGES = ["kmod-mac80211-hwsim", "wifi-scripts", "iw", "iwinfo", "kmod-nft-netdev"]          # not what the check needs: an apply brings that
# QEMU hands out addresses itself, and first. Only the router may.
RC_LOCAL = """nft add table netdev lab
nft add chain netdev lab in '{ type filter hook ingress device eth0 priority 0; policy accept; }'
nft add rule netdev lab in udp sport 67 drop
exit 0
"""


def free_port() -> int:
    """Below the ones the system hands out by itself, so nobody else gets it
    before the machine is up."""
    while True:
        port = random.randrange(12000, 32000)
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            try:
                tcp.bind(("127.0.0.1", port))
                udp.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue


def sh(*args: str, **k) -> subprocess.CompletedProcess:
    return subprocess.run([str(a) for a in args], check=True, capture_output=True, text=True, **k)


class Internet:
    """What the router and its clients take for the internet: a page here,
    and beside it what is in `files`.
    `dead()` is a line that is up and leads nowhere."""
    def __init__(self) -> None:
        files = self.files = {}

        class Page(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                said = files.get(self.path, b"ok\n")
                self.send_response(200)
                self.send_header("Content-Length", str(len(said)))
                self.end_headers()
                self.wfile.write(said)

            do_HEAD = do_GET  # noqa: N815

            def log_message(self, *a) -> None:
                pass
        self.page, self.port, self.server = Page, free_port(), None
        self.back()

    def back(self) -> None:
        if self.server is None:
            self.server = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), self.page)
            threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def dead(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    @property
    def url(self) -> str:
        return f"http://{WAN}.2:{self.port}/"


class Broker:
    """As much of an MQTT broker as our own programs need: it takes what they
    send and keeps it in `got`, topic by topic."""
    def __init__(self) -> None:
        self.port, self.got, self.order, self.listen = free_port(), {}, [], []
        self.sock = socket.create_server(("127.0.0.1", self.port))
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._talk, args=(c,), daemon=True).start()

    def _talk(self, c: socket.socket) -> None:
        f = c.makefile("rb")
        try:
            while head := f.read(1):
                size, shift = 0, 0
                while True:
                    b = f.read(1)[0]
                    size, shift = size | (b & 127) << shift, shift + 7
                    if b < 128:
                        break
                body, kind = f.read(size), head[0] >> 4
                if kind == 1:
                    c.sendall(b"\x20\x02\x00\x00")
                elif kind == 3:
                    n = int.from_bytes(body[:2]) + 2
                    topic, rest = body[2:n].decode(), body[n:]
                    if head[0] & 6:
                        c.sendall(b"\x40\x02" + rest[:2])
                        rest = rest[2:]
                    self.got[topic] = rest.decode()
                    self.order.append(topic)
                elif kind == 8:
                    c.sendall(b"\x90\x03" + body[:2] + b"\x01")
                    self.listen.append(c)
                elif kind == 12:
                    c.sendall(b"\xd0\x00")
        except (OSError, IndexError):
            pass
        finally:
            c.close()

    def send(self, topic: str, word: str) -> None:
        """To everybody who listens to anything."""
        what = len(topic).to_bytes(2) + topic.encode() + word.encode()
        for c in list(self.listen):
            try:
                c.sendall(b"\x30" + bytes([len(what)]) + what)       # shorter than 128 bytes
            except OSError:
                self.listen.remove(c)

    def close(self) -> None:
        self.sock.close()


def overlay(disk: Path, raw: Path) -> None:
    """A disk that starts as `raw` and keeps only what changes. QEMU makes it
    itself: qemu-img is a package of its own and not everywhere."""
    size = raw.stat().st_size
    disk.touch()
    steps = [("qmp_capabilities", {}),
             ("blockdev-create", {"job-id": "file", "options": {"driver": "file", "filename": str(disk), "size": 0}}),
             ("blockdev-add", {"driver": "file", "filename": str(disk), "node-name": "f"}),
             ("blockdev-create", {"job-id": "disk", "options": {"driver": "qcow2", "file": "f", "size": size, "backing-file": str(raw), "backing-fmt": "raw"}})]
    p = subprocess.Popen(["qemu-system-x86_64", "-machine", "none", "-nodefaults", "-display", "none", "-qmp", "stdio"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(what: str, args: dict) -> object:
        p.stdin.write(json.dumps({"execute": what, "arguments": args}) + "\n")
        p.stdin.flush()
        for line in p.stdout:
            x = json.loads(line)
            if "error" in x:
                raise RuntimeError(f"{what}: {x['error']}")
            if "return" in x:
                return x["return"]
        raise RuntimeError(f"{what}: QEMU ended")
    try:
        for what, args in steps:
            ask(what, args)
            while "job-id" in args:
                job = next(j for j in ask("query-jobs", {}) if j["id"] == args["job-id"])
                if job["status"] == "concluded":
                    if job.get("error"):
                        raise RuntimeError(job["error"])
                    ask("job-dismiss", {"id": job["id"]})
                    break
                time.sleep(0.05)
        ask("quit", {})
        p.wait(20)
    finally:
        p.kill()
        p.wait()


def key() -> str:
    CACHE.mkdir(parents=True, exist_ok=True)
    if not KEY.exists():
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "lcc-lab", "-f", KEY)
    return KEY.with_suffix(".pub").read_text().strip()


def make_site(folder: Path, port: int, url: str) -> Path:
    """The demo site on the lab's networks and radios, without what needs the
    real internet, and with band steering, as many homes have it."""
    y = YAML()
    text = (REPO / "examples" / "demo" / "site.yml").read_text().replace("192.168.10.", f"{LAN}.").replace("192.168.20.", "10.77.20.").replace("192.168.30.", "10.77.30.")
    d = y.load(text)
    d["name"] = folder.name
    d.pop("threat_blocking", None)
    d["access"]["ssh_keys"] = [key()]
    d["packages"]["gateway"]["install"] += ["usteer", "mosquitto-client-nossl"]
    d["apply"] = {"deadman_seconds": DEADMAN, "confirm_seconds": 40, "internet_check_url": url}
    gw = next(x for x in d["devices"] if x["role"] == "gateway")
    gw["ports"] = {"eth0": "lan"}
    gw["wan"] = {"port": "eth1"}
    gw["connect"] = {"host": "127.0.0.1", "port": port}
    gw["radios"] = {"2g": {"path": "virtual/mac80211_hwsim/hwsim0"}, "5g": {"path": "virtual/mac80211_hwsim/hwsim1"}}
    d["devices"] = [gw]
    for w in d["wifi"]["wlans"]:
        w.pop("initially_disabled", None)
        w.pop("toggle", None)
    folder.mkdir(parents=True)
    with open(folder / "site.yml", "w") as f:
        y.dump(d, f)
    shutil.copy(REPO / "examples" / "demo" / "secrets.yml", folder / "secrets.yml")
    return folder


# The Wi-Fi is up, names are served, our listener has introduced itself to every
# Wi-Fi, and no program was replaced for
# three seconds.
SETTLED = r"""
now() {
	ubus call network.wireless status | grep -qE '"(up": false|pending": true)' && return 1
	n=0; for o in $(ubus list | grep '^hostapd\.'); do ubus call $o get_status | grep -q '"ENABLED"' || return 1; n=$((n+1)); done
	[ $n -ge 5 ] && pidof dnsmasq >/dev/null || return 1
	b=$(pgrep -o -f "share/lcc/[b]ridge.uc"); [ -z "$b" ] || old $b || logread | awk '/lcc-bridge: started/ {n=0} /lcc-bridge: watching/ {n++} END {exit n < 5}' || return 1
	pidof hostapd wpa_supplicant dnsmasq usteerd odhcpd netifd; echo $b
}
# For a minute already: what it said at its start may be gone from the log.
old() { [ $(($(cut -d. -f1 /proc/uptime) - $(cut -d' ' -f22 /proc/$1/stat) / 100)) -gt 60 ]; }
was=; same=0; end=$(($(cut -d. -f1 /proc/uptime) + 110))
while [ $(cut -d. -f1 /proc/uptime) -lt $end ]; do
	is=$(now) && [ "$is" = "$was" ] && same=$((same+1)) || same=0
	[ $same -ge 3 ] && { echo settled; exit; }
	was=$is; sleep 1
done
echo "now: $is"; for o in $(ubus list | grep '^hostapd\.'); do echo "$o $(ubus call $o get_status | grep status)"; done; ubus call network.wireless status | grep -E '"(up|pending)'; logread | tail -n 25 | cut -c12-150
"""


class Router:
    """One machine. Made by `running()`, thrown away with `close()`."""
    def __init__(self, folder: Path, port: int | None = None) -> None:
        self.folder, self.port, self.proc = folder, port or free_port(), None
        self.disk, self.mon = folder / "disk.qcow2", folder / "mon"
        self.ap_port, self.vpn_port, self.cables = free_port(), free_port(), None      # where an access point behind it answers; other network cards than usual

    def start(self, first: bool = False, snapshot: str | None = None, trunk: int | None = None, wait: bool = True) -> None:
        net = "192.168.1" if first else LAN
        lan = f"user,id=lan,net={net}.0/24,host={net}.2,dhcpstart={net}.200,hostfwd=tcp:127.0.0.1:{self.port}-{net}.1:22"
        usual = ["-netdev", lan, "-device", "virtio-net-pci,netdev=lan",
                 "-netdev", f"user,id=wan,net={WAN}.0/24,host={WAN}.2,dhcpstart={WAN}.50,hostfwd=udp:127.0.0.1:{self.vpn_port}-:51820", "-device", "virtio-net-pci,netdev=wan,id=wan"]
        if trunk:
            usual[1] += f",hostfwd=tcp:127.0.0.1:{self.ap_port}-{AP}:22"
            usual += ["-netdev", f"socket,id=trunk,listen=127.0.0.1:{trunk}", "-device", "virtio-net-pci,netdev=trunk,mac=52:54:00:12:34:58"]
        self.mon.unlink(missing_ok=True)
        cmd = ["qemu-system-x86_64", "-m", "256", "-smp", "2", "-display", "none", "-monitor", f"unix:{self.mon},server,nowait",
               "-serial", f"file:{self.folder / 'console.log'}", "-drive", f"file={self.disk},format=qcow2,if=virtio,cache=writeback",
               *(self.cables or usual)]
        if KVM:
            cmd += ["-enable-kvm", "-cpu", "host"]
        if first:
            cmd += ["-no-reboot"]
        if snapshot:
            cmd += ["-loadvm", snapshot]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=open(self.folder / "qemu.err", "w"))
        if wait:
            self.wait(first=first)

    def why_silent(self) -> str:
        """For one that does not answer any more: whether the machine runs, where its processors are, and what it said last."""
        out = [f"\n{self.folder.name}: ended with {self.proc.poll()}" if self.proc.poll() is not None else f"\n{self.folder.name}: runs"]
        try:
            for ask in ("info status", "info cpus", "cpu 0", "info registers", "cpu 1", "info registers", "info usernet"):
                out.append("\n".join(x for x in self.monitor(ask, 10).splitlines() if "\x1b" not in x and (not ask.endswith("registers") or "RIP" in x)))
        except OSError as e:
            out.append(f"its monitor: {e}")
        return "\n".join(out)[-3000:] + "\n" + (self.folder / "console.log").read_text(errors="replace")[-2500:]

    def monitor(self, line: str, seconds: float = 120) -> str:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(seconds)
            s.connect(str(self.mon))

            def until() -> str:
                got = b""
                while not got.endswith(b"(qemu) "):
                    x = s.recv(65536)
                    if not x:
                        break
                    got += x
                return got.decode(errors="replace")
            until()
            s.sendall(line.encode() + b"\n")
            return until()

    def ssh(self, cmd: str, seconds: float = 60, check: bool = True, given: str | None = None) -> str:
        r = subprocess.run([*self._ssh, cmd],
                           capture_output=True, text=True, timeout=seconds, **({"input": given} if given is not None else {"stdin": subprocess.DEVNULL}))
        if check and r.returncode:
            raise RuntimeError(f"{cmd!r}: {r.returncode} {r.stderr.strip()} {r.stdout.strip()}"[:900])
        return r.stdout

    def wait(self, seconds: float = 240, first: bool = False) -> None:
        end = time.time() + seconds
        while time.time() < end:
            if self.proc and self.proc.poll() is not None:
                raise RuntimeError(f"the machine ended ({self.proc.returncode}): " + (self.folder / "qemu.err").read_text()[-600:])
            try:
                self.ssh("true", 12)
                return
            except (RuntimeError, subprocess.TimeoutExpired):
                time.sleep(1.5)
        raise RuntimeError("no SSH: " + (self.folder / "console.log").read_text(errors="replace")[-600:])

    def settled(self, seconds: float = 120) -> None:
        """Until everything that should run does, and has stopped changing."""
        self.wait(seconds)
        said = self.ssh(SETTLED, seconds + 30, check=False)
        if "settled" not in said:
            raise RuntimeError("the router does not settle: " + said[-3000:])

    def probe(self, url: str, ssid: str = "Demo", key: str = "demo-main-key", how: str = "sae", net: str = LAN) -> dict[str, bool]:
        """What somebody who joins now can do. The script goes along each
        time and leaves nothing in the router's storage."""
        for _ in range(3):
            out = self.ssh(f"cat > /tmp/probe.sh; sh /tmp/probe.sh {url} {ssid} {key} {how} {net}", 150, check=False, given=(HERE / "probe.sh").read_text())
            if out.strip():
                break
            time.sleep(5)                # nobody was asked: a busy computer did not get us to the router
        else:
            raise RuntimeError("the probe did not run, there was no SSH")
        got = {w[0]: w[1] == "ok" for w in (line.split() for line in out.splitlines()) if len(w) == 2 and w[1] in ("ok", "no")}
        self.why = next((x[5:] for x in out.splitlines() if x.startswith("why: ")), "")
        return got

    def stay(self, ssid: str = "Demo", key: str = "demo-main-key", how: str = "") -> None:
        """Somebody comes into the Wi-Fi and stays."""
        said = self.ssh(f"cat > /tmp/stay.sh; sh /tmp/stay.sh {ssid} {key} {how}", 60, check=False, given=(HERE / "stay.sh").read_text())
        if said.strip() != "in":
            raise RuntimeError("the one who stays does not get in: " + said[-400:])

    def fetch(self, *packages: str) -> None:
        """OpenWrt's server does not always answer at once, and not every list it has is needed."""
        self.ssh(f"for i in 1 2 3 4 5 6 7 8; do apk update >/dev/null; apk add {' '.join(packages)} >/dev/null && exit; sleep 10; done; exit 1", 600)

    def boot_id(self) -> str:
        return self.ssh("cat /proc/sys/kernel/random/boot_id").strip()

    def image(self, out: Path, version: str) -> None:
        """Its whole disk as new firmware of that version. It cannot be used any more afterwards."""
        self.ssh(f"sed -i \"s/^DISTRIB_RELEASE=.*/DISTRIB_RELEASE='{version}'/\" /etc/openwrt_release; rm -rf /etc/lcc-apply; sync; echo s > /proc/sysrq-trigger; echo u > /proc/sysrq-trigger; sleep 2")
        with open(out, "wb") as f:
            subprocess.run([*self._ssh, "gzip -1 -c /dev/vda"], stdout=f, stdin=subprocess.DEVNULL, check=True, timeout=300)

    def put(self, file: Path, dest: str) -> None:
        with open(file, "rb") as f:
            subprocess.run([*self._ssh, f"cat > {dest}"], stdin=f, check=True, timeout=300)

    @property
    def _ssh(self) -> list[str]:
        return ["ssh", *SSH_ARGS, "-i", str(KEY), "-oBatchMode=yes", "-p", str(self.port), "root@127.0.0.1"]

    def power_cut(self, wait: bool = True) -> None:
        """At once, with whatever was not written yet lost."""
        self.monitor("system_reset")
        if wait:
            time.sleep(4)
            self.wait()

    def reboot(self) -> None:
        was = self.boot_id()
        self.ssh("(sleep 1; reboot) >/dev/null 2>&1 &", check=False)
        self.rebooted(was)

    def rebooted(self, was: str, seconds: float = 400) -> None:
        end = time.time() + seconds
        while time.time() < end:
            try:
                if self.boot_id() != was:
                    return
            except (RuntimeError, subprocess.TimeoutExpired):
                pass
            time.sleep(3)
        raise RuntimeError("it did not restart")

    def cable(self, up: bool) -> None:
        """The cable to the internet."""
        self.monitor(f"set_link wan {'on' if up else 'off'}")

    def close(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        shutil.rmtree(self.folder, ignore_errors=True)


def ssh_for_lcc():
    from lcc.transport import Ssh
    return Ssh(str(KEY), list(SSH_ARGS))


# --- the prepared images ---------------------------------------------------------------

def _digest(*parts: bytes) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.hexdigest()[:12]


def _raw(say) -> Path:
    raw = CACHE / IMAGE
    if not raw.exists():
        say("fetching OpenWrt")
        sh("curl", "-fsSL", "--retry", "4", "--retry-all-errors", "-o", f"{raw}.gz", URL)
        if hashlib.sha256(Path(f"{raw}.gz").read_bytes()).hexdigest() != SHA256:
            raise RuntimeError("the image is not the one expected")
        sh("gunzip", "-f", f"{raw}.gz")
    return raw


def _base(say) -> Path:
    """OpenWrt with LCC's first contact done, the packages and three radios.
    New with each version: one kept from an older has things on it that this one never brought."""
    import lcc
    from lcc.load import load_site
    from lcc.transport import bootstrap
    out = CACHE / f"base-{_digest(VERSION.encode(), ' '.join(PACKAGES).encode(), RC_LOCAL.encode(), key().encode(), inspect.getsource(make_site).encode(), str(DEADMAN).encode(), lcc.__version__.encode())}.qcow2"
    if out.exists():
        return out
    raw = _raw(say)
    work = CACHE / f"work-{os.getpid()}"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    r = Router(work)
    try:
        overlay(r.disk, raw)
        say("first contact")
        r.start(first=True)
        site = load_site(make_site(work / "contact" / "lab", r.port, "http://unused/"), None)
        got = bootstrap(site, "gw", "127.0.0.1", r.port)
        if not got.ok:
            raise RuntimeError(got.log[-1500:])
        r.proc.wait(120)
        say("packages")
        r.start()
        r.fetch(*PACKAGES)
        r.ssh("echo 'mac80211_hwsim radios=3' > /etc/modules.d/mac80211-hwsim && cat > /etc/rc.local && sync", 400, given=RC_LOCAL)
        r.reboot()
        say("the first apply")
        net = Internet()
        try:
            _apply(r, work / "first" / "lab", net.url)
        finally:
            net.dead()
        r.ssh("sync; poweroff", check=False)
        r.proc.wait(120)
        shutil.move(r.disk, out)
    finally:
        r.close()
    return out


def access_point(say=print) -> Path:
    """An access point after first contact, not applied to yet, with radios."""
    from lcc.load import load_site
    from lcc.transport import bootstrap
    with open(CACHE / "lock", "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        out = CACHE / f"ap-{_digest(VERSION.encode(), ' '.join(PACKAGES).encode(), key().encode(), inspect.getsource(access_point).encode())}.qcow2"
        if out.exists():
            return out
        raw, work = _raw(say), CACHE / f"work-{os.getpid()}"
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir()
        r = Router(work)
        try:
            overlay(r.disk, raw)
            r.start(first=True)
            folder = make_site(work / "contact" / "lab", r.port, "http://unused/")
            y = YAML()
            d = y.load(folder / "site.yml")
            d["devices"].append(ap_device(0))
            y.dump(d, folder / "site.yml")
            got = bootstrap(load_site(folder, None), "ap", "127.0.0.1", r.port)
            if not got.ok:
                raise RuntimeError(got.log[-1500:])
            r.proc.wait(120)
            # QEMU takes the gateway's place for as long as it fetches.
            r.cables = ["-netdev", f"user,id=lan,net={LAN}.0/24,host={LAN}.1,dns={LAN}.3,dhcpstart={LAN}.200,hostfwd=tcp:127.0.0.1:{r.port}-{AP}:22",
                        "-device", "virtio-net-pci,netdev=lan,mac=52:54:00:12:35:01"]
            r.start()
            r.ssh(f"echo nameserver {LAN}.3 > /tmp/resolv.conf")
            r.fetch(*PACKAGES, "ip-tiny", "kmod-veth", "wireguard-tools")
            r.ssh("echo 'mac80211_hwsim radios=3' > /etc/modules.d/mac80211-hwsim && sync", 400)
            r.ssh("sync; poweroff", check=False)
            r.proc.wait(120)
            shutil.move(r.disk, out)
        finally:
            r.close()
        return out


def ap_device(port: int) -> dict:
    return {"name": "ap", "role": "ap", "address": AP, "ports": {"eth0": {"untagged": "lan", "tagged": ["things", "visitors"]}},
            "connect": {"host": "127.0.0.1", "port": port or 1},
            "radios": {"2g": {"path": "virtual/mac80211_hwsim/hwsim0"}, "5g": {"path": "virtual/mac80211_hwsim/hwsim1"}}}


# What the images for switches come without, and what a PC's image has.
NOT_ON_A_SWITCH = "dnsmasq odhcpd-ipv6only ppp ppp-mod-pppoe luci luci-ssl uhttpd uhttpd-mod-ubus ucode-mod-rtnl"


def switch(say=print) -> Path:
    """A switch after first contact, not applied to yet, with as little on it
    as OpenWrt puts on one. What it needs it has to fetch."""
    from lcc.load import load_site
    from lcc.transport import bootstrap
    with open(CACHE / "lock", "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        out = CACHE / f"switch-{_digest(VERSION.encode(), NOT_ON_A_SWITCH.encode(), key().encode(), inspect.getsource(switch).encode(), (REPO / 'src/lcc/ansible/bootstrap.yml').read_bytes())}.qcow2"
        if out.exists():
            return out
        raw, work = _raw(say), CACHE / f"work-{os.getpid()}"
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir()
        r = Router(work)
        try:
            overlay(r.disk, raw)
            r.start(first=True)
            r.ssh(f"for p in {NOT_ON_A_SWITCH}; do apk info -e $p; done | xargs apk del --no-network -r >/dev/null; rm -f /etc/config/dhcp /etc/config/uhttpd; ! pidof dnsmasq", 120)
            folder = make_site(work / "contact" / "lab", r.port, "http://unused/")
            y = YAML()
            d = y.load(folder / "site.yml")
            d["devices"].append(switch_device(0))
            y.dump(d, folder / "site.yml")
            got = bootstrap(load_site(folder, None), "sw", "127.0.0.1", r.port)
            if not got.ok:
                raise RuntimeError(got.log[-1500:])
            r.proc.wait(120)
            for old in CACHE.glob("switch-*.qcow2"):
                old.unlink()
            shutil.move(r.disk, out)
        finally:
            r.close()
        return out


def switch_device(port: int) -> dict:
    return {"name": "sw", "role": "switch", "address": SWITCH, "ports": {"eth0": {"untagged": "lan", "tagged": ["things"]}, "eth1": {"untagged": "lan", "tagged": ["things"]}, "eth2": "things"},
            "connect": {"host": "127.0.0.1", "port": port or 1}}


def between(gw: Router, folder: Path, trunk: int, further: int) -> Router:
    """A switch on the cable from the router, with a cable for somebody else."""
    folder.mkdir(parents=True, exist_ok=True)
    r = Router(folder)
    gw.monitor(f"hostfwd_add lan tcp:127.0.0.1:{r.port}-{SWITCH}:22")
    sh("cp", "--reflink=auto", switch(lambda _: None), r.disk)
    r.cables = ["-netdev", f"socket,id=lan,connect=127.0.0.1:{trunk}", "-device", "virtio-net-pci,netdev=lan,mac=52:54:00:12:36:01",
                "-netdev", f"socket,id=next,listen=127.0.0.1:{further}", "-device", "virtio-net-pci,netdev=next,mac=52:54:00:12:36:02",
                "-netdev", "hubport,id=desk,hubid=7", "-device", "virtio-net-pci,netdev=desk,mac=52:54:00:12:36:03"]
    r.start(wait=False)
    # QEMU says nothing about a cable nobody holds the other end of, and never tries again.
    # Looked up, for the first who connects is the one on the cable.
    end = time.time() + 20
    while f"0100007F:{further:04X} 00000000:0000 0A" not in Path("/proc/net/tcp").read_text():
        if time.time() > end or r.proc.poll() is not None:
            raise RuntimeError("the switch does not hold out its cable: " + (folder / "qemu.err").read_text()[-600:])
        time.sleep(.05)
    return r


def away(folder: Path, port: int) -> Router:
    """Somebody on the road, for whom 10.77.10.1:<port of this computer> is
    the home's address on the internet."""
    folder.mkdir(parents=True, exist_ok=True)
    r = Router(folder, port)
    sh("cp", "--reflink=auto", access_point(lambda _: None), r.disk)
    r.cables = ["-netdev", f"user,id=lan,net={LAN}.0/24,host={LAN}.1,dns={LAN}.3,dhcpstart={LAN}.200,hostfwd=tcp:127.0.0.1:{port}-{AP}:22",
                "-device", "virtio-net-pci,netdev=lan,mac=52:54:00:12:35:02"]
    r.start()
    return r


def beside(gw: Router, folder: Path, trunk: int, spare: bool = False) -> Router:
    """An access point on the cable from the router. As a spare one it also
    has a cable to the internet, and one we get to it over while the router is
    off: `side_port`, the port eth2."""
    folder.mkdir(parents=True, exist_ok=True)
    r = Router(folder, gw.ap_port)
    sh("cp", "--reflink=auto", access_point(lambda _: None), r.disk)
    r.cables = ["-netdev", f"socket,id=lan,connect=127.0.0.1:{trunk}", "-device", "virtio-net-pci,netdev=lan,mac=52:54:00:12:35:01"]
    if spare:
        r.side_port = free_port()
        r.cables += ["-netdev", f"user,id=wan,net={WAN}.0/24,host={WAN}.2,dhcpstart={WAN}.50", "-device", "virtio-net-pci,netdev=wan,id=wan,mac=52:54:00:12:35:03",
                     "-netdev", f"user,id=side,net={LAN}.0/24,host={LAN}.6,dns={LAN}.7,dhcpstart={LAN}.210,hostfwd=tcp:127.0.0.1:{r.side_port}-{AP}:22",
                     "-device", "virtio-net-pci,netdev=side,mac=52:54:00:12:35:04"]
    r.start(wait=False)                    # until the router lets it in, nobody gets there
    return r


def _apply(r: Router, folder: Path, url: str) -> None:
    from lcc.load import load_facts, load_site
    from lcc.transport import gather_facts, push
    site = load_site(make_site(folder, r.port, url), None)
    # This is no test yet, and a busy machine may be too slow for it the first time.
    for again in (True, False):
        got = gather_facts(site, ["gw"], folder / "facts", ssh_for_lcc())
        if got.ok:
            got = push(site, ["gw"], load_facts(folder), ssh_for_lcc(), check=False)
        if got.ok:
            return
        if not again or "It took longer than" not in got.log:
            raise RuntimeError(got.log[-3000:])
        time.sleep(20)
        r.wait()


def golden(say=print) -> Path:
    """The prepared image of this version. One process makes it, the others wait."""
    CACHE.mkdir(parents=True, exist_ok=True)
    with open(CACHE / "lock", "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        return _ready(say)


def _ready(say) -> Path:
    """This version of LCC over the one before it, as on a router that is
    updated, running, as snapshot `ready`."""
    base = _base(say)
    files = sorted(p for p in (REPO / "src" / "lcc").rglob("*") if p.is_file() and "web" not in p.parts and "__pycache__" not in p.parts)
    out = CACHE / f"ready-{_digest(base.name.encode(), inspect.getsource(make_site).encode(), inspect.getsource(_ready).encode(), SETTLED.encode(), str(KVM).encode(), *(p.read_bytes() for p in files))}.qcow2"
    if out.exists():
        return out
    work = CACHE / f"work-{os.getpid()}"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    r, net = Router(work), Internet()
    try:
        sh("cp", "--reflink=auto", base, r.disk)
        say("applying this version")
        r.start()
        _apply(r, work / "lab", net.url)
        # As on every router that was applied to since it started.
        r.ssh("W=$(mktemp -d); mkdir $W/new; cp /etc/lcc-apply/checks $W/new/; cat > $W/check; sh $W/check before $W; rm -r $W",
              given=(REPO / "src" / "lcc" / "files" / "lcc-check").read_text())
        r.settled()
        r.monitor("stop")
        said = r.monitor("savevm ready", 300)
        if "rror" in said:
            raise RuntimeError(said)
        r.monitor("quit")
        r.proc.wait(60)
        # Another run may still be using the one before.
        for old in sorted(CACHE.glob("ready-*.qcow2"), key=lambda p: p.stat().st_mtime)[:-2]:
            old.unlink()
        shutil.move(r.disk, out)
    finally:
        net.dead()
        r.close()
    return out


def running(folder: Path, cold: bool = False, trunk: int | None = None) -> Router:
    """A router of one's own, as it was after the last apply."""
    folder.mkdir(parents=True, exist_ok=True)
    r = Router(folder)
    sh("cp", "--reflink=auto", golden(lambda _: None), r.disk)
    r.start(snapshot=None if cold or trunk else "ready", trunk=trunk)
    return r
