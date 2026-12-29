"""Demo mode: the made-up site in `demo_site/` with simulated devices.

`lcc serve <folder> --demo` copies the site into <folder>/demo (once, as a git
repository), and from then on nothing talks to a device, whatever other sites
the folder holds: a plan compares what the site renders now with what each
simulated device last got, an apply hands the new files over, and the live view
comes from a generator. Edits are real commits in that folder, so the demo
keeps its state across restarts.
"""
from __future__ import annotations

import json
import math
import random
import shutil
import subprocess
import threading
import time
import zlib
from collections import deque
from importlib import resources
from pathlib import Path

from . import attacks, findings, state
from .load import _resolve, _yaml, load_facts, load_site
from .logs import Logs
from .model import Site
from .render import render

NAME = "demo"
DELAY = 1.5        # seconds a simulated plan or apply takes, so it looks like work


def seed(folder: Path) -> Path:
    """Put the demo site into folder/demo, committed and marked applied on
    every device. Leaves an existing one alone."""
    d = folder / NAME
    if (d / "site.yml").is_file():
        return d
    folder.mkdir(parents=True, exist_ok=True)
    with resources.as_file(resources.files("lcc").joinpath("demo_site")) as src:
        shutil.copytree(src, d)
    f = d / "site.yml"
    f.write_text(f.read_text() + "intrusion: {mode: block}\ndetection: {names: true, connections: true, decoys: [192.168.10.250, 192.168.20.250]}\n")     # there is something to see then
    git = lambda *a: subprocess.run(["git", "-C", str(folder), *a], check=True,  # noqa: E731
                                    capture_output=True, text=True)
    if not state.in_repo(folder):
        git("init", "-q", "-b", "main")
    git("add", NAME)
    git("-c", "user.name=LibreControlCenter", "-c", "user.email=lcc@demo", "commit", "-q",
        "-m", "Demo site")
    state.record(d, [x.name for x in load_site(d).devices], state.head(d))
    return d


def _site_at(d: Path, rev: str) -> Site:
    doc = _yaml().load(state.file_at(d, rev, "site.yml").decode())
    return Site.model_validate(_resolve(doc, state.secrets_at(d, rev)))


class Devices:
    """What each simulated device runs, per site: dest -> (content, reload).
    Any site in the folder works, not only the demo site: one that was never
    applied starts with devices that have what the site says now."""

    def __init__(self, folder: Path):
        self.folder = folder
        self.files: dict[tuple[str, str], dict[str, tuple[str, list[str]]]] = {}
        self._lock = threading.Lock()
        self.running: dict[tuple[str, str], str] = {}         # firmware, once it was renewed
        self.out: dict[tuple[str, str], tuple[str, float]] = {}      # (site, mac) → paused, kicked or let in, until when
        self.used_up: dict[tuple[str, str], float] = {}              # (site, mac) → out until, its time is used up
        self.switched: dict[tuple[str, str], bool] = {}                # (site, switch) → on
        self.no_more: set[str] = set()                                # logins that were revoked or paused
        for d in sorted(p.parent for p in folder.glob("*/site.yml")):
            site = load_site(d)
            facts = load_facts(d)
            done = state.applied(d, [x.name for x in site.devices])
            for dev in site.devices:
                rev = (done.get(dev.name) or {}).get("commit")
                self.files[d.name, dev.name] = self._render(_site_at(d, rev) if rev else site, dev.name, facts)

    @staticmethod
    def _render(site: Site, dev: str, facts: dict) -> dict[str, tuple[str, list[str]]]:
        try:
            site.device(dev)
        except KeyError:
            return {}
        return {f.dest: (f.content, f.reload) for f in render(site, dev, facts.get(dev))}

    def push(self, name: str, site: Site, names: list[str], check: bool) -> dict[str, dict]:
        time.sleep(DELAY)
        facts = load_facts(self.folder / name)
        out = {}
        with self._lock:
            for n in names:
                new = self._render(site, n, facts)
                old = self.files.get((name, n), {})
                write = sorted(k for k, v in new.items() if old.get(k, (None,))[0] != v[0])
                reload = sorted({r for k in write for r in new[k][1]})
                out[n] = {"write": write, "reload": reload, "changed": None if check else bool(write)}
                if not check:
                    self.files[name, n] = new
        return out

    PACKAGES = ["adblock-fast", "banip", "bmon", "collectd", "ddns-scripts", "etherwake", "htop", "https-dns-proxy", "iftop", "iperf3", "luci",
                "luci-app-firewall", "mtr-nojson", "nano", "nlbwmon", "openvpn-openssl", "snort3", "sqm-scripts", "tcpdump-mini", "tmux", "unbound-daemon", "usbutils", "vnstat2"]
    SERVICES = ["adblock-fast", "avahi-daemon", "banip", "boot", "cron", "dnsmasq", "dropbear", "firewall", "gpio_switch", "led", "log", "network", "odhcpd", "rpcd", "sqm", "sysctl", "sysntpd", "system", "uhttpd", "wpad"]

    # Configurations every image has and the controller does not write.
    OTHERS = {"uhttpd": "config uhttpd 'main'\n\tlist listen_http '0.0.0.0:80'\n\tlist listen_https '0.0.0.0:443'\n\toption redirect_https '0'\n\toption home '/www'\n\toption max_requests '3'\n\toption max_connections '100'\n",
              "luci": "config core 'main'\n\toption lang 'auto'\n\toption mediaurlbase '/luci-static/bootstrap'\n\nconfig internal 'sauth'\n\toption sessionpath '/tmp/luci-sessions'\n\toption sessiontime '3600'\n"}

    def texts(self, name: str, dev: str) -> dict[str, str]:
        return {k: v[0] for k, v in self.files.get((name, dev), {}).items()} | {f"/etc/config/{k}": v for k, v in self.OTHERS.items()}

    def cut(self, site: str, do: str, macs: list[str], until: float) -> None:
        for m in macs:
            if do == "free":
                self.out.pop((site, m), None)
            elif do == "more":
                self.used_up.pop((site, m), None)
            elif do == "spent":
                self.used_up[site, m] = until
            elif do != "ban":
                self.out[site, m] = (do, time.time() + 60 if do == "kick" else 9e12 if do == "allow" else until)

    def revoked(self, site: str, cid: str, out: bool = True) -> None:
        (self.no_more.add if out else self.no_more.discard)(cid)

    def state(self, site: Site) -> dict:
        now = time.time()
        mine = {m: (do, until) for (s, m), (do, until) in self.out.items() if s == site.name and until > now}
        return {"banned": [b.mac for b in site.banned], "paused": {m: until - now for m, (do, until) in mine.items() if do == "pause"},
                "known": [m for c in site.clients for m in c.all_macs] + [m for m, (do, _) in mine.items() if do == "allow"],
                "gone": [m for m, (do, _) in mine.items() if do == "kick"],
                **({"spent": {m: until - now for (s, m), until in self.used_up.items() if s == site.name and until > now}}
                   if any(x.minutes for x in site.limits) else {})}

    def inside(self, site: Site, dev: str, files: list) -> dict:
        from .inside import from_text
        configs = {f.dest.rsplit("/", 1)[1]: from_text(f.content) for f in files if f.dest.startswith("/etc/config/")}
        configs |= {k: from_text(v) for k, v in self.OTHERS.items()}
        off = site.device(dev).services
        return {"configs": configs, "services": [{"name": n, "enabled": off.get(n, True), "running": off.get(n, True) and n not in ("boot", "led", "sysctl", "gpio_switch")} for n in self.SERVICES],
                "packages": ["base-files", "busybox", "dnsmasq", "dropbear", "firewall4", "hostapd-common", "netifd", "nftables-json", "procd", "ubus", "uci", "wpad-basic-mbedtls"]}

    def firmware(self, name: str, dev: str) -> dict:
        now = self.running.get((name, dev), "25.12.6")
        return {"now": now, "new": None if now == "25.12.7" else "25.12.7", "packages": 0 if now == "25.12.7" else 147,
                "ok": True, "downgrade": False, "problem": None}

    def upgrade(self, name: str, dev: str, step) -> dict:
        """The steps of a real one, faster."""
        got = self.firmware(name, dev)
        if not got["new"]:
            return {"from": got["now"], "to": got["now"], "changed": False}
        for what, text in (("check", "Asking what is new"), ("backup", "Keeping a copy of its settings here"),
                           ("build", f"Building {got['new']} with its packages"), ("install", "Writing it. Keep the power on"),
                           ("restart", "Waiting for it to come back"), ("look", "Looking whether it is all there")):
            step(what, text)
            time.sleep(DELAY)
        self.running[name, dev] = got["new"]
        return {"from": got["now"], "to": got["new"], "changed": True, "backup": f"{dev}-demo.tar.gz"}


# --- what it remembers ----------------------------------------------------------

NAMES = ["i.ytimg.com", "rr3.googlevideo.com", "api.spotify.com", "www.wikipedia.org", "clients4.google.com", "connectivitycheck.gstatic.com",
         "graph.instagram.com", "scontent.cdninstagram.com", "store.steampowered.com", "time.cloudflare.com", "push.apple.com", "outlook.office365.com",
         "assets.nflxext.com", "openwrt.org", "cdn.jsdelivr.net", "mqtt.example.org"]
TRACK = ["app-measurement.com", "graph.facebook.com", "ads.doubleclick.net", "metrics.icloud.com", "samsungads.com", "telemetry.example.com"]


def refused(site: Site, rnd: random.Random) -> str:
    """What the firewall writes when it refuses something, made up."""
    wan, things = site.gateway.ways[0], site.clients
    mac = lambda m: f"MAC=02:aa:00:00:00:01:{m}:08:00"         # noqa: E731
    if rnd.random() < .5 or not things:
        port = rnd.choice([22, 23, 445, 3389, 8080, 5060])
        return (f"kernel: [ 1.000000] drop wan in: IN={wan} OUT= SRC={rnd.choice(['203.0.113', '198.51.100'])}.{rnd.randint(2, 250)} DST=192.0.2.18 "
                f"LEN=40 PROTO=TCP SPT={rnd.randint(30000, 60000)} DPT={port} SYN")
    c = rnd.choice(things)
    net = site.network(c.network)
    rule = next((r for r in site.firewall.rules if r.options.get("src") == c.network and r.options.get("target") in ("DROP", "REJECT")), None)
    others = [n for n in site.networks if n.name != c.network]
    if rule or not others:
        why, out, dst = (f"{rule.options.get('log') or rule.id + ': '}" if rule else "reject wan out: "), wan, rnd.choice(["9.9.9.9", "192.0.2.80", "198.51.100.7"])
        if rule and (to := next((n for n in site.networks if n.name == rule.options.get("dest")), None)):
            out, dst = f"br-lan.{to.vlan}", str(to.address.network.network_address + rnd.randint(10, 40))
    else:
        to = rnd.choice(others)
        why, out, dst = f"reject {to.name} out: ", f"br-lan.{to.vlan}", str(to.address.network.network_address + rnd.randint(10, 40))
    port = rnd.choice([53, 80, 123, 443, 445, 631])
    return (f"kernel: [ 1.000000] {why}IN=br-lan.{net.vlan} OUT={out} {mac(c.mac)} SRC={site.client_ip(c.name)} DST={dst} LEN=60 "
            f"PROTO={'UDP' if port in (53, 123) else 'TCP'} SPT={rnd.randint(30000, 60000)} DPT={port}")


def spoken(now: float) -> list[tuple[float, int, str]]:
    """What a router writes of its own accord on a day, made up."""
    thing, at, out = "02:c1:00:00:00:04", "phy0-ap0", []
    for ago in (20 * 3600, 5 * 3600, 4.5 * 3600, 4.2 * 3600, 700):                 # a thing with a bad link
        out += [(now - ago - 40, 5, f"hostapd: {at}: AP-STA-DISCONNECTED {thing}"),
                (now - ago - 40, 6, f"hostapd: {at}: STA {thing} IEEE 802.11: disassociated due to inactivity"),
                (now - ago, 6, f"hostapd: {at}: STA {thing} IEEE 802.11: authenticated"),
                (now - ago, 6, f"hostapd: {at}: STA {thing} IEEE 802.11: associated (aid 1)"),
                (now - ago, 5, f"hostapd: {at}: AP-STA-CONNECTED {thing} auth_alg=open"),
                (now - ago, 5, f"hostapd: {at}: EAPOL-4WAY-HS-COMPLETED {thing}")]
    out += [(now - k * 600, 4, "odhcpd[1]: No default route present, setting ra_lifetime to 0!") for k in range(1, 60)]
    return out + [(now - 2 * 3600, 5, "dropbear[7]: Bad password attempt for 'root' from 192.168.10.163:50000"),
                  (now - 3 * 3600, 5, "lcc-apply: kept: all of it"), (now - 3 * 3600, 5, "lcc-apply: look: Looking what is different")]


def remember(store, site: Site) -> None:
    """Five made-up weeks: most devices sleep at night, some are always there,
    each uses the line in its own way."""
    now, hour = time.time(), 3600
    rnd = random.Random(site.name)
    start = (int(now) // hour - 35 * 24) * hour
    usage, here, names = [], [], []
    for c in site.clients:
        kind = zlib.crc32(c.name.encode())
        small = any(w in c.name for w in ("switch", "proxy", "wasch", "wash", "robo", "therm", "thing", "plug", "home"))
        steady, big = small or kind % 3 == 0, 0.4 + kind % 5 / 3 if small else 4 ** (kind % 4) * 12      # MB in a busy hour
        for h in range(start, int(now) + 1, hour):
            t = time.localtime(h)
            evening = max(0.04, 1 - abs((t.tm_hour + t.tm_min / 60) - 20) / 7) * (1.5 if t.tm_wday > 4 else 1)
            home = steady or (t.tm_hour >= 16 or t.tm_hour < 1 or (t.tm_wday > 4 and t.tm_hour > 9)) and (kind + t.tm_yday) % 9 > 0
            if not home:
                continue
            here.append((c.mac, h, 3600 if rnd.random() > .1 else rnd.randint(300, 3500), (-48 - kind % 27 - rnd.randint(0, 5)) * 6, 6))
            down = int(big * evening * (0.2 + rnd.random() ** 3 * 3) * 1e6)
            usage.append((c.mac, h, down, int(down * (.05 + kind % 5 / 25))))
            if h > now - 7 * 86400 and rnd.random() < .6:
                pool = [NAMES[(kind + i) % len(NAMES)] for i in range(5)] + [TRACK[(kind + i) % len(TRACK)] for i in range(2)]
                for n in rnd.sample(pool, 3):
                    k = rnd.randint(1, 40)
                    names.append((c.mac, h, n, k, k if n in TRACK else 0))
    with store.lock, store.db:
        store.db.executemany("insert or replace into usage values (?, ?, ?, ?)", usage)
        store.db.executemany("insert or replace into here values (?, ?, ?, ?, ?)", here)
        store.db.executemany("insert or replace into names values (?, ?, ?, ?, ?)", names)
        store.db.executemany("insert or replace into known values (?, ?, ?, ?, ?)",
                             [(c.mac, start - 86400 * (zlib.crc32(c.mac.encode()) % 200), int(now) - 600, c.name, c.network) for c in site.clients])
    gw, day = site.gateway.name, 86400
    lines = sorted((now - rnd.random() ** 1.4 * day, 4, refused(site, rnd)) for _ in range(420))
    lines += [(now - ago, 5, text) for ago, text in [(13 * hour, "netifd: Interface 'wan' is now down"), (13 * hour - 60, "netifd: Interface 'wan' is now up"),
                                                     (4 * hour, "dnsmasq[1]: started, version 2.92 cachesize 1000"), (900, "hostapd: phy1-ap0: AP-STA-CONNECTED 02:c1:00:00:00:02")]]
    lines += spoken(now)
    Logs().take(site, store, gw, {"lines": lines, "last": 1, "missed": 0},
                [{"mac": c.mac, "ip": site.client_ip(c.name), "name": c.name} for c in site.clients], 11 * day, now)
    found = [(d * day, f'[1:{sid}:3] "{what}" [Classification: x] [Priority: 1] {{TCP}} {a} -> {b}') for d, sid, what, a, b in (
        (.3, 43287, "Cut off: SERVER-WEBAPP known vulnerable router login bypass attempt", "203.0.113.77:41922", "192.168.10.10:443"),
        (.8, 43287, "Cut off: SERVER-WEBAPP known vulnerable router login bypass attempt", "198.51.100.9:50110", "192.168.10.10:443"),
        (2.2, 25277, "MALWARE-OTHER request for a non-legit postal receipt", "192.168.20.41:38486", "203.0.113.80:80"))]
    store.log([(int(now - ago), gw, 6, "snort", text) for ago, text in found], [])
    for ago, text in found[::2]:
        f = attacks.sides(site, attacks.finding(f"snort[1]: {text}") or {}, {c[6]: {"mac": c[0], "name": c[5]} for c in CLIENTS})
        store.event("attack", attacks.words(f), "bad", f["mac"], now - ago, sid=f["sid"], ip=f["ip"], other=f["other"])
    if site.name == NAME:
        suspects(store, site, now)
        learned(store, now)
    for ago, kind, text, level, who in [
            (9.4 * day, "applied", f"Changes are on {gw}", "good", None), (6.2 * day, "line", "The internet is gone", "bad", None),
            (6.2 * day - 1500, "line", "The internet is back after 25 min", "good", None),
            (3.1 * day, "load", f"{gw} runs hot, 89 °C", "bad", gw), (3.1 * day - 2400, "load", f"{gw} has cooled down, 78 °C", "good", gw),
            (1.3 * day, "applied", f"Changes are on {gw}", "good", None), (.6 * day, "firmware", f"OpenWrt 25.12.7 is there for {gw}", "info", gw),
            (4 * 3600, "line", "The internet is gone", "bad", None), (4 * 3600 - 240, "line", "The internet is back after 4 min", "good", None)]:
        store.event(kind, text, level, who, now - ago)
    have = {w.id for w in (site.wifi.wlans if site.wifi else []) if w.ppsk} | ({""} if site.own_radius else set())
    for cid, kind, wlan, name, key, network, made, until in LOGINS:
        if wlan in have:
            store.put_credential({"id": cid, "kind": kind, "wlan": wlan, "name": name, "key": key, "network": network, "serial": f"{zlib.crc32(cid.encode()):x}" if kind == "certificate" else "",
                                  "vlan": next((n.vlan for n in site.networks if n.name == network), 0),
                                  "made": int(now - made * day), "until": int(now + until * day) if until else 0})
    store.note(f"told:{gw}", "25.12.7")
    store.note("watching", "1")
    store.note("counting", "1")


def learned(store, now: float) -> None:
    """One device that is done, one that is still watched."""
    one = lambda name, ago, names, doors, to, inside: {"name": name, "since": int(now - ago * 86400), "until": int(now + (14 - ago) * 86400), "done": ago >= 14, "names": names, "doors": doors, "to": to, "inside": inside, "much": False, "own": False}   # noqa: E731
    mac = next(c[0] for c in CLIENTS if c[5] == "thermostat")
    store.note("learning", json.dumps({mac: one("thermostat", 14.2, ["api.warm.example", "time.warm.example", "update.warm.example"], ["tcp 443", "tcp 8883"], ["udp 198.51.100.7 123"], ["tcp 192.168.10.10 1883"])}))


def apps() -> list[str]:
    """A few of the apps that can be blocked, as apps.py keeps them."""
    return [json.dumps({"id": i, "name": name, "group": group, "no": [f"{i}.example"], "but": []}) for i, name, group in [
        ("discord", "Discord", "messenger"), ("fortnite", "Fortnite", "gaming"), ("instagram", "Instagram", "social_network"), ("netflix", "Netflix", "streaming"),
        ("roblox", "Roblox", "gaming"), ("snapchat", "Snapchat", "social_network"), ("tiktok", "TikTok", "social_network"), ("youtube", "YouTube", "streaming")]]


def suspects(store, site: Site, now: float) -> None:
    """What the detectors found, made up: with two that agree, one that somebody
    outside tried, one that is nobody of ours, and some that are dealt with."""
    c = {x[5]: {"mac": x[0], "ip": x[6], "hostname": x[5]} for x in CLIENTS if x[5]}
    camera, ben, anna, tablet = c["camera-yard"], c["phone-ben"], c["laptop-anna"], c["Galaxy-Tab"]
    line = lambda sid, what, a, b: attacks.sides(site, attacks.finding(f'snort[1]: [1:{sid}:3] "{what}" [Classification: x] [Priority: 1] {{TCP}} {a} -> {b}') or {}, {x["ip"]: x for x in c.values()})   # noqa: E731
    beacon, bypass = "MALWARE-CNC a camera calls its operator", "Cut off: SERVER-WEBAPP known vulnerable router login bypass attempt"
    findings.book(site, store, [
        findings.snort(line(31977, beacon, "192.168.20.41:38486", "203.0.113.80:8080"), now - 1500),
        *(findings.calls(camera, camera["ip"], "203.0.113.80", 8080, 600, True, now - ago) for ago in (4200, 2400, 900)),
        findings.name(ben, ben["ip"], "parcel-toll.example", "pay.parcel-toll.example", False, now - 2 * 3600),
        findings.upload(anna["mac"], "laptop-anna", 14_200_000_000, 2_900_000_000, now - 5 * 3600),
        findings.snort(line(43287, bypass, "203.0.113.77:41922", "192.168.10.10:443"), now - 7 * 3600),
        findings.air("Demo", "0a:5e:00:00:00:21", "ap-hall", now - 9 * 3600)])
    done = [findings.scan({"mac": anna["mac"], "src": anna["ip"], "who": "laptop-anna", "dst": "192.168.20.30"}, "ports", 140, now - 6 * 86400),
            findings.dhcp("visitors", tablet["ip"], tablet["mac"], "Galaxy-Tab", now - 11 * 86400)]
    findings.book(site, store, done)
    for f in store.findings("kind in ('scan', 'dhcp')"):
        store.put_finding(f | {"state": "done", "ended": int(f["last"]) + 3600})


# --- the live view --------------------------------------------------------------

GW, AP = "02:aa:00:00:00:01", "02:bb:00:00:00:01"
# mac, device, port or ssid, band, signal, hostname, ip, Mbit/s down
CLIENTS = [
    ("02:00:00:00:00:10", "gw", "lan1", None, None, "nas", "192.168.10.10", 0.4),
    ("02:00:00:00:00:20", "ap-hall", "Demo", "5g", -52, None, "192.168.10.20", 0.0),
    ("02:00:00:00:00:30", "ap-hall", "Demo-Things", "2g", -71, "thermostat", "192.168.20.30", 0.0),
    ("02:c1:00:00:00:01", "ap-hall", "Demo-Office", "5g", -49, "laptop-anna", "192.168.10.163", 12.1),
    ("02:c1:00:00:00:02", "ap-hall", "Demo", "5g", -63, "phone-ben", "192.168.10.171", 3.4),
    ("02:c1:00:00:00:03", "ap-hall", "Demo-Visitors", "5g", -58, "Galaxy-Tab", "192.168.30.112", 0.8),
    ("02:c1:00:00:00:04", "gw", "Demo-Things", "2g", -77, None, "192.168.20.147", 0.0),
    ("02:c1:00:00:00:05", "ap-hall", "Demo-Things", "2g", -66, "camera-yard", "192.168.20.41", 0.1),
]
# id, kind, Wi-Fi, name, password, network, made and ends in days
LOGINS = [("p1clara", "password", "visitors", "Clara", "wren-quay-7h4p", "", 2, 3), ("p2plumb", "password", "visitors", "Plumber", "m4kt-9wzr-hq2c", "", .1, .2),
          ("c1anna", "certificate", "", "anna", "", "", 40, 0), ("c2scan", "certificate", "", "scanner-01", "", "things", 12, 353),
          ("l1ben", "login", "", "ben", "kite-9m2x-pqrs", "", 5, 0)]
# mac → what it came with, as hostapd tells it
CAME = {"02:c1:00:00:00:03": ("p1clara", {"key": "p1clara"}), "02:c1:00:00:00:01": ("c1anna", {"user": "anna"})}
VLAN = {"192.168.10": "br-lan.10", "192.168.20": "br-lan.20", "192.168.30": "br-lan.30"}


class Live:
    """Answers the monitor's poll the way monitor.uc would, made up."""

    def __init__(self):
        self.t0 = time.time()
        self.acc: dict[str, float] = {}
        self.last: dict[str, float] = {}
        self.dt = 30.0
        self._lock = threading.Lock()

    def _ctr(self, key: str, mbit: float) -> int:
        """A byte counter that grew by about `mbit` since this device's last poll."""
        self.acc[key] = self.acc.get(key, 0) + mbit * 1e6 / 8 * self.dt * (0.8 + 0.4 * random.random())
        return int(self.acc[key])

    sim: "Devices | None" = None

    def __call__(self, site: Site, name: str) -> dict:
        with self._lock:
            snap = self._load(site, name, self._snap(site, name))
        if self.sim:
            cut = self.sim.state(site)
            gone = set(cut.pop("gone")) | set(cut["banned"])
            for wlan in site.wifi.wlans if site.wifi else []:
                on = self.sim.switched.get((site.name, wlan.toggle))
                if on is False:
                    snap["wifi"] = [w for w in snap["wifi"] if w["ssid"] != wlan.ssid]
                elif on and not any(w["ssid"] == wlan.ssid for w in snap["wifi"]):
                    snap["wifi"].append({"iface": f"phy0-{wlan.id}", "ssid": wlan.ssid, "band": wlan.bands[0], "channel": 1 if wlan.bands[0] == "2g" else 36, "stations": []})
            for w in snap["wifi"]:
                w["stations"] = [x | (CAME[x["mac"]][1] if x["mac"] in CAME else {}) for x in w["stations"]
                                 if x["mac"] not in gone and CAME.get(x["mac"], [None])[0] not in self.sim.no_more]
            if site.device(name).is_gateway:
                snap["cut"] = cut
                if site.intrusion.mode != "off":
                    snap["intrusion"] = {"runs": True, "rules": 729, "since": int(time.time()) - 5 * 3600, "why": None}
                if site.threat_blocking.enabled:
                    feeds = site.threat_blocking.feeds
                    snap["blocklists"] = {"status": "active", "active": [f"{f}.v4" for f in feeds], "ages": {f"{f}.v4": 5 * 3600 for f in feeds}, "ways": {f: "inbound, outbound" for f in feeds}}
                if site.detection.connections:
                    snap["flows"], snap["flows_cut"] = [], False
                if site.detection.names:
                    snap["name_lists"] = [{"at": int(time.time()) - 3 * 3600, "why": None} for _ in site.detection.lists]
                snap["wg"] = {v.name: {p.public_key: {"ago": 40 + 60 * i, "rx": 48_000_000 * (i + 1), "tx": 9_000_000 * (i + 1)} for i, p in enumerate(v.peers)}
                              for v in (site.vpn, site.links) if v}
                snap["wg"] |= {e.name: {e.public_key: {"ago": 30, "rx": 730_000_000, "tx": 52_000_000}} for e in site.exits}
                if site.firewall.log:
                    snap["log"] = {"last": 1, "missed": 0, "lines": [(time.time() - random.random() * 20, 4, refused(site, random)) for _ in range(random.randint(0, 3))]}
        return snap

    def _load(self, site: Site, name: str, snap: dict) -> dict:
        """CPU, memory and programs, in the numbers a small router shows."""
        t, key = snap["time"], f"{site.name}/{name}/cpu"
        wave = 0.07 + 0.04 * math.sin(t / 90) + 0.03 * random.random()
        ticks = lambda k, share: self._ctr(key + k, share * 8 * 400 / 1e6)   # noqa: E731 - 4 cores, 100 a second
        gw = site.device(name).is_gateway
        programs = [("hostapd", 9, .003), ("netifd", 4, .001), ("dropbear", 3, .001), ("ubusd", 2, .001), ("procd", 3, .001), ("logd", 1, 0)]
        if gw:
            programs += [("dnsmasq", 34 if site.ad_blocking.enabled else 6, .006), ("rpcd", 6, .001), ("avahi-daemon", 2, .002)]
        snap["system"] |= {"cpu": {"busy": ticks("busy", wave), "all": int((t - self.t0 + 1e5) * 400)},
                           "memory": {"total": 1024 << 20, "available": int((790 - 20 * wave) * (1 << 20))},
                           "storage": {"total": 7340032 if gw else 81920, "free": 7016448 if gw else 61000},
                           "tmp": {"total": 512000, "free": 509000}, "temperature": 51 + 4 * math.sin(t / 200),
                           "connections": {"count": int(420 + 90 * math.sin(t / 60)) if gw else 12, "max": 31744}}
        if gw:
            snap["internet"] = {"online": True, "ms": round(11 + 3 * math.sin(t / 50) + random.random(), 1)}
            snap["usage"] = {c.mac: [self._ctr(key + c.mac + "d", zlib.crc32(c.mac.encode()) % 40 / 10),
                                     self._ctr(key + c.mac + "u", .2)] for c in site.clients}
        snap["programs"] = {n: {"memory": mb * 1024, "ticks": ticks(n, c), "count": 1} for n, mb, c in programs}
        return snap

    def _snap(self, site: Site, name: str) -> dict:
        if site.name != NAME:
            return self._any(site, name)
        t = time.time()
        k = t - self.t0
        self.dt = max(t - self.last.get(name, t - 30), 0.001)
        self.last[name] = t
        ctr = self._ctr
        # A WLAN taken out of the site, or renamed, loses its clients.
        on = {w.ssid for w in (site.wifi.wlans if site.wifi else [])}
        netdevs = {"br-lan": {"up": True, "mac": GW if name == "gw" else AP}}
        wifi: dict = {}
        if name == "gw":
            for p in ("lan1", "lan2", "lan3"):
                netdevs[p] = {"up": True, "carrier": p != "lan2", "speed": 1000 if p != "lan2" else -1,
                              "rx": ctr(p + "rx", 2), "tx": ctr(p + "tx", 9), "mac": GW}
            netdevs["wan"] = {"up": True, "carrier": True, "speed": 1000, "mac": "02:aa:00:00:00:02",
                              "rx": ctr("wanrx", 30 + 10 * math.sin(k / 40)), "tx": ctr("wantx", 6)}
            for dev in VLAN.values():
                netdevs[dev] = {"up": True, "rx": ctr(dev + "rx", 3), "tx": ctr(dev + "tx", 8), "mac": GW}
            fdb = [{"mac": AP, "port": "lan3", "local": False, "age": 1},
                   {"mac": CLIENTS[0][0], "port": "lan1", "local": False, "age": 2}]
            interfaces = {"lan": {"up": True, "device": "br-lan.10"}, "things": {"up": True, "device": "br-lan.20"},
                          "visitors": {"up": True, "device": "br-lan.30"},
                          "wan": {"up": True, "device": "wan", "uptime": int(11 * 86400 + k)}}
            here = [c for c in CLIENTS if not c[3] or c[2] in on]
            leases = [{"mac": c[0], "ip": c[6], "name": c[5], "expires": 0} for c in here]
            neighbours = [{"mac": c[0], "ip": c[6], "device": VLAN[c[6].rsplit(".", 1)[0]]} for c in here]
            rules = {"Things-Drop-WAN": 142 + int(k / 30), "Allow-things-DHCP": 61, "Allow-things-DNS": 830,
                     "Allow-visitors-DHCP": 12, "Allow-visitors-DNS": 214, "Allow-visitors-Printer": 3,
                     "Allow-Thermostat-Internet": 1210, "Force-DNS-visitors": 214}
            system = {"uptime": int(11 * 86400 + 3600 + k), "load": [0.21], "memory": {"total": 1e9, "available": 6.4e8}}
        else:
            netdevs["wan"] = {"up": False, "carrier": False, "speed": -1, "mac": AP, "physical": True}
            netdevs["lan"] = {"up": True, "carrier": True, "speed": 1000, "rx": ctr("aprx", 3),
                              "tx": ctr("aptx", 16), "mac": AP}
            fdb = [{"mac": GW, "port": "lan", "local": False, "age": 1}]
            interfaces, leases, neighbours, rules = {}, [], [], {}
            system = {"uptime": int(4 * 86400 + k), "load": [0.05], "memory": {"total": 5e8, "available": 3.6e8}}
        for mac, dev, via, band, sig, _, _, mbit in CLIENTS:
            if dev != name or not band or via not in on:
                continue
            w = wifi.setdefault((via, band), {"iface": f"phy{0 if band == '2g' else 1}-ap{len(wifi)}", "ssid": via,
                                              "band": band, "channel": 1 if band == "2g" else 36, "stations": []})
            w["stations"].append({"mac": mac, "signal": sig + random.randint(-2, 2),
                                  "rx": ctr(mac + "rx", mbit / 8), "tx": ctr(mac + "tx", mbit)})
        return {"time": t, "system": system, "netdevs": netdevs, "fdb": {"br-lan": fdb}, "wifi": list(wifi.values()),
                "interfaces": interfaces, "leases": leases, "neighbours": neighbours, "rules": rules}


    def _any(self, site: Site, name: str) -> dict:
        """The same for a site this file knows nothing about: its own clients,
        most of them there, and two strangers."""
        t = time.time()
        k = t - self.t0
        me = f"{site.name}/{name}/"
        self.dt = max(t - self.last.get(me, t - 30), 0.001)
        self.last[me] = t
        ctr = lambda key, mbit: self._ctr(me + key, mbit)   # noqa: E731
        num = lambda text: zlib.crc32(text.encode())        # noqa: E731
        mac = lambda text: "02:" + ":".join(f"{b:02x}" for b in num(text).to_bytes(4, "big")) + ":01"  # noqa: E731
        dev = site.device(name)
        wlans = {}
        for w in site.wifi.wlans if site.wifi else []:
            if not w.initially_disabled:
                wlans.setdefault(w.network, w)
        nets = {n.name: n for n in site.networks}
        # mac, hostname, ip, network, WLAN or None for a cable
        there = [(c.mac, c.name, site.client_ip(c.name), c.network, wlans.get(c.network) if i else None)
                 for i, c in enumerate(site.clients) if not i or num(c.name) % 6]
        for (net, w), host in zip(wlans.items(), ("Galaxy-Tab", None)):
            pool = nets[net].pool
            if pool:
                there.append((mac("stranger" + net), host, str(min(pool[0] + 13, pool[1])),
                              net, w))
        ports = [*dev.ports, *(w.port for w in dev.lines.values())]
        used = {ports[0], ports[-1]}
        netdevs: dict = {"br-lan": {"up": True, "mac": mac(name)}}
        for p in ports:
            up = p in used
            netdevs[p] = {"up": True, "carrier": up, "speed": 1000 if up else -1, "mac": mac(name),
                          "rx": ctr(p + "rx", 24 + 9 * math.sin(k / 40) if up else 0), "tx": ctr(p + "tx", 5 if up else 0)}
        fdb, interfaces, leases, neighbours, rules, wifi = [], {}, [], [], {}, {}
        gw = site.gateway
        if dev.is_gateway:
            for n in site.networks:
                netdevs[f"br-lan.{n.vlan}"] = {"up": True, "mac": mac(name), "rx": ctr(n.name + "rx", 2),
                                               "tx": ctr(n.name + "tx", 9)}
                interfaces[n.name] = {"up": True, "device": f"br-lan.{n.vlan}"}
            for n, w in dev.lines.items():
                netdevs.setdefault(w.device(n), netdevs[w.port])
                interfaces[n] = {"up": True, "device": w.device(n), "uptime": int(11 * 86400 + k)}
            for m, host, ip, net, w in there:
                leases.append({"mac": m, "ip": ip, "name": host, "expires": 0})
                neighbours.append({"mac": m, "ip": ip, "device": f"br-lan.{nets[net].vlan}"})
                if w is None:
                    fdb.append({"mac": m, "port": ports[0], "local": False, "age": 2})
            fdb += [{"mac": mac(d.name), "port": ports[min(1, len(ports) - 2)], "local": False, "age": 1}
                    for d in site.devices if not d.is_gateway]
            for r in site.firewall.rules:
                label = str(r.options.get("name", r.id))
                rules[label] = num(label) % 900 + int(k / 30)
        else:
            fdb.append({"mac": mac(gw.name), "port": next(iter(dev.ports)), "local": False, "age": 1})
        for m, _, _, _, w in there:
            if w is None or site.devices[num(m) % len(site.devices)].name != name:
                continue
            band = w.bands[-1] if num(m) % 3 else w.bands[0]
            e = wifi.setdefault((w.ssid, band), {"iface": f"phy{band}-ap{len(wifi)}", "ssid": w.ssid, "band": band,
                                                 "channel": 1 if band == "2g" else 36, "stations": []})
            mbit = (num(m) % 97) / 12
            e["stations"].append({"mac": m, "signal": -45 - num(m) % 32 + random.randint(-2, 2),
                                  "rx": ctr(m + "rx", mbit / 8), "tx": ctr(m + "tx", mbit)})
        return {"time": t, "system": {"uptime": int(11 * 86400 + k), "load": [0.12], "memory": {"total": 1e9, "available": 7e8}},
                "netdevs": netdevs, "fdb": {"br-lan": fdb}, "wifi": list(wifi.values()), "interfaces": interfaces,
                "leases": leases, "neighbours": neighbours, "rules": rules}


def history(hours: float = 1) -> deque:
    """An hour of made-up internet traffic, so the graph is not empty at start."""
    now = time.time()
    n = int(hours * 120)
    return deque([(now - n * 30 + i * 30, int((30 + 9 * math.sin(i / 9) + 6 * random.random()) * 1e6),
                   int((5 + 2 * random.random()) * 1e6)) for i in range(n)], maxlen=4000)
