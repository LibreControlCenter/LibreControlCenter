"""What a site's devices are doing right now.

Every `interval` seconds each device gets `monitor.uc` over plain SSH (one
connection kept open per device) and answers with one JSON snapshot:
counters, bridge forwarding tables, WLAN stations, DHCP leases, neighbours,
firewall rule counters. Nothing is installed on the devices for it.

Snapshots live in memory only. They hold the household's MACs and hostnames,
so they never go to the site directory or git. What is worth remembering
(who used how much, who was here, what happened) goes to the site's store.
Polling never takes the site's job lock and skips devices a job is working
on, so plan and apply never wait for it and no device is asked mid-reload.

Rates come from the difference between two snapshots; a counter that went
down (a reboot) gives no rate for that interval rather than a spike.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
import weakref
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from . import air, detect, findings, flows, health, heard, learn, limit, moves, names as looked
from .alerts import Watch
from .checks import PROBE
from .credentials import login_wlans, name_them, needs
from .apps import Apps
from .lists import Lists
from .logs import Logs, own_key
from .model import BUNDLE, Site
from .render import MESH
from .store import Store
from .transport import OTHER_KEY, Ssh, plain, target

log = logging.getLogger("lcc")
SCRIPT = (Path(__file__).parent / "monitor.uc").read_bytes()
# ucode cannot read its program from a pipe, so it goes through a temp file.
REMOTE = 'f=$(mktemp); cat > "$f"; ucode "$f" %s; rc=$?; rm -f "$f"; exit $rc'
HISTORY_SECONDS = 24 * 3600
AT_ONCE = 24                               # sites that are asked at the same time
HEARD = 200          # seconds; a WireGuard line in use is heard every two minutes
SEEN_SECONDS = 300          # a wired MAC older than this in the bridge table is gone


def ssh_poll(site: Site, name: str, ssh: Ssh, control_dir: str, timeout: int = 25, log: int = -1) -> dict:
    host, port, args = target(site, site.device(name), ssh)
    argv = ["ssh", "-p", str(port), *args]
    if ssh.key:
        argv += ["-i", str(Path(ssh.key).expanduser())]
    want = {"probe": [str(a) for a in site.alerts.probe], "cut": True, "ddns": [f"{x.id}{six}" for x in site.ddns for six in (("", "_v6") if x.ipv6 else ("",))],
            "wg": [v.name for v in (site.vpn, site.links, *site.exits) if v],
            **({"flows": [site.peer_ip(p) for p in (site.vpn.peers if site.vpn else [])]} if site.detection.connections else {})} if site.device(name).is_gateway else {}
    if login_wlans(site, name) or needs(site, name):
        want["logins"] = True
    want["now"] = round(time.time())
    want["log"] = log
    argv += ["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=5",
             "-o", "ControlMaster=auto", "-o", f"ControlPath={control_dir}/%C",
             "-o", "ControlPersist=120", f"root@{host}", ssh.only(REMOTE % shlex.quote(json.dumps(want)))]
    try:
        r = limit.answer(argv, timeout, SCRIPT)
    except subprocess.TimeoutExpired:
        raise RuntimeError("no answer in time") from None
    if r.returncode != 0:
        said = r.stderr.decode(errors="replace")
        ssh.heard(r.returncode, said)
        raise RuntimeError(plain(said) if r.returncode == 255 or not said.strip() else said.strip().splitlines()[-1])
    return without_probe(json.loads(r.stdout.decode(errors="replace")))     # a log line may hold any bytes


def without_probe(snap: dict) -> dict:
    """An apply looks at the networks as a client of its own (`lcc-check`)."""
    real = lambda x: not str(x.get("mac") or "").lower().startswith(PROBE)       # noqa: E731
    for k in ("leases", "neighbours"):
        if k in snap:
            snap[k] = [x for x in snap[k] if real(x)]
    if "fdb" in snap:
        snap["fdb"] = {bridge: [x for x in entries if real(x)] for bridge, entries in snap["fdb"].items()}
    if snap.get("usage"):
        snap["usage"] = {m: v for m, v in snap["usage"].items() if not m.lower().startswith(PROBE)}
    return snap


@dataclass
class DeviceState:
    snap: dict | None = None
    prev: dict | None = None
    last_seen: float | None = None
    error: str | None = None
    failing_since: float | None = None


Poll = Callable[[Site, str], dict]


class Monitor:
    def __init__(self, sites: Callable[[], list[str]], load: Callable[[str], Site],
                 busy: Callable[[str], set[str]], ssh: Ssh, interval: int = 30,
                 poll: Callable[..., dict] | None = None, store: Callable[[str], Store] | None = None,
                 watch: Watch | None = None, daily: Callable[[str], None] | None = None, onward: Callable[[str, Site], None] | None = None,
                 settle: Callable[[str, Site, dict, dict, float], None] | None = None,
                 moved: Callable[[str, Site, dict, dict, float], list[dict]] | None = None):
        self.sites, self.load, self.busy = sites, load, busy
        self.interval = interval
        self._control = tempfile.mkdtemp(prefix="lcc-ssh-")
        weakref.finalize(self, shutil.rmtree, self._control, True)          # with it, or when the program ends
        self._poll = poll or (lambda site, name: ssh_poll(site, name, ssh, self._control, log=self._read.get((site.id, name), -1)))
        self._read: dict[tuple[str, str], int] = {}    # (site, device) → the last line of its log that is here
        self.refused: Callable[[Site], str | None] = lambda site: None      # why it does not have the rules of its own key
        self.flows = flows.Flows()
        self.lists: Lists | None = None                 # addresses for rules of the firewall
        self.apps: Apps | None = None                   # names of apps, for the DNS
        self.names: looked.Names | None = None          # what names are looked up, against the lists
        self.logs = Logs()
        self.logs.own = own_key(ssh.key)
        stores: dict[str, Store] = {}
        self.store = store or (lambda name: stores.setdefault(name, Store()))
        self.watch = watch or Watch()
        self.daily, self.settle, self.onward, self.moved = daily, settle, onward, moved
        self._nameless: dict[str, dict[str, dict]] = {}      # site → strangers that did not say a name yet
        self._polled: dict[str, float] = {}
        self._broken: dict[str, int] = {}       # site → polls in a row that came to nothing
        self._round = time.monotonic()          # when the one who starts the polls last came by
        self.state: dict[str, dict[str, DeviceState]] = {}
        self.history: dict[str, deque] = {}
        # (site, device) → (time, CPU, memory used, degrees)
        self.load_history: dict[tuple[str, str], deque] = {}
        self._lock = threading.Lock()
        self._rounds: dict[str, threading.Lock] = {}  # one poll of a site at a time
        self._few = threading.Semaphore(4)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # --- polling -----------------------------------------------------------------

    def poll_site(self, name: str) -> None:
        site = self.load(name)
        skip = self.busy(name)
        names = [d.name for d in site.devices if d.name not in skip]
        routers = {site.gateway.name, *([site.spare.name] if site.spare else [])}
        results: dict[str, dict | Exception] = {}
        for n in names:
            if (site.id, n) not in self._read:
                self._read[site.id, n] = int(self.store(name).note(f"log:{n}") or -1)
        if names:
            with ThreadPoolExecutor(max_workers=min(8, len(names))) as ex:
                futures = {n: ex.submit(self._poll, site, n) for n in names}
                for n, f in futures.items():
                    try:
                        results[n] = heard.checked(f.result(), n in routers)
                    except Exception as e:  # noqa: BLE001 - a dead device is a state, not a crash
                        results[n] = e
        now = time.time()
        said = {n: got for n, r in results.items() if isinstance(r, dict) and (got := r.pop("log", None))}
        for n, got in said.items():
            got["clock"] = results[n].get("time")
        # Who looked up what is not for the page, nor for anybody who asks how the devices are.
        asked = {n: got for n, r in results.items() if isinstance(r, dict) and (got := r.pop("names", None)) is not None}
        # Neither is who is connected with whom.
        connected = {n: {k: r.pop(k, None) for k in ("flows", "answers", "six")} for n, r in results.items() if isinstance(r, dict)}
        if site.detection.connections and isinstance(r := results.get(site.gateway.name), dict):
            r["flows_read"] = connected[site.gateway.name]["flows"] is not None
        for r in results.values():
            if isinstance(r, dict) and r.get("intrusion"):
                r["intrusion"]["refused"] = self.refused(site)
            if isinstance(r, dict) and self.lists and r.get("sets") is not None:
                r["address_lists"] = self.lists.state(site, r["sets"])
            if isinstance(r, dict) and self.apps and r.get("apps") is not None:
                r["app_lists"] = self.apps.state(site, r["apps"])
            if isinstance(r, dict) and self.names and site.detection.names:
                r.setdefault("name_lists", self.names.state(site))          # the simulated router brings its own
        with self._lock:
            states = self.state.setdefault(name, {})
            for gone in set(states) - {d.name for d in site.devices}:
                del states[gone]
            for n, r in results.items():
                st = states.setdefault(n, DeviceState())
                if isinstance(r, Exception):
                    st.error = str(r) or type(r).__name__
                    st.failing_since = st.failing_since or now
                else:
                    st.prev, st.snap = st.snap, r
                    st.last_seen, st.error, st.failing_since = now, None, None
                    r = resources(st)
                    if r.get("cpu") is not None and r.get("memory"):
                        self._remember(self.load_history, (name, n), (
                            round(now), r["cpu"], round(1 - r["memory"]["free"] / r["memory"]["total"], 3), r["temperature"]))
            site = as_it_is(site, states)
            wan = _wan(site, states)
            if wan and wan.get("down_bps") is not None:
                self._remember(self.history, name, (round(now), wan["down_bps"], wan["up_bps"]))
            seen = view(site, dict(states), [], self.interval)
            gw = states.get(site.gateway.name)
            snap = gw.snap if gw and gw.snap and gw.error is None and gw.last_seen == now else {}
            fresh = {n: st.snap for n, st in states.items() if st.error is None and st.last_seen == now}
        name_them(self.store(name), seen["clients"])
        if self.moved:
            self.watch.tell(site, self.moved(name, site, seen, fresh, now), now)
        self._book(name, site, seen, snap, asked.get(site.gateway.name), connected.get(site.gateway.name) or {}, now)
        self._log(name, site, seen, said, now)
        if self.settle:
            self.settle(name, site, seen, fresh, now)

    def fresh(self, name: str, now: float) -> list[dict]:
        with self._lock:
            return [st.snap for st in self.state.get(name, {}).values() if st.snap and st.last_seen == now]

    def _log(self, name: str, site: Site, seen: dict, said: dict[str, dict], now: float) -> None:
        store = self.store(name)
        with self._lock:
            macs = {m for st in self.state.get(name, {}).values() if st.snap for m in _macs(st.snap)}
        for n, got in said.items():
            events = self.logs.take(site, store, n, got, seen["clients"], (seen["devices"].get(n) or {}).get("uptime"), now, macs)
            store.note(f"log:{n}", str(got["last"]))
            self._read[site.id, n] = got["last"]
            if events:
                self.watch.tell(site, events, now)

    def _book(self, name: str, site: Site, seen: dict, snap: dict, asked: dict | None, connected: dict, now: float) -> None:
        """What this poll adds to the site's memory, and whom it concerns."""
        store = self.store(name)
        self._stands_in(site, store, now)
        air.remember(store, [w["bssid"].lower() for d in self.fresh(name, now) for w in d.get("wifi", []) if w.get("bssid")], now)
        first = store.note("watching") is None
        # A gap longer than two rounds is one nobody looked at.
        gap = min(now - self._polled.get(name, now - self.interval), 2 * self.interval + 5)
        self._polled[name] = now
        new = store.here(now, gap, seen["clients"], site.history.presence)
        if not site.history.presence and store._all("select 1 from here limit 1"):
            store.forget_presence()
        if site.history.usage and snap.get("usage"):
            store.usage(now, {m: tuple(v) for m, v in snap["usage"].items() if m not in _macs(snap)})
            # Once for each hour that is over.
            hour = int(now // 3600 - 1) * 3600
            if store.note("uploads") != str(hour):
                store.note("uploads", str(hour))
                findings.book(site, store, detect.uploads(store, hour))
        found: list[dict] = []
        by_ip: dict[str, dict] = {}
        if asked and site.notes_names or connected.get("flows"):
            by_ip = {c["ip"]: c for c in seen["clients"] if c.get("ip")}
            called = {mac: c.name for c in site.clients for mac in site.macs_of(c)}
            by_ip |= {n["ip"]: {"mac": n["mac"], "name": called.get(n["mac"]), "network": by_ip.get(n["ip"], {}).get("network")}
                      for n in snap.get("neighbours", []) if n["ip"] not in by_ip}
            by_mac = {c["mac"]: c for c in seen["clients"]}
            by_ip |= {ip: by_mac[mac] | {"ip": ip} for ip, mac in (connected.get("six") or {}).items() if mac in by_mac and ip not in by_ip}
        if asked and site.notes_names:
            nets = {n.name: n.address.network for n in site.networks if n.name in site.history.names}
            store.names(now, [(by_ip[ip]["mac"], n, a, min(a, b)) for ip, theirs in asked.items() if ip in by_ip
                              and any(_inside(ip, net) for net in nets.values()) for n, (a, b, *_) in theirs.items() if a or b])
            if self.names and site.detection.names:
                found = self.names.judge(site, asked, by_ip, now)
        if asked is not None and site.detection.names and site.detection.connections:
            who = lambda ip: (by_ip.get(ip) or {}).get("mac") or ip                  # noqa: E731
            self.flows.names(site, connected.get("answers") or [], {who(ip) for ip in asked}, {h["whose"] for h in found if h["kind"] == "own-dns"}, now)
        if connected.get("flows") and site.detection.connections:
            found = found + self.flows.judge(site, connected["flows"], by_ip, now)
        if site.detection.names and site.detection.connections:
            for who in learn.look(site, store, asked, connected.get("flows"), *self.flows.named(site, now), by_ip, now):
                store.event("applied", f"What {who} needs is known: there are rules for it to look at", "info")
        if seen["clients"]:
            store.note("watching", "1")
        # A new address comes before the name of who has it. One look later there
        # is a name, or none; whoever waits for a yes need not wait for this.
        late = list(self._nameless.pop(name, {}).values())
        if not first:
            self._nameless[name] = {c["mac"]: dict(c) for c in seen["clients"]
                                    if c["mac"] in new and not c["known"] and not c.get("hostname") and not c.get("waiting") and moves.random(c["mac"])}
            new = [m for m in new if m not in self._nameless[name]]
        is_now = {c["mac"]: c for c in seen["clients"]}
        late = [is_now.get(c["mac"], c) for c in late]
        self.watch.tell(site, self.watch.look(site, store, seen, new, first, now, late) + self.logs.looked_up(site, store, found, now), now)
        if self.onward:
            self.onward(name, site)
        day = str(int(now // 86400))
        if store.note("pruned") != day:
            store.note("pruned", day)
            store.prune(now, site.history.days, site.history.log_days)
            if self.daily:
                threading.Thread(target=self._once_a_day, args=(name,), daemon=True).start()

    def _stands_in(self, site: Site, store: Store, now: float) -> None:
        """Somebody took the router's place, or it is back."""
        real = next((d.name for d in site.devices if d.is_gateway), "")
        who, was = real if site.stood else "", store.note("standing") or ""
        if who == was:
            return
        store.note("standing", who)
        event = store.event("box", f"The router does not answer. {who} has taken over", "bad", who) if who else \
            store.event("box", f"The router is back, {was} is an access point again", "good", real)
        self.watch.tell(site, [event], now)

    def _once_a_day(self, name: str) -> None:
        with self._few:                           # it asks OpenWrt's server, and the day begins for all at once
            self.daily(name)

    def _remember(self, where: dict, key: Any, point: tuple) -> None:
        where.setdefault(key, deque(maxlen=max(10, HISTORY_SECONDS // max(self.interval, 1)))).append(point)

    def run(self) -> None:
        """Each site has its own pace: one that does not answer holds up only
        itself. One that is still being asked is left out until it is done."""
        due: dict[str, float] = {}
        asked: dict[str, Future] = {}
        with ThreadPoolExecutor(max_workers=AT_ONCE, thread_name_prefix="lcc-poll") as ex:
            while not self._stop.is_set():
                self._round = now = time.monotonic()
                names = self.sites()
                for name in names:
                    if name in asked and asked[name].done():
                        del asked[name]
                        due[name] = max(due[name], now)
                    if name not in asked and now >= due.get(name, 0):
                        due[name] = now + self.interval
                        asked[name] = ex.submit(self._quietly, name)
                for gone in set(due) - set(names):
                    del due[gone]
                self._stop.wait(min(1, self.interval))
            ex.shutdown(wait=False, cancel_futures=True)

    def look_again(self, name: str, wait: float = 4) -> None:
        """Something was just done on the spot: the page should see it now and
        not with the next round. A device that does not answer holds nobody up."""
        if self.interval > 0:
            t = threading.Thread(target=self._quietly, args=(name,), daemon=True)
            t.start()
            t.join(wait)

    def _quietly(self, name: str) -> None:
        try:
            with self._lock:
                one = self._rounds.setdefault(name, threading.Lock())
            with one:
                if not self._stop.is_set():
                    self.poll_site(name)
            self._broken.pop(name, None)
        except Exception as e:  # noqa: BLE001 - a broken site must not stop the others
            self._blind(name, e)

    def _blind(self, name: str, e: Exception) -> None:
        """Nobody looks at this site, and nothing else would say so. Once, with the third time in a row."""
        was = self._broken[name] = self._broken.get(name, 0) + 1
        if was != 3 or self._stop.is_set():
            return
        log.error("%s: nobody looks at its devices", name, exc_info=e)
        try:
            self.watch.tell(self.load(name), [self.store(name).event("blind", f"The controller cannot look at the devices of this site: {type(e).__name__}", "bad", detector="monitor")])
        except Exception:  # noqa: BLE001 - its settings may be what is broken
            pass

    def start(self) -> None:
        if self.interval > 0 and not self._thread:
            self._thread = threading.Thread(target=self.run, daemon=True, name="lcc-monitor")
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def goes_round(self) -> bool:
        return bool(self._thread and self._thread.is_alive()) and time.monotonic() - self._round < 60

    # --- reading -------------------------------------------------------------------

    def figures(self, name: str) -> tuple[Site, dict, dict[str, dict], float | None]:
        """The site, what `view` makes of the last answers, each port's counters
        and when the last round was."""
        site = self.load(name)
        with self._lock:
            states = dict(self.state.get(name, {}))
        site = as_it_is(site, states)
        return site, view(site, states, [], self.interval), {n: st.snap.get("netdevs", {}) for n, st in states.items() if st.snap}, self._polled.get(name)

    def snaps(self, name: str) -> dict[str, dict]:
        """What each device said last."""
        with self._lock:
            return {n: st.snap for n, st in self.state.get(name, {}).items() if st.snap}

    def live(self, name: str, site: Site) -> dict:
        with self._lock:
            states = dict(self.state.get(name, {}))
            history = list(self.history.get(name, []))
            loads = {d: list(h) for (n, d), h in self.load_history.items() if n == name}
        site = as_it_is(site, states)
        out = view(site, states, history, self.interval)
        for d, v in out["devices"].items():
            v["load_history"] = loads.get(d, [])
        name_them(self.store(name), out["clients"])
        moves.hints(site, self.store(name), out["clients"])
        return out


# --- the view (pure, so tests feed it snapshots) ----------------------------------------

def as_it_is(site: Site, states: dict[str, DeviceState]) -> Site:
    """While an access point has taken over, that one is the router."""
    st = states.get(site.spare.name) if site.spare else None
    return site.stood_in(keep=True) if st and st.snap and st.error is None and st.snap.get("standing") else site


def _rate(new: dict | None, old: dict | None, get: Callable[[dict], Any]) -> float | None:
    """Bits per second between two snapshots; None across a reset or a gap."""
    if not new or not old:
        return None
    try:
        a, b = get(old), get(new)
    except (KeyError, TypeError):
        return None
    dt = new["time"] - old["time"]
    if a is None or b is None or dt <= 0 or b < a:
        return None
    return round((b - a) * 8 / dt)


def _netdev_rate(st: DeviceState, dev: str, key: str) -> float | None:
    if st.error is not None:
        return None                     # the last answer is history, not now
    return _rate(st.snap, st.prev, lambda s: s["netdevs"][dev][key])


def _share(new: dict | None, old: dict | None, get: Callable[[dict], Any]) -> float | None:
    """How much of the whole CPU, all cores, `get`'s ticks took since the last poll."""
    try:
        whole = new["system"]["cpu"]["all"] - old["system"]["cpu"]["all"]
        part = get(new) - get(old)
    except (KeyError, TypeError):
        return None
    return round(min(part / whole, 1), 4) if whole > 0 and part >= 0 else None


def resources(st: DeviceState) -> dict[str, Any]:
    """What a device has left. Bytes, shares from 0 to 1, degrees."""
    s = st.snap if st.error is None else None
    if not s:
        return {}
    sysinfo = s.get("system", {})
    out: dict[str, Any] = {"cpu": _share(s, st.prev, lambda x: x["system"]["cpu"]["busy"]),
                           "temperature": sysinfo.get("temperature")}
    mem = sysinfo.get("memory") or {}
    if mem.get("total"):
        out["memory"] = {"total": mem["total"], "free": mem.get("available") or 0}
    for k in ("storage", "tmp"):
        v = sysinfo.get(k) or {}
        if v.get("total"):
            out[k] = {"total": v["total"] * 1024, "free": (v.get("free") or 0) * 1024}
    c = sysinfo.get("connections") or {}
    if c.get("max"):
        out["connections"] = {"total": c["max"], "free": c["max"] - (c.get("count") or 0)}
    programs = [{"name": n, "memory": p["memory"] * 1024, "count": p["count"],
                 "cpu": _share(s, st.prev, lambda x, n=n: x["programs"][n]["ticks"])}
                for n, p in (s.get("programs") or {}).items()]
    out["programs"] = sorted(programs, key=lambda p: -p["memory"])[:15]
    return out


def _wan(site: Site, states: dict[str, DeviceState]) -> dict | None:
    gw = site.gateway
    st = states.get(gw.name)
    if not st or not st.snap or not gw.wan:
        return None
    faces, two = st.snap.get("interfaces", {}), (st.snap.get("lines") or {}) if gw.wan2 else {}
    used = two.get("used") if two.get("used") in gw.lines else "wan"
    iface, line = faces.get(used) or {}, gw.lines[used]
    dev = iface.get("device") or line.device(used)
    port = st.snap.get("netdevs", {}).get(line.port) or {}
    # Of two: which one it is, and whether each would do.
    both = {"line": used, "lines": {n: bool((two.get("lines") or {}).get(n)) for n in gw.lines}} if two else {}
    return both | {"device": dev, "port": line.port, "reachable": st.error is None,
            "up": bool(iface.get("up")) and st.error is None,
            "online": (st.snap.get("internet") or {}).get("online") if st.error is None else None,
            "ms": (st.snap.get("internet") or {}).get("ms") if st.error is None else None,
            "names": (st.snap.get("asks") or {}).get("ok") if st.error is None else None, "mended": (st.snap.get("asks") or {}).get("mended"),
            "uptime": iface.get("uptime"), "speed": port.get("speed") if (port.get("speed") or -1) > 0 else None,
            "down_bps": _netdev_rate(st, dev, "rx"), "up_bps": _netdev_rate(st, dev, "tx")}


def plain_ddns(said: str) -> str:
    """The updater speaks of programs and their exit codes."""
    for part, words in (("nslookup error", "the name leads nowhere yet. It has to exist at the provider first"),
                        ("not accepted", "the provider refuses it: user, password or name are wrong"),
                        ("No update send", "the line has no public address. Behind another router, take the address as the internet sees it"),
                        ("etch Error", "the provider does not answer, or refuses it"), ("cURL Error", "the provider does not answer, or refuses it")):
        if part in said:
            return words
    return said


def _names(site: Site, gw: dict | None) -> dict[str, dict]:
    """The names that follow our address: what was sent last and when, or what is wrong."""
    got, out = (gw or {}).get("ddns") or {}, {}
    for x in site.ddns:
        parts = [got[k] for k in (x.id, f"{x.id}_v6") if k in got]
        if parts:
            sent = [p["ago"] for p in parts if p.get("ago") is not None]
            out[x.name] = {"ip": ", ".join(p["ip"] for p in parts if p.get("ip")) or None, "ago": max(sent) if sent else None,
                           "error": next((plain_ddns(p["error"]) for p in parts if p.get("error")), None)}
    return out


def _tunnels(site: Site, gw: dict | None) -> dict[str, dict]:
    """Per WireGuard interface and name: how long ago it was heard, and what went over it.
    A line to another site is asked something all the time, so silence means it is down."""
    got, out = (gw or {}).get("wg"), {}
    for v in (site.vpn, site.links) if got is not None else ():
        if v and v.name in got:
            here = got[v.name]
            out[v.name] = {p.name: {"ago": x.get("ago"), "rx": x.get("rx", 0), "tx": x.get("tx", 0), "up": x.get("ago") is not None and x["ago"] < HEARD}
                           for p in v.peers if p.enabled for x in [here.get(p.public_key) or {}]}
    return out


def _ways(site: Site, gw: dict | None) -> dict[str, dict]:
    """The ways out through a provider. None is up that was not heard lately: it is asked all the time."""
    got = (gw or {}).get("wg")
    return {} if got is None else {e.name: {"ago": x.get("ago"), "rx": x.get("rx", 0), "tx": x.get("tx", 0), "up": x.get("ago") is not None and x["ago"] < HEARD}
                                   for e in site.exits if e.enabled and e.name in got for x in [got[e.name].get(e.public_key) or {}]}


def _inside(ip: str, net: Any) -> bool:
    """IPv6 names are left out: their address does not say which network."""
    try:
        return ipaddress.ip_address(ip) in net
    except (ValueError, TypeError):
        return False


def _macs(snap: dict) -> set[str]:
    return {(d.get("mac") or "").lower() for d in snap.get("netdevs", {}).values()} - {"", "00:00:00:00:00:00"}


def _fdb(snap: dict) -> dict[str, tuple[str, float]]:
    """mac → (port, age) over every bridge, the freshest entry per MAC."""
    out: dict[str, tuple[str, float]] = {}
    for entries in snap.get("fdb", {}).values():
        for e in entries:
            if e.get("local") or not e.get("port"):
                continue
            mac = e["mac"].lower()
            if mac not in out or e["age"] < out[mac][1]:
                out[mac] = (e["port"].removeprefix(BUNDLE), e["age"])
    return out


def _links(site: Site, snaps: dict[str, dict]) -> dict[str, dict]:
    """device → {device, port}: the port of the device it hangs off.

    A sees B on port p. That is B's direct uplink unless some C, also seen by
    A on p, sees B on a different port than the one it sees A on (C sits in
    between, as in gateway → ap1 → ap2)."""
    macs = {n: _macs(s) for n, s in snaps.items()}
    fdb = {n: _fdb(s) for n, s in snaps.items()}

    def port_of(a: str, b: str) -> str | None:
        for m in macs.get(b, ()):
            if m in fdb.get(a, {}):
                return fdb[a][m][0]
        return None

    # Grow the tree from the gateway, so links point away from it.
    out: dict[str, dict] = {}
    placed = [site.gateway.name] if site.gateway.name in snaps else []
    progress = True
    while progress:
        progress = False
        for b in [n for n in snaps if n not in placed]:
            for a in placed:
                p = port_of(a, b)
                if p is None:
                    continue
                between = any(c not in (a, b) and port_of(a, c) == p
                              and port_of(c, b) is not None and port_of(c, b) != port_of(c, a)
                              for c in snaps)
                if not between:
                    out[b] = {"device": a, "port": p}
                    placed.append(b)
                    progress = True
                    break
    return out


def uncarried(site: Site, links: dict[str, dict]) -> list[dict]:
    """Networks that a device needs and the port in front of it does not have:
    whoever joins its Wi-Fi there gets no address, and nothing else says so."""
    devs = {d.name: d for d in site.devices}
    needs: dict[str, dict[str, str]] = {}       # device → network → what for
    for d in devs.values():
        mine = needs.setdefault(d.name, {})
        for w in site.sent_by(d.name):
            if w.enabled:
                mine.setdefault(w.network, w.ssid)
    kids = lambda n: [b for b, x in links.items() if x["device"] == n]                  # noqa: E731

    def below(n: str) -> dict[str, str]:
        out = dict(needs.get(n, {}))
        for b in kids(n):
            out = below(b) | out
        return out
    has = lambda p: {*p.tagged, *([p.untagged] if p.untagged else [])}                  # noqa: E731
    out = []
    for b, x in links.items():
        port = devs[x["device"]].ports.get(x["port"]) if x["device"] in devs else None
        if port is None or b not in devs:
            continue
        for net, what in sorted(below(b).items()):
            if net not in has(port):
                out.append({"device": b, "network": net, "for": what, "at": x["device"], "port": x["port"]})
            elif not any(net in has(p) for p in devs[b].ports.values()):
                out.append({"device": b, "network": net, "for": what, "at": b, "port": None})
    return out


def view(site: Site, states: dict[str, DeviceState], history: list, interval: int) -> dict:
    now = time.time()
    # Where devices hang comes from every last answer (an AP that just went
    # away stays in its place, marked offline); everything else only from
    # devices that answered this round.
    links = _links(site, {n: st.snap for n, st in states.items() if st.snap})
    snaps = {n: st.snap for n, st in states.items() if st.snap and st.error is None}
    uplinks: dict[str, set[str]] = {}          # device → ports leading to other devices
    for b, link in links.items():
        uplinks.setdefault(link["device"], set()).add(link["port"])
        if b not in snaps or link["device"] not in snaps:
            continue
        for p, _ in [_fdb(snaps[b]).get(m, (None, 0)) for m in _macs(snaps[link["device"]])]:
            if p:
                uplinks.setdefault(b, set()).add(p)
    device_macs = set().union(*(_macs(s) for s in snaps.values())) if snaps else set()
    whose = {m: n for n, st in states.items() if st.snap for m in [((st.snap.get("netdevs") or {}).get(MESH) or {}).get("mac")] if m}

    devices = {}
    for d in site.devices:
        st = states.get(d.name)
        out: dict[str, Any] = {"polled": st is not None}
        if st:
            out |= {"reachable": st.error is None and st.snap is not None, "last_seen": st.last_seen,
                    "offline_since": st.failing_since, "error": st.error, "replaced": st.error == OTHER_KEY}
            # Its address is the other one's now, and that one has another key.
            if site.stood and out["replaced"]:
                out |= {"replaced": False, "error": "it does not answer"}
        s = st.snap if st and st.error is None else None
        if s:
            sysinfo = s.get("system", {})
            mem = sysinfo.get("memory", {})
            out["uptime"] = sysinfo.get("uptime")
            if s.get("time") and st.last_seen and abs(off := s["time"] - st.last_seen) > 120:
                out["clock_off"] = round(off)              # seconds, less than 0 is behind
            out["load"] = (sysinfo.get("load") or [None])[0]
            if mem.get("total"):
                out["memory_used"] = round(1 - (mem.get("available") or 0) / mem["total"], 3)
            out["resources"] = resources(st)
            names = [*d.ports, *(w.port for w in d.lines.values())]
            together = {p: [p, *x.beside] for p, x in d.ports.items() if x.beside}
            ports = {}
            for p in names:
                dev = BUNDLE + p if p in together else p
                nd = s.get("netdevs", {}).get(dev)
                if nd is None:
                    continue
                ports[p] = {"up": nd.get("carrier", nd.get("up")), "speed": nd.get("speed") if (nd.get("speed") or -1) > 0 else None,
                            "rx_bps": _netdev_rate(st, dev, "rx"), "tx_bps": _netdev_rate(st, dev, "tx"),
                            "to": next((b for b, l in links.items() if l["device"] == d.name and l["port"] == p), None)}
                if p in d.doors:
                    got = (s.get("doors") or {}).get(p) or {}
                    ports[p]["login"] = {"user": got.get("user"), "mac": got.get("mac"), "network": next((n.name for n in site.networks if n.vlan == got.get("vlan")), None)}
                if p in together:
                    ports[p]["cables"] = {x: bool((s["netdevs"].get(x) or {}).get("carrier")) for x in together[p]}
            out["ports"] = ports
            out["unused"] = sorted(p for p, nd in s.get("netdevs", {}).items() if nd.get("physical") and p not in names and not any(p in x for x in together.values()))
            if not d.is_switch:
                out["wifi"] = [{"ssid": w.get("ssid"), "band": w.get("band"), "channel": w.get("channel"),
                                "stations": len(w.get("stations", []))} for w in s.get("wifi", [])]
            if site.meshed(d.name):
                out["mesh"] = [{"device": whose[x["mac"]], "signal": x.get("signal")} for x in s.get("mesh", []) if x.get("mac") in whose and (x.get("quiet") or 0) < 60000]
        out["uplink"] = links.get(d.name)
        devices[d.name] = out

    # --- clients
    known = {m: c for c in site.clients for m in site.macs_of(c)}
    wlans, by_vlan = {w.ssid: w for w in (site.wifi.wlans if site.wifi else [])}, {n.vlan: n.name for n in site.networks}
    clients: dict[str, dict] = {}

    def entry(mac: str) -> dict:
        return clients.setdefault(mac, {"mac": mac})

    for name, s in snaps.items():
        st = states[name]
        prev_st = {(w.get("iface"), x["mac"]): x for w in (st.prev or {}).get("wifi", []) for x in w.get("stations", [])}
        for w in s.get("wifi", []):
            for x in w.get("stations", []):
                c = entry(x["mac"])
                old = prev_st.get((w.get("iface"), x["mac"]))
                dt = s["time"] - st.prev["time"] if st.prev else 0
                c["via"] = {"device": name, "ssid": w.get("ssid"), "band": w.get("band"), "signal": x.get("signal")}
                wlan = wlans.get(w.get("ssid"))
                if x.get("key") or x.get("user") and wlan and wlan.enterprise:
                    c["login"] = {"key": x["key"]} if x.get("key") else {"user": x["user"], "external": bool(wlan.radius)}
                c["network"] = by_vlan.get(x.get("vlan")) or (wlan.network if wlan else None)
                if old and dt > 0 and None not in (x.get("rx"), x.get("tx"), old.get("rx"), old.get("tx")) \
                        and x["rx"] >= old["rx"] and x["tx"] >= old["tx"]:
                    c["up_bps"] = round((x["rx"] - old["rx"]) * 8 / dt)
                    c["down_bps"] = round((x["tx"] - old["tx"]) * 8 / dt)
    wifi_ifaces = {w.get("iface") for s in snaps.values() for w in s.get("wifi", [])}
    for name, s in snaps.items():
        for mac, (port, age) in _fdb(s).items():
            # phy0-ap0-v20: where the ones of phy0-ap0 are whose login leads to VLAN 20.
            if age > SEEN_SECONDS or mac in device_macs or port in uplinks.get(name, ()) or re.sub(r"-v\d+$", "", port) in wifi_ifaces:
                continue
            c = entry(mac)
            c.setdefault("via", {"device": name, "port": port})
            spec = site.device(name).ports.get(port) if name in {d.name for d in site.devices} else None
            if spec and spec.login:
                got = (s.get("doors") or {}).get(port) or {}
                if by_vlan.get(got.get("vlan")):
                    c.setdefault("network", by_vlan[got["vlan"]])
                if got.get("mac") == mac and got.get("user"):
                    c["login"] = {"user": got["user"], "external": bool(spec.radius)}
            elif spec and spec.untagged and not spec.tagged:
                c.setdefault("network", spec.untagged)          # an access port has one network
    gws = snaps.get(site.gateway.name)          # None while the gateway does not answer
    if gws:
        net_of_dev = {v.get("device"): k for k, v in gws.get("interfaces", {}).items() if k != "lcc_out"}
        nets = {n.name for n in site.networks}
        # A neighbour entry stays for a long time after a client left (STALE
        # looks the same in /proc/net/arp), so it only adds the address to a
        # client that a WLAN or a bridge table shows right now.
        for n in gws.get("neighbours", []):
            net = net_of_dev.get(n["device"])
            if net not in nets or n["mac"] not in clients:
                continue
            c = clients[n["mac"]]
            if c.setdefault("network", net) == net:         # else from before it moved
                c.setdefault("ip", n["ip"])
        ranges = {n.name: n.address.network for n in site.networks}
        for lease in gws.get("leases", []):
            c = clients.get(lease["mac"])
            if c is None:
                continue
            c["hostname"] = lease.get("name") or c.get("hostname")
            # Until it runs out, the lease from the network it was in before stays.
            if c.get("network") not in ranges or ipaddress.ip_address(lease["ip"]) in ranges[c["network"]]:
                c["ip"] = lease["ip"]
    cut = (gws or {}).get("cut") or {}
    waits = {n.name for n in site.networks if n.new_devices == "wait"}
    # Who has not passed the welcome page of its network yet.
    doors = {n.name: (cut.get("passed") or {}).get(str(n.vlan), {}) for n in site.networks if n.welcome and "passed" in cut}
    paused = {m: round(gws["time"] + left) for m, left in (cut.get("paused") or {}).items()} if gws else {}
    for mac, c in clients.items():
        k = known.get(mac)
        if mac in (cut.get("banned") or []):
            c["banned"] = True
        if k is None and c.get("network") in waits and mac not in (cut.get("known") or []):
            c["waiting"] = True
        if k is None and c.get("network") in doors and mac not in (cut.get("known") or []):
            left = doors[c["network"]].get(mac)
            c["passed"] = round(gws["time"] + left) if left else False
        c["known"] = k is not None
        if k:
            c["name"] = k.name
            c.setdefault("network", k.network)
            if mac not in k.all_macs:
                c["moved"] = True          # under an address it was not known by when it was entered (lcc.moves)
    # A stranger that calls itself like a known client that is not here under
    # any of its MACs is probably that client with a new (private) MAC. Only a
    # hint: many devices send no name or a generic one.
    absent = {c.name: c for c in site.clients if not any(m in clients for m in site.macs_of(c))}
    by_name = {n.lower(): c for n, c in absent.items()}
    for c in clients.values():
        if not c["known"] and c.get("hostname") and c["hostname"].lower() in by_name:
            c["maybe"] = by_name[c["hostname"].lower()].name

    # --- networks and firewall (the gateway's view)
    networks = {}
    rules = {}
    if gws:
        st = states[site.gateway.name]
        for n in site.networks:
            dev = (gws.get("interfaces", {}).get(n.name) or {}).get("device")
            if dev:
                networks[n.name] = {"down_bps": _netdev_rate(st, dev, "tx"), "up_bps": _netdev_rate(st, dev, "rx"),
                                    "clients": sum(1 for c in clients.values() if c.get("network") == n.name)}
        counted = gws.get("rules", {})
        for r in [*site.firewall.rules, *site.firewall.redirects]:
            name = r.options.get("name", r.id)
            if name in counted:
                rules[r.id] = counted[name]

    return {"interval": interval, "time": now, "standing": site.gateway.name if site.stood else None, "devices": devices, "wan": _wan(site, states),
            "networks": networks, "clients": sorted(clients.values(), key=lambda c: (not c["known"], c.get("name") or c.get("hostname") or c["mac"])),
            "rules": rules, "paused": paused, "uncarried": uncarried(site, links), "ddns": _names(site, gws), "tunnels": _tunnels(site, gws), "exits": _ways(site, gws),
            "intrusion": (gws or {}).get("intrusion"), "history": history,
            "detectors": health.detectors(site, gws, now, states[site.gateway.name].prev) + health.apart(site, snaps) if gws else []}
