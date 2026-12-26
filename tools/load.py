"""How much one controller carries: made-up sites, all asked every 30 seconds.

    PYTHONPATH=src python tools/load.py [--sites 10] [--aps 9] [--clients 300]

No device is asked: what they would answer is made up here, as much of it as a
busy one sends. So it says what the controller itself needs, without the SSH
connections. docs/operating.md, "How big", has both.
"""

from __future__ import annotations

import argparse
import random
import resource
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from ruamel.yaml import YAML

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from lcc import server  # noqa: E402
from lcc.load import load_site  # noqa: E402

DEMO, EVERY = ROOT / "examples" / "demo", 30


def make(folder: Path, sites: int, aps: int, clients: int) -> None:
    y = YAML()
    for s in range(sites):
        d = y.load((DEMO / "site.yml").read_text())
        for k in ("threat_blocking", "counters", "integrations"):
            d.pop(k, None)
        lan = d["networks"][0]["name"]
        d["name"], d["networks"][0]["address"] = f"s{s}", f"10.{s}.0.1/20"
        d["devices"] = [x for x in d["devices"] if x["role"] == "gateway"]
        d["devices"][0]["address"] = f"10.{s}.0.1"
        d["devices"] += [{"name": f"ap{a}", "role": "ap", "address": f"10.{s}.15.{a + 2}", "ports": {"lan": lan}, "radios": {}} for a in range(aps)]
        d["clients"] = [{"name": f"c{c}", "mac": f"02:{s:02x}:00:00:{c >> 8:02x}:{c & 255:02x}", "network": lan, "host": 300 + c} for c in range(clients)]
        d["history"] = {"usage": True, "presence": True}
        d["firewall"] = {k: v for k, v in d["firewall"].items() if k not in ("rules", "port_forwards")}
        at = folder / f"s{s}"
        at.mkdir(parents=True)
        with (at / "site.yml").open("w") as f:
            y.dump(d, f)
        (at / "secrets.yml").write_text((DEMO / "secrets.yml").read_text())
        load_site(at)
    for a in (["init", "-q"], ["add", "."], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"]):
        subprocess.run(["git", "-C", str(folder), *a], check=True, capture_output=True, timeout=60)


def answers(rounds: dict[tuple[str, str], int], site: Any, name: str) -> dict:
    """What a device says when it is asked."""
    now, ap = time.time(), 0 if name == site.gateway.name else int(name[2:]) + 1
    k = rounds[(site.name, name)] = rounds.get((site.name, name), 0) + 1
    aps, macs = len(site.devices) - 1, [c.mac for c in site.clients]
    snap: dict[str, Any] = {
        "time": now, "system": {"uptime": 86400 + k * 30, "load": [.2], "memory": {"total": 1e9, "available": 5e8}},
        "netdevs": {"lan1": {"up": True, "carrier": True, "speed": 1000, "rx": k * 1000, "tx": k * 5000, "mac": f"02:ff:{ap:02x}:00:00:01"}},
        "interfaces": {}, "fdb": {}, "leases": [], "neighbours": [], "wifi": [], "rules": {},
        "log": {"last": k * 20, "missed": 0, "lines": [(now - j, 6, f"hostapd: phy1-ap0: AP-STA-CONNECTED {random.choice(macs)}") for j in range(20)]}}
    if ap:
        snap["wifi"] = [{"iface": f"phy{b}-ap0", "ssid": site.wifi.wlans[0].ssid, "band": ["2g", "5g"][b], "channel": 1 + 35 * b, "bssid": f"02:fe:{ap:02x}:00:00:{b:02x}",
                         "stations": [{"mac": m, "signal": -50 - random.randint(0, 20), "rx": k * 1000, "tx": k * 9000} for m in macs[ap - 1::aps][b::2]]} for b in (0, 1)]
        return snap
    ips = {c.mac: str(site.client_ip(c.name)) for c in site.clients}
    snap["fdb"] = {"br-lan": [{"mac": m, "port": "lan1", "local": False, "age": 2} for m in macs]}
    snap["leases"] = [{"mac": c.mac, "ip": ips[c.mac], "name": c.name, "expires": 0} for c in site.clients]
    snap["neighbours"] = [{"mac": m, "ip": ip, "device": "br-lan.10"} for m, ip in ips.items()]
    snap["usage"], snap["internet"] = {m: [k * 5000, k * 500] for m in macs}, {"online": True, "ms": 9}
    snap["names"] = {ip: {f"n{j}.example.com": [k * 3, 0] for j in range(20)} for ip in list(ips.values())[:100]}
    return snap


def cpu() -> float:
    r = resource.getrusage(resource.RUSAGE_SELF)
    return r.ru_utime + r.ru_stime


def main() -> int:
    p = argparse.ArgumentParser(description="how much one controller carries")
    for name, n, what in (("sites", 10, "how many"), ("aps", 9, "access points per site"), ("clients", 300, "per site"), ("seconds", 60, "how long to look")):
        p.add_argument(f"--{name}", type=int, default=n, help=what)
    a = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="lcc-load-") as t:
        make(Path(t) / "sites", a.sites, a.aps, a.clients)
        app = server.create_app(server.Config(Path(t) / "sites", monitor_interval=EVERY, data=Path(t) / "data"))
        ctl, rounds, took = app.state.controller, {}, []
        ctl.monitor._poll = lambda site, name: answers(rounds, site, name)
        ctl.monitor.daily = None
        whole = ctl.monitor.poll_site

        def timed(name: str) -> None:
            b = time.perf_counter()
            whole(name)
            took.append(time.perf_counter() - b)
        ctl.monitor.poll_site = timed
        with TestClient(app, "http://localhost") as c:
            while len(took) < a.sites:
                time.sleep(.1)
            print(f"{a.sites} sites, {a.sites * (a.aps + 1)} devices, {a.sites * a.clients} clients")
            n, w, u = len(took), time.time(), cpu()
            time.sleep(a.seconds)
            print(f"at rest: {100 * (cpu() - u) / (time.time() - w):.1f} % of one core, a site takes {sum(took[n:]) / max(1, len(took) - n):.2f} s of every {EVERY}")

            def ask(method: str, path: str, **more: Any) -> None:
                b = time.perf_counter()
                r = c.request(method, f"/api/{path}", **more)
                print(f"{method} {path}: {1000 * (time.perf_counter() - b):.0f} ms, {len(r.content) // 1024} KB" + ("" if r.status_code == 200 else f", {r.status_code} {r.text[:200]}"))
            for _ in range(2):
                for path in ("sites", "sites/s0", "sites/s0/pending", "sites/s0/live", "sites/s0/events", "sites/s0/usage", "metrics", "across"):
                    ask("GET", path)
            ask("PUT", "sites/s0/clients/c5", json={"mac": "02:00:00:00:00:05", "network": "lan", "host": 305, "note": "x"})
            b = time.perf_counter()
            many = [threading.Thread(target=lambda: [c.get(f"/api/sites/s{random.randrange(a.sites)}/live") for _ in range(5)]) for _ in range(6)]
            for x in many:
                x.start()
            for x in many:
                x.join()
            print(f"six people at once, 30 times the live view: {time.perf_counter() - b:.2f} s")
        size = sum(f.stat().st_size for f in (Path(t) / "data").rglob("*") if f.is_file())
        print(f"{resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024} MB of memory at most, {size / 1e6:.0f} MB on the disk so far")
    return 0


if __name__ == "__main__":
    sys.exit(main())
