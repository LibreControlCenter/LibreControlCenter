"""Where the time of an apply goes, on the virtual router.

    PYTHONPATH=src python -m tests.lab.times [change ...]

Without KVM everything on the router takes several times as long as on a real
one; what is waited for on purpose takes as long as there.
"""
import sys
import tempfile
import time
from pathlib import Path

from . import vm
from .home import Home

TABLET = {"mac": "02:00:00:00:00:99", "network": "lan", "host": 77}


def _device(h, **what):
    h.change(gw=what)


def _wifi(h, name="Demo", **what):
    w = next(x for x in h.api("GET", "")["wifi"]["wlans"] if x["ssid"] == name)
    h.api("POST", "/changes", {"ops": [{"op": "put", "collection": "wlans", "key": w["id"], "value": {k: v for k, v in (w | what).items() if k != "id"}}], "message": "lab"})


def _rule(h):
    h.change(gw={"files": [{"path": "/etc/nftables.d/50-lab.nft", "content": "chain lab {\n\ttype filter hook forward priority 10; policy accept;\n}\n"}]})


CHANGES = {
    "client": lambda h: h.change(tablet=TABLET),
    "rule": _rule,
    "file": lambda h: _device(h, files=[{"path": "/etc/lab/a", "content": "a\n"}]),
    "wifi": lambda h: _wifi(h, isolate=True),

    "channel": lambda h: h.api("PUT", "/sections/wifi", {**(w := h.api("GET", "")["wifi"]), "bands": {b: v | ({"channel": 44} if b == "5g" else {}) for b, v in w["bands"].items()}}),
    "nothing": lambda h: None,
}


def seconds(clock: str) -> int:
    h, m, s = clock.split(":")
    return int(h) * 3600 + int(m) * 60 + int(s)


def one(name: str) -> str:
    with tempfile.TemporaryDirectory(prefix="lcc-times-") as t:
        h = Home(Path(t))
        try:
            h.router.stay(how="busy")
            CHANGES[name](h)
            start = time.monotonic()
            j = h.apply()
            took = time.monotonic() - start
            log = h.router.ssh("cat /tmp/lcc-apply/log; echo; echo reload; cat /tmp/lcc-reload.log", check=False)
        finally:
            h.close()
    out, was = [f"{name}: {j['state']}, {took:.1f} s for whoever pressed the button"], None
    for line in log.splitlines():
        clock, _, what = line.partition(" ")
        if clock.count(":") != 2:
            was = None if line == "reload" else was
            continue
        out.append(f"  {'' if was is None else f'+{seconds(clock) - was}':>4}  {what}")
        was = seconds(clock)
    return "\n".join(out if j["state"] == "ok" else [*out, j["log"][-1500:]])


if __name__ == "__main__":
    vm.golden()
    for name in sys.argv[1:] or CHANGES:
        print(one(name), flush=True)
