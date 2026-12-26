"""What the radios hear: the Wi-Fis around, how full each channel is, and
which one would be better. A scan is asked for by somebody, never by itself,
because the radio is away from its own channel for some seconds."""

from __future__ import annotations

import json
import random
import re
import time
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, Request

from . import actions, findings
from .credentials import wifi_text
from .load import load_site
from .model import Site

SCRIPT = (Path(__file__).parent / "air.uc").read_text()
REMOTE = 'f=$(mktemp); cat > "$f"; ucode "$f"; rc=$?; rm -f "$f"; exit $rc'
# Where a channel is looked for: on 2.4 GHz the three that do not touch, on
# 5 GHz the start of each 80 MHz block, on 6 GHz the ones clients search first.
START = {"2g": [1, 6, 11], "5g": [36, 52, 100, 116, 132, 149], "6g": list(range(5, 230, 16))}
RADAR = range(52, 145)                    # shared with weather radar
MOST = 20                                 # strangers one scan tells about: anybody can send a thousand names


def _width(htmode: str | None) -> int:
    n = re.search(r"\d+", htmode or "")
    return int(n[0]) if n else 20


def mhz(band: str, channel: int) -> int:
    return 2484 if channel == 14 and band == "2g" else {"2g": 2407, "5g": 5000, "6g": 5950}[band] + 5 * channel


def block(band: str, channel: int, width: int) -> tuple[float, float]:
    """The part of the band it takes, in MHz."""
    if band == "2g" or width <= 20:
        f = mhz(band, channel)
        return (f - 10, f + 10) if width <= 20 else (f - 10, f + 30) if channel <= 7 else (f - 30, f + 10)
    first = {"5g": 149 if channel >= 149 else 36, "6g": 1}[band]
    n = width // 5
    low = first + (channel - first) // n * n
    return mhz(band, low) - 10, mhz(band, low) - 10 + width


def spread(band: str, n: dict) -> tuple[float, float]:
    """The same for a Wi-Fi that was heard."""
    vht = n.get("vht") or {}
    wide = max([int(w) for w in re.findall(r"\d+", f"{vht.get('channel_width') or ''}") if int(w) in (80, 160)] or [0])
    if band == "2g" and n.get("side") in ("above", "below") and (n.get("width") or 20) > 20:
        f = mhz(band, n["channel"])
        return (f - 10, f + 30) if n["side"] == "above" else (f - 30, f + 10)
    return block(band, n["channel"], wide or (40 if (n.get("width") or 20) > 20 else 80 if band == "6g" else 20))


def loud(signal: float) -> float:
    """0: hardly there. 1: next to it."""
    return max(0.0, min(1.0, (signal + 92) / 42))


def crowd(band: str, channel: int, width: int, heard: list[dict]) -> float:
    a, b = block(band, channel, width)
    out = 0.0
    for n in heard:
        x, y = spread(band, n)
        over = min(b, y) - max(a, x)
        if over > 0:
            out += loud(n["signal"]) * (0.4 + 0.6 * over / (b - a))      # a part of the channel holds up all of it
    return round(out, 2)


def _strength(band: str, channel: int, width: int, r: dict) -> float | None:
    """What it may send with there, in dBm: what the weakest part of the channel
    allows, and no more than the site wants. None: the device did not say."""
    allowed = {int(k): v for k, v in (r.get("power") or {}).items()}
    a, b = block(band, channel, width)
    parts = [v for k, v in allowed.items() if a < mhz(band, k) < b and (band != "2g" or k == channel)]
    return min(*parts, r.get("most") or 99, 99) if parts else None


def remember(store: Any, bssids: list[str], now: float) -> None:
    """The addresses our own access points send with, kept for a month: one
    that is switched off right now is still ours."""
    had = json.loads(store.note("bssids") or "{}")
    new = {b: t for b, t in had.items() if t > now - 30 * 86400} | {b: int(now) for b in bssids if had.get(b, 0) < now - 86400}
    if new != had:
        store.note("bssids", json.dumps(new))


def judge(site: Site, raw: dict, now: int, own: set[str] | None = None) -> dict:
    """`own`: the addresses of our access points. Anybody can use our name, so
    one with another address is `foreign`, unless the site says it is fine."""
    names = {w.ssid for w in site.wifi.wlans} if site.wifi else set()
    fine = (own or set()) | {b.lower() for b in (site.wifi.also_ours if site.wifi else [])}
    foreign = lambda n: bool(own) and n.get("ssid") in names and str(n.get("bssid")).lower() not in fine      # noqa: E731
    out = {"at": now, "radios": []}
    for r in raw.get("radios", []):
        band = r.get("band")
        if not r.get("channel") or band not in START:
            continue
        width, heard, allowed = _width(r.get("htmode")), [], set(r.get("channels") or [])
        for n in r["neighbours"]:
            if isinstance(n.get("signal"), (int, float)) and n.get("channel"):
                heard.append({**{k: n.get(k) for k in ("ssid", "bssid", "channel", "signal", "open")}, "ours": n.get("ssid") in names and not foreign(n), "foreign": foreign(n), "span": spread(band, n)})
                heard[-1]["_"] = n
        score = lambda c: crowd(band, c, width, [h["_"] for h in heard])   # noqa: E731, B023
        fits = lambda c: (band != "6g" or c < 94) if not allowed else all(x in allowed for x in range(c, c + max(1, width // 20 if band != "2g" else 1) * 4, 4))   # noqa: E731, B023
        strong = lambda c: _strength(band, c, width, r)      # noqa: E731, B023
        mesh = site.wifi.mesh if site.wifi else None
        channels = [{"channel": c, "crowd": score(c), "radar": band == "5g" and any(x in RADAR for x in range(c, c + width // 5, 4)), "power": strong(c)} for c in START[band] if fits(c)]
        if mesh and mesh.band == band:             # it may not go where a radar can chase it away
            channels = [c for c in channels if not c["radar"]]
        here, power = score(r["channel"]), strong(r["channel"])
        top = max((p for p in (power, *(c["power"] for c in channels)) if p is not None), default=0)
        weak = lambda p: 0 if p is None else (top - p) / 10      # 10 dB less is as bad as a loud neighbour   # noqa: E731, B023
        costs = lambda c: c["crowd"] + (0.6 if c["radar"] else 0) + weak(c["power"])      # noqa: E731, B023
        best = min(channels, key=lambda c: (costs(c), c["channel"]), default=None)
        better = best and best["channel"] != r["channel"] and costs(best) + 0.5 < here + weak(power)
        s = next((s for s in r.get("survey") or [] if s.get("mhz") == mhz(band, r["channel"])), None)
        out["radios"].append({
            "band": band, "channel": r["channel"], "width": width, "crowd": here, "power": power, "span": block(band, r["channel"], width), "channels": channels,
            "suggest": best["channel"] if better else None, "error": r.get("error"),
            "busy": round(s["busy"] / s["active"], 2) if s and s.get("active", 0) > 1000 and s.get("busy") is not None else None,
            "neighbours": sorted(({k: v for k, v in h.items() if k != "_"} for h in heard), key=lambda h: -h["signal"])})
    return out


def pretend(site: Site, device: str) -> dict:
    """What a device in the demo hears."""
    rnd = random.Random(device + str(int(time.time()) // 600))
    names = ["FRITZ!Box 7590 AK", "Vodafone-6C21", "WLAN-448103", "TP-Link_9F3A", "MagentaWLAN-X2P", "", "EasyBox-117", "DIRECT-hp LaserJet"]
    radios = []
    for band, r in (site.wifi.radios if site.wifi else {}).items():
        chans = {"2g": [1, 1, 1, 2, 6, 11, 11], "5g": [36, 36, 44, 100]}.get(band, [])
        ours = [{"ssid": w.ssid, "bssid": f"02:1c:00:00:0{i}:01", "channel": r.channel, "signal": -63 - 2 * i, "vht": {"channel_width": 80} if band == "5g" else None}
                for i, w in enumerate(site.wifi.wlans) if band in w.bands and w.enabled and not w.toggle and r.channel != "auto"] if len(site.devices) > 1 else []
        radios.append({"band": band, "channel": r.channel if r.channel != "auto" else {"2g": 1, "5g": 36, "6g": 37}.get(band), "htmode": r.htmode,
                       "channels": {"2g": list(range(1, 14)), "5g": [*range(36, 65, 4), *range(100, 141, 4)]}.get(band, list(range(1, 94, 4))),
                       "neighbours": [{"ssid": rnd.choice(names), "bssid": "02:" + ":".join(f"{rnd.randrange(256):02x}" for _ in range(5)), "channel": c, "signal": -rnd.randint(48, 88),
                                       "vht": {"channel_width": 80} if band == "5g" else None} for c in chans] + ours,
                       "survey": [{"mhz": mhz(band, r.channel), "active": 60000, "busy": rnd.randint(9000, 26000)}] if r.channel != "auto" and band != "60g" else []})
    return {"radios": radios}


# As a command over MQTT does it (`lcc-command`). The broker keeps what it hears
# last for whoever comes later, so it is told as well: an older "off" there would
# undo this with the next connection. Without a broker the switch works all the same.
SWITCH = """n=0; c=0
for s in %(sections)s; do
	uci -q get wireless.$s > /dev/null || continue
	n=1; is=$(uci -q get wireless.$s.disabled)
	[ "${is:-0}" = %(off)d ] || { uci set wireless.$s.disabled=%(off)d; c=1; }
done
[ $n = 1 ] || { echo none; exit; }
if [ $c = 1 ]; then uci commit wireless; (sleep 1; wifi reload) > /dev/null 2>&1 < /dev/null & fi
if [ -f /etc/lcc/bridge.json ] && command -v mosquitto_pub > /dev/null; then
	mosquitto_pub -q 1 -r -t "$(jsonfilter -i /etc/lcc/bridge.json -e @.prefix)/all/set/%(name)s" -m %(word)s > /dev/null 2>&1 < /dev/null &
	p=$!; (sleep 10; kill $p) > /dev/null 2>&1 < /dev/null &
fi
echo done"""


def switch_command(site: Site, name: str, on: bool) -> str:
    """Every Wi-Fi on this switch goes on or off, as with a command over MQTT."""
    sections = [f"wifi_{w.id}_{b}" for w in site.wifi.wlans if w.toggle == name for b in w.bands]
    return SWITCH % {"sections": " ".join(sections), "off": not on, "name": name, "word": "ON" if on else "OFF"}


def listen(ctl: Any, site: Site, device: str) -> dict:
    if ctl.sim:
        return pretend(site, device)
    text = actions.shell(site, device, REMOTE, 120, ctl.cfg.ssh, SCRIPT, most=2_000_000)
    try:
        return json.loads(text)
    except ValueError:
        raise RuntimeError(f"{device} cannot scan: {text.strip()[-200:] or 'no answer'}") from None


def hear(ctl: Any, name: str, site: Site, device: str, raw: dict) -> dict:
    """Judges a scan, keeps it, and tells about a stranger with our name, once."""
    store, now = ctl.store(name), int(time.time())
    out = judge(site, raw, now, set(json.loads(store.note("bssids") or "{}")))
    store.note(f"air_{device}", json.dumps(out))
    foreign = [n for r in out["radios"] for n in r["neighbours"] if n["foreign"]][:MOST]
    findings.book(site, store, [findings.air(n["ssid"], n["bssid"], device, now) for n in foreign])
    for n in foreign:
        if findings.fine(site, findings.air(n["ssid"], n["bssid"], device, now)):
            continue
        if store.note(f"foreign:{n['bssid']}") is None:
            store.note(f"foreign:{n['bssid']}", str(now))
            ctl.monitor.watch.tell(site, [store.event("air", f"An access point that is not yours uses the name {n['ssid']} ({n['bssid']}, heard by {device})", "bad", device, now,
                                                      bssid=n["bssid"], ssid=n["ssid"])])
    return out


def add(app: FastAPI, ctl: Any) -> None:
    def load(site: str) -> Site:
        return load_site(ctl.site_dir(site), ctl.cfg.vault_password_file)

    @app.get("/api/sites/{site}/air")
    def last(site: str) -> dict:
        """The last scan of each device."""
        got = {d.name: ctl.store(site).note(f"air_{d.name}") for d in load(site).devices}
        return {k: json.loads(v) for k, v in got.items() if v}

    @app.post("/api/sites/{site}/devices/{device}/air")
    def scan(site: str, device: str) -> dict:
        s = load(site)
        if device not in {d.name for d in s.devices}:
            raise KeyError(f"no device {device!r}")
        return hear(ctl, site, s, device, listen(ctl, s, device))

    @app.post("/api/sites/{site}/wlans/{wlan}/switch")
    def switch(site: str, wlan: str, request: Request, on: bool = Body(..., embed=True)) -> dict:
        """Now, on the devices. Only one that has a switch: the others are on
        or off by the site, and that takes an apply."""
        from .people import run
        s = load(site)
        w = next((w for w in (s.wifi.wlans if s.wifi else []) if w.id == wlan), None)
        if w is None:
            raise KeyError(f"no Wi-Fi {wlan!r}")
        if not w.toggle:
            raise ValueError(f"{w.ssid} has no switch of its own")
        if ctl.busy_devices(site):
            raise BlockingIOError("An apply is going on. Switch it when that is done")
        if ctl.sim:
            ctl.sim.switched[(site, w.toggle)] = on
            failed = {}
        else:
            got = run(ctl, s, [(d.name, switch_command(s, w.toggle, on)) for d in s.devices])
            failed = {d: e for d, e in got.items() if e != "none"}
            if got and len(got) == len(s.devices) and not failed:
                raise ValueError(f"{w.ssid} is on no device yet. Apply first")
        ctl.store(site).event("applied", f"{w.ssid} is switched {'on' if on else 'off'}", "info", user=request.state.user)
        return {"failed": failed}

    @app.post("/api/sites/{site}/wlans/{wlan}/join")
    def join(site: str, wlan: str) -> dict:
        """The password everybody shares, to hand it on. Asked for by hand, so
        it is in no list and no log."""
        from .server import _qr
        s = load(site)
        w = next((w for w in (s.wifi.wlans if s.wifi else []) if w.id == wlan), None)
        if not w:
            raise KeyError(f"no Wi-Fi {wlan!r}")
        if w.enterprise:
            raise ValueError("with 802.1X everybody has a login of their own")
        text = wifi_text(w, w.key) if w.key else wifi_text(w, "").replace("T:WPA", "T:nopass").replace("P:;", "")
        return {"ssid": w.ssid, "password": w.key or None, "qr": _qr(text)}
