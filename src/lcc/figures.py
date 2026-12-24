"""For a company's own monitoring: the figures of the last round as Prometheus
reads them, whether the controller itself is well, and its API described.

Nobody is asked anything for it: what is here was seen by the last poll. The
figures are of the sites the caller may look at, so a token of an account that
may only look is the right one for it.
"""

from __future__ import annotations

import re
import time
from collections import Counter
from typing import Any, Iterable

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from . import __version__, access, backup

TYPE = "text/plain; version=0.0.4; charset=utf-8"
# name → (kind, what it says)
KINDS = {
    "lcc_info": ("gauge", "The controller and its version"),
    "lcc_site_seen_seconds": ("gauge", "Since the last round of this site was finished"),
    "lcc_backup_late": ("gauge", "1 when `lcc backup` has stopped"),
    "lcc_device_up": ("gauge", "1 when the device answered the last time"),
    "lcc_device_uptime_seconds": ("gauge", "Since the device started"),
    "lcc_device_load": ("gauge", "Load, the average of one minute"),
    "lcc_device_cpu_ratio": ("gauge", "Share of the CPU in use, all cores"),
    "lcc_device_temperature_celsius": ("gauge", "Temperature"),
    "lcc_device_memory_bytes": ("gauge", "Memory"),
    "lcc_device_memory_free_bytes": ("gauge", "Memory that is free or could be"),
    "lcc_device_storage_bytes": ("gauge", "Storage for settings and packages"),
    "lcc_device_storage_free_bytes": ("gauge", "Storage that is free"),
    "lcc_device_connections": ("gauge", "Connections the firewall keeps track of"),
    "lcc_device_connections_max": ("gauge", "How many it could"),
    "lcc_port_up": ("gauge", "1 when there is something on the other end of the cable"),
    "lcc_port_speed_bits": ("gauge", "Speed of the port, per second"),
    "lcc_port_received_bytes_total": ("counter", "Received on this port"),
    "lcc_port_sent_bytes_total": ("counter", "Sent on this port"),
    "lcc_internet_up": ("gauge", "1 when the line is there"),
    "lcc_internet_online": ("gauge", "1 when somebody answers through it"),
    "lcc_internet_answer_seconds": ("gauge", "How long that takes"),
    "lcc_line_online": ("gauge", "Of two lines: 1 when somebody answers through this one"),
    "lcc_line_used": ("gauge", "Of two lines: 1 for the one in use"),
    "lcc_clients": ("gauge", "Clients that are here, by network"),
    "lcc_wifi_clients": ("gauge", "Clients of a Wi-Fi at a device"),
}
Row = tuple[str, dict[str, Any], float | int | bool | None]


def _of_device(site: str, name: str, role: str, d: dict, netdevs: dict) -> Iterable[Row]:
    me = {"site": site, "device": name}
    if not d.get("polled"):
        return
    yield "lcc_device_up", me | {"role": role}, bool(d.get("reachable"))
    if not d.get("reachable"):
        return
    r = d.get("resources") or {}
    yield "lcc_device_uptime_seconds", me, d.get("uptime")
    yield "lcc_device_load", me, d.get("load")
    yield "lcc_device_cpu_ratio", me, r.get("cpu")
    yield "lcc_device_temperature_celsius", me, r.get("temperature")
    for k in ("memory", "storage"):
        if r.get(k):
            yield f"lcc_device_{k}_bytes", me, r[k]["total"]
            yield f"lcc_device_{k}_free_bytes", me, r[k]["free"]
    if c := r.get("connections"):
        yield "lcc_device_connections", me, c["total"] - c["free"]
        yield "lcc_device_connections_max", me, c["total"]
    for p, x in (d.get("ports") or {}).items():
        yield "lcc_port_up", me | {"port": p}, bool(x["up"])
        yield "lcc_port_speed_bits", me | {"port": p}, x["speed"] and x["speed"] * 1_000_000
        yield "lcc_port_received_bytes_total", me | {"port": p}, (netdevs.get(p) or {}).get("rx")
        yield "lcc_port_sent_bytes_total", me | {"port": p}, (netdevs.get(p) or {}).get("tx")
    wifi: Counter = Counter()
    for w in d.get("wifi") or []:
        wifi[w["ssid"] or "", w["band"] or ""] += w["stations"]
    for (ssid, band), n in wifi.items():
        yield "lcc_wifi_clients", me | {"ssid": ssid, "band": band}, n


def of_site(name: str, site: Any, live: dict, netdevs: dict[str, dict], seen: float | None) -> Iterable[Row]:
    me = {"site": name}
    yield "lcc_site_seen_seconds", me, None if seen is None else round(max(0, time.time() - seen), 1)
    for d in site.devices:
        yield from _of_device(name, d.name, d.role, live["devices"].get(d.name) or {}, netdevs.get(d.name) or {})
    if (w := live.get("wan")) and w["reachable"]:
        yield "lcc_internet_up", me, w["up"]
        yield "lcc_internet_online", me, w.get("online")
        yield "lcc_internet_answer_seconds", me, None if w.get("ms") is None else w["ms"] / 1000
        for line, ok in (w.get("lines") or {}).items():
            yield "lcc_line_online", me | {"line": line}, ok
            yield "lcc_line_used", me | {"line": line}, line == w["line"]
    here = Counter(c.get("network") or "" for c in live["clients"])
    for n in {x.name for x in site.networks} | set(here):
        yield "lcc_clients", me | {"network": n}, here[n]


def text(rows: Iterable[Row]) -> str:
    by: dict[str, list[str]] = {}
    clean = lambda v: re.sub(r'(["\\])', r"\\\1", str(v)).replace("\n", r"\n")        # noqa: E731
    for name, labels, value in rows:
        if value is not None:
            tags = ",".join(f'{k}="{clean(v)}"' for k, v in labels.items())
            by.setdefault(name, []).append(f"{name}{{{tags}}} {int(value) if isinstance(value, bool) else value}")
    return "".join(f"# HELP {n} {KINDS[n][1]}\n# TYPE {n} {KINDS[n][0]}\n" + "\n".join(sorted(by[n])) + "\n" for n in KINDS if n in by)


def described(app: FastAPI) -> dict:
    """The API in the words of OpenAPI, with the right each part needs."""
    doc = app.openapi()
    says = {access.OPEN: "nobody has to sign in", access.SELF: "any account, and it gets what that one may see", access.CONTROLLER: "`everything` on all sites"}
    for path, ways in doc["paths"].items():
        for method, one in ways.items():
            need = access.ROUTES.get(f"{method.upper()} {path}")
            one["x-lcc-right"] = need
            one["description"] = "\n\n".join(x for x in (one.get("description"), f"Right: {says.get(need, f'`{need}` on the site')}.") if x)
            if need != access.OPEN:
                one["security"] = [{"token": []}]
    doc.setdefault("components", {})["securitySchemes"] = {"token": {"type": "http", "scheme": "bearer", "description": "A token somebody made for themselves on the page"}}
    return doc


def add(app: FastAPI, ctl: Any) -> None:
    monitor = ctl.monitor
    kept: dict[str, Any] = {}

    @app.get("/api/health")
    def health() -> JSONResponse:
        """Whether the controller works: 200, or 503 with what does not. It
        says nothing about the devices; they are in the figures."""
        bad = []
        if monitor.interval > 0 and not monitor.goes_round():
            bad.append("the devices are not looked at any more")
        try:
            ctl.accounts.newest()
        except Exception:  # noqa: BLE001
            bad.append("the accounts cannot be read")
        return JSONResponse({"ok": not bad, "wrong": bad}, 503 if bad else 200)

    @app.get("/api/metrics", response_class=PlainTextResponse)
    def metrics(request: Request) -> PlainTextResponse:
        """The figures of the last round, as Prometheus reads them."""
        who = request.state.user
        rows: list[Row] = [("lcc_info", {"version": __version__}, 1)]
        if who.controller:
            rows.append(("lcc_backup_late", {}, bool(backup.late(ctl.data)) if not ctl.cfg.demo else False))
        for name in ctl.site_names():
            if who.may(name, "look") and monitor.interval > 0:
                try:
                    site, live, netdevs, seen = monitor.figures(name)
                except Exception:  # noqa: BLE001 - one broken site must not take the others' figures along
                    continue
                rows += of_site(name, site, live, netdevs, seen)
        return PlainTextResponse(text(rows), media_type=TYPE)

    @app.get("/api/openapi.json")
    def description() -> dict:
        """This description."""
        return kept.setdefault("doc", described(app))
