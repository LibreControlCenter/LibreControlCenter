"""The network on paper: for the day the controller is what is broken, or
somebody else has to find their way around.

One HTML file that needs nothing else, made for A4. It holds no password and no
key: it lies in a drawer. Where those are is written in by hand.
"""

from __future__ import annotations

import re
import time
from html import escape
from pathlib import Path
from typing import Any

from fastapi import FastAPI

from . import state
from .load import load_facts, load_site
from .model import Redirect, Rule, Site

BAND = {"2g": "2.4", "5g": "5", "6g": "6", "60g": "60"}
KIND = {"gateway": "Router", "ap": "Access point", "switch": "Switch"}
LOCK = {"none": "open", "owe": "open, encrypted", "wpa3": "802.1X", "wpa3-mixed": "802.1X", "wpa2+ccmp": "802.1X"}
WAY = {"ACCEPT": "allowed", "REJECT": "refused", "DROP": "dropped", "DNAT": "passed on"}

STYLE = """
@page{size:A4;margin:16mm 15mm}*{box-sizing:border-box}
body{font:14px/1.45 system-ui,sans-serif;color:#111;background:#fff;margin:0 auto;padding:18px;max-width:820px}
h1{font-size:25px;margin:0}h2{font-size:18px;margin:26px 0 8px;break-after:avoid}p{margin:4px 0 10px}
table{border-collapse:collapse;width:100%;margin:0 0 6px}th,td{text-align:left;vertical-align:top;padding:5px 10px 5px 0;border-bottom:1px solid #ccc;overflow-wrap:anywhere}
th{font-weight:600;border-bottom:1.5px solid #111}tr{break-inside:avoid}thead{display:table-header-group}
code{font:13px ui-monospace,monospace}small{color:#555}ol{padding-left:22px;margin:0 0 10px}li{margin:5px 0}
.wide{overflow-x:auto}.fill td:last-child{width:62%;height:34px}
@media print{body{font-size:10.5pt;padding:0;max-width:none}code{font-size:9.5pt}.wide{overflow:visible}}
"""


def _table(head: list[str], rows: list[list[str]], none: str) -> str:
    if not rows:
        return f"<p>{none}</p>"
    return ("<div class=wide><table><thead><tr>" + "".join(f"<th>{h}</th>" for h in head) + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</tbody></table></div>")


def _list(v: Any) -> list[str]:
    return [str(x) for x in (v if isinstance(v, list) else [] if v is None else [v])]


def _zone(z: Any) -> str:
    return {"wan": "Internet", "*": "any network", None: "the router"}.get(z, str(z))


def _end(o: dict, side: str) -> str:
    """One end of a rule: the network, or who in it."""
    who = [x.lstrip("@") for k in (f"{side}_mac", f"{side}_ip", f"{side}_name") for x in _list(o.get(k))]
    zone = _zone(o.get(side))
    return escape(f"{', '.join(who)} ({zone})" if who else zone)


def _what(o: dict, port: str) -> str:
    # What fw4 takes when a rule does not say.
    proto = "/".join(p.upper() for p in _list(o.get("proto"))) or "TCP/UDP"
    return escape(" ".join([proto, ", ".join(_list(o.get(port)))]).strip())


def _when(o: dict) -> str:
    days, start, stop = " ".join(_list(o.get("weekdays"))), o.get("start_time"), o.get("stop_time")
    said = " ".join(x for x in (days, f"{start or '00:00'} to {stop or '24:00'}" if start or stop else "") if x)
    return f"<br><small>{escape(said)}</small>" if said else ""


def _off(o: dict) -> bool:
    return str(o.get("enabled", 1)) in ("0", "False")


def _rule(r: Rule) -> list[str]:
    o = r.options
    return [escape(str(o.get("name", r.id))), _end(o, "src"), _end(o, "dest"), _what(o, "dest_port"),
            WAY.get(str(o.get("target")), escape(str(o.get("target", "")))) + _when(o)]


def _forward(r: Redirect) -> list[str]:
    o = r.options
    to = ", ".join(x.lstrip("@") for x in _list(o.get("dest_ip"))) or "the router"
    port = ", ".join(_list(o.get("dest_port")))
    return [escape(str(o.get("name", r.id))), _end(o, "src"), _what(o, "src_dport"), escape(f"{to}{' port ' + port if port else ''}")]


def _ports(site: Site, d: Any) -> str:
    out = []
    for n, w in d.lines.items():
        how = [f"PPPoE as {w.username}"] if w.proto == "pppoe" else [f"fixed address {w.address}, router {w.gateway}"] if w.proto == "static" else []
        out.append(f"<b>{escape(w.port)}</b>{' Internet' if n == "wan" else ' Second internet line'}" + "".join(f", {escape(x)}" for x in [*how, *([f"VLAN {w.vlan}"] if w.vlan else [])]))
    for name, p in d.ports.items():
        nets = ([p.untagged] if p.untagged else []) + [f"{t} (tagged {site.network(t).vlan})" for t in p.tagged]
        if p.login:
            nets.append(f"after a login, {p.others or 'nothing'} without")
        out.append(f"<b>{escape(' + '.join([name, *p.beside]))}</b> {escape(', '.join(nets) or 'off')}" + (f" <small>{escape(p.label)}</small>" if p.label else ""))
    return "<br>".join(out)


def _model(facts: dict | None) -> str:
    return (((facts or {}).get("board_json") or {}).get("model") or {}).get("name") or ""


def _login(d: Any) -> str:
    return f"<code>ssh {f'-p {d.ssh_port} ' if d.ssh_port != 22 else ''}root@{escape(d.address)}</code>"


def paper(site: Site, facts: dict, *, waiting: int | None, commit: str | None, now: float) -> str:
    gw, wifi, fw = site.gateway, site.wifi, site.firewall
    keys = [" ".join(k.split()[2:]) or k.split()[0] for k in site.access.ssh_keys]
    nets = []
    for n in site.networks:
        i, reach = n.address, [_zone(f.dest) for f in fw.forwardings if f.src == n.name]
        pool = " to ".join(map(str, n.pool)) if n.pool else "none given out"
        nets.append([f"<b>{escape(n.title or n.name)}</b>", str(n.vlan), f"{i.network}<br><small>router {i.ip}</small>", pool, escape(", ".join(reach) or "only by rule")])
    wlans = [[f"<b>{escape(w.ssid)}</b>" + (" <small>hidden</small>" if w.hidden else ""), escape(w.network),
              " and ".join(BAND[b] for b in w.bands) + " GHz",
              LOCK.get(w.encryption, "password") + (" for all, or one of their own" if w.ppsk else ""),
              "off" if not w.enabled else escape(", ".join(w.devices) or "all")] for w in (wifi.wlans if wifi else [])]
    devices = [[f"<b>{escape(d.name)}</b><br><small>{KIND[d.role]}"
                f"{', ' + escape(m) if (m := d.hardware or _model(facts.get(d.name))) else ''}</small>",
                f"{escape(d.address)}<br>{_login(d)}", _ports(site, d)] for d in site.devices]
    order = {n.name: i for i, n in enumerate(site.networks)}
    clients = [[escape(c.title or c.name) + (f"<br><small>{escape(c.note)}</small>" if c.note else ""), site.client_ip(c.name), f"<code>{escape(c.mac)}</code>", escape(c.network)]
               for c in sorted(site.clients, key=lambda c: (order[c.network], c.host))]
    name = escape(getattr(site, "title", None) or site.name)
    day = time.strftime("%Y-%m-%d %H:%M", time.localtime(now))
    line = f"As of {day}" + (f", version {commit[:8]}" if commit else "")
    late = "<p><b>None of this was on the devices yet.</b></p>" if waiting is None else f"<p><b>{waiting} {'change' if waiting == 1 else 'changes'} in here {'was' if waiting == 1 else 'were'} not on the devices yet.</b></p>" if waiting else ""
    return f"""<!doctype html><html lang=en><meta charset=utf-8><meta http-equiv=Content-Security-Policy content="default-src 'none'; style-src 'unsafe-inline'"><meta name=viewport content="width=device-width,initial-scale=1"><title>{name}: the network</title><style>{STYLE}</style>
<h1>{name}: the network</h1><p>{line}. No passwords are in here.</p>{late}
<h2>When it is down</h2>
<p>The network does not need the controller (LibreControlCenter) to run. The router and the access points keep their settings, also over a power cut.</p>
<ol>
<li><b>No internet, but {escape(gw.address)} answers.</b> Look at the provider's box and the cable in port {escape(gw.wan.port if gw.wan else 'wan')} of {escape(gw.name)}.</li>
<li><b>Nothing answers.</b> Take the power off {escape(gw.name)} for ten seconds and give it three minutes.</li>
<li><b>Only the Wi-Fi is gone.</b> Plug a computer into {escape(gw.name)} and do the same with the access point.</li>
<li><b>Get in without the controller.</b> {_login(gw)} with the root password{escape(' or the key ' + ', '.join(keys)) if keys else ''}. <code>logread</code> shows what happened.</li>
<li><b>The controller is broken.</b> Install LibreControlCenter on another machine and bring the backup in: <code>lcc --vault-password-file FILE restore BACKUP --to FOLDER</code>.</li>
<li><b>A device is broken.</b> Put OpenWrt on a new one, give it the old one's name and address in the controller, and apply.</li>
</ol>
<h2>To fill in by hand</h2>
<table class=fill><tbody><tr><td>Provider, contract number, hotline<td></tr><tr><td>Where the root password is<td></tr>
<tr><td>Where the backups are, and their password<td></tr><tr><td>Where the controller runs<td></tr><tr><td>Who knows their way around, phone<td></tr></tbody></table>
<h2>Devices</h2>{_table(["Device", "Address", "Ports"], devices, "None.")}
<h2>Networks</h2>{_table(["Network", "VLAN", "Addresses", "Given out", "May reach"], nets, "None.")}
<h2>Wi-Fi</h2>{_table(["Name", "Network", "Band", "Protected by", "Sent by"], wlans, "None.")}
<h2>Fixed addresses</h2>{_table(["Name", "Address", "MAC", "Network"], clients, "None.")}
<h2>Port forwards</h2>{_table(["Name", "From", "What", "To"], [_forward(r) for r in fw.redirects if not _off(r.options)], "None.")}
<h2>Firewall rules</h2><p>From top to bottom, the first that fits counts. What none of them is about goes by what the network may reach.</p>
{_table(["Name", "From", "To", "What", "Then"], [_rule(r) for r in fw.rules if not _off(r.options)], "None.")}
</html>"""


def add(app: FastAPI, ctl: Any) -> None:
    @app.get("/api/sites/{site}/paper")
    def on_paper(site: str) -> dict:
        d, vault, now = Path(ctl.site_dir(site)), ctl.cfg.vault_password_file, time.time()
        s = load_site(d, vault)
        open_ = state.pending(d, [x.name for x in s.devices], vault)
        text = paper(s, load_facts(d), waiting=None if open_["never_applied"] else len(open_["changes"]), commit=state.head(d), now=now)
        return {"name": f"{re.sub(r'[^A-Za-z0-9_-]+', '-', site)}-network-{time.strftime('%Y-%m-%d', time.localtime(now))}.html", "html": text}
