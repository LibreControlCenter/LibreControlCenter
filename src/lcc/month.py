"""What was found in a month, to print and to file, and what was found at more
than one site.

The report is one HTML file for A4 like the network on paper. It says what was
found, what became of it, and when nobody was looking: a quiet month says
something only if the detectors worked.
"""

from __future__ import annotations

import re
import time
from html import escape
from typing import Any

from fastapi import FastAPI, Request

from . import access, findings, health
from .model import Site
from .paper import STYLE, _table
from .store import Store

KIND = {"malware": "Malware traffic", "attack": "Attack", "address": "Address on a blocklist", "login": "Wrong passwords", "dhcp": "Foreign DHCP server", "air": "Foreign access point",
        "scan": "Many addresses or ports tried", "access": "Login from somewhere new", "upload": "Far more sent than usual", "router": "Pretended to be the router", "decoy": "Knocked at a decoy",
        "name": "Dangerous name looked up", "made-up": "Made-up names looked up", "hidden": "Data hidden in names", "own-dns": "Its own encrypted DNS", "calls": "Calls at regular intervals",
        "many": "The same port at many addresses", "mail": "Mail to many servers", "opened": "Open port", "report": "Reported by another program"}
STATE = {"open": "open", "done": "dealt with", "fine": "meant to be so"}
# What says the same at every site. A network or a device of one site means nothing at another.
ANYWHERE = {"malware", "attack", "address", "name", "hidden", "calls"}


def bounds(month: str) -> tuple[int, int]:
    """The first second of it and of the next one, where the controller is."""
    if not (m := re.fullmatch(r"(20\d\d)-(0[1-9]|1[0-2])", month)):
        raise ValueError(f"{month!r} is no month, like 2026-12")
    y, n = int(m[1]), int(m[2])
    at = lambda y, n: int(time.mktime((y, n, 1, 0, 0, 0, 0, 0, -1)))                # noqa: E731
    return at(y, n), at(y + n // 12, n % 12 + 1)


def what(f: dict) -> str:
    """The thing itself, in a few words."""
    e = f["evidence"]
    if f["kind"] == "calls":
        return f"{f['subject']}, port {e.get('port')}, every {round(e.get('every', 0) / 60)} minutes"
    if f["kind"] == "many":
        return f"port {e.get('port')}, {e.get('tried')} addresses"
    return str(e.get("what") or f["subject"])


def _between(store: Store, since: int, until: int) -> list[dict]:
    return [f for f in store.findings("last >= ? and first < ? and test = 0", (since, until), 5000)]


def paper(site: Site, store: Store, month: str, now: float) -> str:
    since, until = bounds(month)
    minute = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t))               # noqa: E731
    all_of = sorted(_between(store, since, until), key=lambda f: (-findings.RANK[f["severity"]], -f["last"]))
    for f in all_of:
        f["state"] = "fine" if findings.fine(site, f) else f["state"]
    count = lambda **k: sum(all(f[a] == b for a, b in k.items()) for f in all_of)      # noqa: E731
    rows = [[escape(f["severity"]), f"<b>{escape(str(f['who']))}</b><br><small>{escape(f['ip'] or f['whose'])}</small>",
             f"{KIND.get(f['kind'], escape(f['kind']))}<br><small>{escape(what(f))}{', ' + t if (t := findings.TECHNIQUE.get(f['kind'])) else ''}</small>",
             f"{minute(f['first'])}<br><small>last {minute(f['last'])}</small>", str(f["n"]), STATE[f["state"]]] for f in all_of]
    events = [e for e in store.events(20000) if since <= e["at"] < until]
    blind = [[minute(e["at"]), escape(e["text"])] for e in reversed(events) if e["kind"] == "blind"]
    did = [[minute(e["at"]), escape(e["text"])] for e in reversed(events) if " isolated " in f"{e['text']} "]
    # The findings are kept as long as the rest of what the controller remembers.
    gone = f"<p><b>What was found before {time.strftime('%Y-%m-%d', time.localtime(now - site.history.days * 86400))} is deleted already.</b></p>" if since < now - site.history.days * 86400 else ""
    name = escape(getattr(site, "title", None) or site.name)
    looks = [d for d, on in (("known attacks", site.intrusion.mode != "off"), ("addresses on blocklists", site.threat_blocking.enabled), ("dangerous names", site.detection.names),
                             ("connections", site.detection.connections), ("decoys", bool(site.detection.decoys)), ("refused connections", site.firewall.log)) if on]
    return f"""<!doctype html><html lang=en><meta charset=utf-8><meta http-equiv=Content-Security-Policy content="default-src 'none'; style-src 'unsafe-inline'"><meta name=viewport content="width=device-width,initial-scale=1"><title>{name}: findings in {month}</title><style>{STYLE}</style>
<h1>{name}: findings in {month}</h1><p>As of {time.strftime('%Y-%m-%d %H:%M', time.localtime(now))}{', the month is not over yet' if now < until else ''}. Names and addresses of devices are in here.</p>{gone}
<p>{len(all_of)} in all: {count(severity='sure')} sure, {count(severity='likely')} likely, {count(severity='look')} worth a look. {count(state='open')} still open.</p>
<h2>What was found</h2>{_table(["How sure", "Who", "What", "First seen", "Times", "Now"], rows, "Nothing.")}
<h2>When nobody was looking</h2><p>Switched on today: {', '.join(looks) or 'nothing'}.</p>{_table(["When", "What"], blind, "No detector failed for longer than " + str(health.LASTS // 60) + " minutes.")}
<h2>Isolated</h2>{_table(["When", "What"], did, "Nobody.")}
</html>"""


def everywhere(per_site: dict[str, list[dict]]) -> list[dict]:
    """The same thing at more than one site, as one."""
    out: dict[tuple, dict] = {}
    for site, some in per_site.items():
        for f in some:
            if f["kind"] not in ANYWHERE or f["state"] != "open":
                continue
            o = out.setdefault((f["kind"], f["subject"]), {"kind": f["kind"], "subject": f["subject"], "what": what(f), "severity": f["severity"], "first": f["first"], "last": f["last"], "sites": {}})
            o |= {"severity": max(o["severity"], f["severity"], key=findings.RANK.__getitem__), "first": min(o["first"], f["first"]), "last": max(o["last"], f["last"])}
            o["sites"].setdefault(site, []).append({"finding": f["id"], "who": f["who"], "n": f["n"], "last": f["last"]})
    return sorted((o for o in out.values() if len(o["sites"]) > 1), key=lambda o: (-findings.RANK[o["severity"]], -o["last"]))


def add(app: FastAPI, ctl: Any) -> None:
    @app.get("/api/sites/{site}/findings/report")
    def on_paper(site: str, month: str = "") -> dict:
        """`month`: like 2026-12; without it, the one before this one."""
        now = time.time()
        month = month or time.strftime("%Y-%m", time.localtime(bounds(time.strftime("%Y-%m", time.localtime(now)))[0] - 1))
        return {"name": f"{re.sub(r'[^A-Za-z0-9_-]+', '-', site)}-findings-{month}.html", "html": paper(ctl.running(site), ctl.store(site), month, now)}

    @app.get("/api/findings")
    def at_several(request: Request, days: int = 30) -> dict:
        """What is open at more than one of the sites whose findings somebody may see."""
        since, got = int(time.time()) - max(1, min(days, 400)) * 86400, {}
        for n in access.sites_of(request.state.user, ctl.site_names()):
            if not request.state.user.may(n, "everyday"):          # as for the findings of one site
                continue
            try:
                s = ctl.running(n)
            except Exception:  # noqa: BLE001 - a broken site must not hide the others
                continue
            got[n] = [f | {"state": "fine" if findings.fine(s, f) else f["state"]} for f in ctl.store(n).findings("last >= ? and test = 0", (since,), 2000)]
        return {"list": everywhere(got)}
