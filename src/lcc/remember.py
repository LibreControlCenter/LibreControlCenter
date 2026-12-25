"""API: what the controller remembers. History per device, what happened, the
earlier states of a site, and a backup of all of it in one encrypted file."""

from __future__ import annotations

import base64
import datetime as dt
import json
import time
from typing import Any
from zoneinfo import ZoneInfo

from fastapi import Body, FastAPI, Request
from fastapi.responses import Response

from . import credentials, moves, state
from .load import _rt, _yaml, load_secrets, load_site, whole
from .model import MAC, Site
from .store import HOUR, Store


def _zone(site: Site) -> dt.tzinfo:
    try:
        return ZoneInfo(site.system.zonename)
    except Exception:  # noqa: BLE001 - an unknown zone is UTC, as on the router
        return dt.timezone.utc


def periods(site: Site, now: float | None = None) -> dict[str, tuple[float, float]]:
    """Today, this month and the last one, by the site's own clock."""
    n = dt.datetime.fromtimestamp(now or time.time(), _zone(site))
    day = n.replace(hour=0, minute=0, second=0, microsecond=0)
    month = day.replace(day=1)
    last = (month - dt.timedelta(days=1)).replace(day=1)
    end = 1e12
    return {"today": (day.timestamp(), end), "month": (month.timestamp(), end), "last": (last.timestamp(), month.timestamp()),
            "week": ((day - dt.timedelta(days=6)).timestamp(), end)}


def _macs(site: Site, who: str) -> list[str]:
    for c in site.clients:
        if c.name == who:
            return site.macs_of(c)
    if MAC.match(who):
        return [who.lower()]
    raise KeyError(f"no client {who!r}")


def everybody(site: Site, store: Store, period: str) -> dict:
    """Who used how much, clients with several MACs as one."""
    spans = periods(site)
    if period not in spans:
        raise ValueError(f"no period {period!r}")
    since, until = spans[period]
    name = {m: c.name for c in site.clients for m in site.macs_of(c)}
    known, rows = store.known(), {}
    for mac, (down, up) in store.totals(since, until).items():
        k = known.get(mac, {})
        r = rows.setdefault(name.get(mac, mac), {"mac": mac, "name": name.get(mac), "hostname": None if mac in name else k.get("name"),
                                                 "network": k.get("network"), "down": 0, "up": 0})
        r["down"] += down
        r["up"] += up
    for c in site.clients:
        if c.name in rows:
            rows[c.name]["network"] = c.network
    return {"on": site.history.usage, "names": site.history.names, "since": since,
            "clients": sorted(rows.values(), key=lambda r: -(r["down"] + r["up"])),
            "hours": store.hours(since, until), "top": store.looked_up(None, since, until, 40)}


def one(site: Site, store: Store, who: str, since: float | None = None, until: float | None = None) -> dict:
    macs, spans = _macs(site, who), periods(site)
    week = spans["week"][0]
    total = lambda s: next(iter([(d, u) for _, d, u in [_sum(store.hours(*spans[s], macs))]]), (0, 0))   # noqa: E731
    known = [k for m, k in store.known().items() if m in macs]
    return {"on": site.history.usage, "names_on": any(c.network in site.history.names for c in site.clients if c.name == who),
            "today": total("today"), "month": total("month"), "last": total("last"), "since": week,
            "hours": store.hours(week, macs=macs), "here": store.presence(macs, week),
            "first": min((k["first"] for k in known), default=None), "seen": max((k["last"] for k in known), default=None),
            "names": store.looked_up(macs, since or week, until or 1e12), "days": site.history.days}


def _sum(hours: list[tuple]) -> tuple[int, int, int]:
    return 0, sum(h[1] for h in hours), sum(h[2] for h in hours)


# --- one encrypted file ------------------------------------------------------------

FORMAT = "LibreControlCenter backup 1"


def _vault(password: str):
    from ansible.parsing.vault import VaultLib, VaultSecret
    if len(password) < 8:
        raise ValueError("the password for a backup has at least 8 characters")
    return VaultLib([("default", VaultSecret(password.encode()))])


def pack(files: dict[str, str], secrets: dict, name: str, password: str, credentials: dict | None = None) -> bytes:
    body = {"format": FORMAT, "site": name, "at": int(time.time()), "files": files, "secrets": secrets, "credentials": credentials}
    return _vault(password).encrypt(json.dumps(body).encode())


def unpack(raw: bytes, password: str) -> dict:
    from ansible.errors import AnsibleError
    try:
        body = json.loads(_vault(password).decrypt(raw))
    except (AnsibleError, ValueError) as e:
        if "at least 8" in str(e):
            raise
        raise ValueError("this file does not open with that password") from None
    if body.get("format") != FORMAT:
        raise ValueError("this is not a backup of LibreControlCenter")
    return body


def lately(site: Site, store, days: int = 1) -> dict:
    """The last day (by the hour) or week (by three hours) to draw: the line,
    every client, who was there, and when the line or a device was gone."""
    step = HOUR if days == 1 else 3 * HOUR
    n = days * 86400 // step
    since = (int(time.time()) // step - n + 1) * step
    whose = {m.lower(): c.name for c in site.clients for m in site.macs_of(c)}
    down, up, clients, here = [0] * n, [0] * n, {}, {}
    for mac, hour, d, u in store.by_hour(since):
        i = (hour - since) // step
        if 0 <= i < n:
            down[i] += d
            up[i] += u
            c = clients.setdefault(whose.get(mac.lower(), mac), {"down": 0, "up": 0, "by": [0] * n})
            c["down"] += d
            c["up"] += u
            c["by"][i] += d + u
    for mac, hour in store.heard(since):
        i = (hour - since) // step
        if 0 <= i < n:
            here.setdefault(whose.get(mac.lower(), mac), set()).add(i)
    gone: dict[str, list] = {}
    for at, kind, who, well in store.turns(since):
        l = gone.setdefault(who or "", []) if kind == "box" or not who else gone.setdefault("", [])
        if well:
            if l and l[-1][1] is None:
                l[-1][1] = at
            elif not l:                         # it was already gone when the day began
                l.append([since, at])
        elif not l or l[-1][1] is not None:
            l.append([at, None])
    return {"since": since, "step": step, "n": n, "down": down, "up": up, "clients": clients,
            "here": {k: sorted(v) for k, v in here.items()}, "gone": gone}


# --- routes ------------------------------------------------------------------------

def add(app: FastAPI, ctl: Any) -> None:
    def load(site: str) -> Site:
        return moves.overlay(load_site(ctl.site_dir(site), ctl.cfg.vault_password_file), ctl.store(site))

    @app.get("/api/sites/{site}/usage")
    def usage(site: str, request: Request, period: str = "today") -> dict:
        got = everybody(load(site), ctl.store(site), period)
        return got if request.state.user.may(site, "everyday") else got | {"top": []}

    @app.get("/api/sites/{site}/lately")
    def the_last(site: str, days: int = 1) -> dict:
        return lately(load(site), ctl.store(site), 7 if days > 1 else 1)

    @app.get("/api/sites/{site}/clients/{who}/history")
    def client_history(site: str, who: str, request: Request, since: float | None = None, until: float | None = None) -> dict:
        """Which names it looked up is not for those who may only look."""
        got = one(load(site), ctl.store(site), who, since, until)
        return got if request.state.user.may(site, "everyday") else got | {"names": []}

    @app.delete("/api/sites/{site}/names")
    def forget_names(site: str) -> dict:
        ctl.site_dir(site)
        ctl.store(site).forget_names()
        return {"ok": True}

    @app.get("/api/sites/{site}/events")
    def events(site: str, limit: int = 60, before: int | None = None, who: str | None = None) -> list[dict]:
        ctl.site_dir(site)
        return ctl.store(site).events(min(limit, 500), before, who)

    @app.post("/api/sites/{site}/alerts/test")
    def test_alert(site: str) -> dict:
        s = load(site)
        if not s.alerts.webhook and not s.alerts.mail:
            raise ValueError("there is no address to send to yet")
        from .alerts import as_mail, message
        e = {"kind": "applied", "level": "info", "text": "This is what an alert looks like.", "who": None, "at": int(time.time())}
        if ctl.cfg.demo:
            return {"sent": message(s, e), "demo": True}
        wrong = []
        for way, on, go in (("the web address", s.alerts.webhook, lambda: ctl.monitor.watch.send(s.alerts.webhook, message(s, e) | {"title": "Test"})),
                            ("the mail", s.alerts.mail, lambda: ctl.monitor.watch.mail(s.alerts.mail, *as_mail(s, [e])))):
            try:
                if on:
                    go()
            except Exception as x:  # noqa: BLE001 - whatever it was, the sender should read it
                wrong.append(f"{way} did not work: {x}")
        if wrong:
            raise ValueError("; ".join(wrong))
        return {"sent": message(s, e)}

    # --- earlier states

    def then(site: str, commit: str):
        d = ctl.site_dir(site)
        if not commit.isalnum() or not any(h["commit"] == commit for h in ctl.history(site, 500)):
            raise KeyError(f"{site} has no state {commit!r}")
        return d

    @app.get("/api/sites/{site}/history/{commit}")
    def compare(site: str, commit: str, request: Request) -> list[dict]:
        """What going back to it would change, seen from now."""
        d, pw = then(site, commit), ctl.cfg.vault_password_file
        digest = state._secret_digests
        now = d / "secrets.yml"
        got = state.changes(_rt().load(whole(d / "site.yml")), state.doc_at(d, commit),
                             digest(now.read_bytes() if now.exists() else None, pw), digest(state.file_at(d, commit, "secrets.yml"), pw))
        return got if request.state.user.may(site, "everything") else access.hide(got)

    @app.post("/api/sites/{site}/history/{commit}/restore")
    def restore(site: str, commit: str, request: Request) -> dict:
        d = then(site, commit)
        when = next(h["date"] for h in ctl.history(site, 500) if h["commit"] == commit)
        files = {n: state.file_at(d, commit, n) for n in ("site.yml", "secrets.yml")}
        return ctl.put_back(site, files, f"Go back to {when[:16].replace('T', ' ')}", request.state.user)

    @app.post("/api/sites/{site}/backup")
    def backup(site: str, password: str = Body(..., embed=True)) -> Response:
        d = ctl.site_dir(site)
        files = {str(p.relative_to(d)): p.read_text() for p in [d / "site.yml", *sorted((d / "facts").glob("*.json"))]}
        raw = pack(files, load_secrets(d / "secrets.yml", ctl.cfg.vault_password_file), site, password, credentials.pack(ctl.store(site)))
        name = f"{site}-{dt.date.today()}.lcc"
        return Response(raw, media_type="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.post("/api/sites/{site}/backup/restore")
    def restore_backup(site: str, request: Request, password: str = Body(...), data: str = Body(...)) -> dict:
        """`data` is the file in base64. Lands as a change like any other: the
        devices get it with the next apply."""
        from .load import _resolve
        body = unpack(base64.b64decode(data), password)
        Site.model_validate(_resolve(_yaml().load(body["files"]["site.yml"]), body["secrets"]))
        when = dt.datetime.fromtimestamp(body["at"]).strftime("%Y-%m-%d %H:%M")
        out = ctl.put_back(site, {"site.yml": body["files"]["site.yml"].encode()}, f"Bring back the backup of {when}",
                           request.state.user, body["secrets"])
        return out | {"credentials": credentials.unpack(ctl.store(site), body.get("credentials"))}
