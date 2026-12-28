"""What happened, from one poll to the next, and telling somebody.

`Watch.look()` compares what a poll found with what it knew and writes events
into the site's store. A state has to hold for two polls before it counts, so
a lost packet is no outage, and its event carries the time it began. Events of
the kinds the site asks for go to its web address as JSON, to its mail
addresses, or both; what does not get through on one of these ways is tried
again with every poll, for an hour.
"""

from __future__ import annotations

import datetime as dt
import json
import smtplib
import ssl
import threading
import time
import urllib.request
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Any, Callable
from zoneinfo import ZoneInfo

from . import health
from .model import Mail, Site
from .store import Store
from .words import german

TITLES = {"new": "New device", "away": "Came or went", "line": "Internet", "box": "Network box", "load": "Router load",
          "attack": "Attack", "firmware": "New firmware", "time": "Time used up", "applied": "Changes applied", "login": "Logins", "air": "Foreign access point",
          "outside": "Changed past the controller", "backup": "Backup", "dhcp": "Foreign DHCP server", "agree": "Second person", "blind": "Detection does not work"}
GERMAN = {"new": "Neues Gerät", "away": "Gekommen oder gegangen", "line": "Internet", "box": "Netzgerät", "load": "Last des Routers",
          "attack": "Angriff", "firmware": "Neue Firmware", "time": "Zeit verbraucht", "applied": "Änderungen übertragen", "login": "Anmeldungen", "air": "Fremder Access Point",
          "outside": "Am Controller vorbei geändert", "backup": "Sicherung", "dhcp": "Fremder DHCP-Server", "agree": "Zweite Person", "blind": "Erkennung funktioniert nicht"}
COOLER, FREER = 8, 0.03                # below the limit by this much before it is good again


def lasted(seconds: float) -> str:
    m = max(1, round(seconds / 60))
    return f"{m} min" if m < 90 else f"{round(m / 60)} h" if m < 2880 else f"{round(m / 1440)} days"


def post(url: str, body: dict) -> None:
    r = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json",
                                                                "User-Agent": "LibreControlCenter"})
    with urllib.request.urlopen(r, timeout=8):
        pass


def by_mail(m: Mail, subject: str, text: str) -> None:
    mail = EmailMessage()
    mail["From"], mail["To"], mail["Subject"] = m.sender, ", ".join(m.to), " ".join(subject.split())[:200]
    mail["Date"], mail["Message-ID"] = formatdate(localtime=True), make_msgid(domain=m.sender.rsplit("@", 1)[1])
    mail["Auto-Submitted"] = "auto-generated"             # nobody's holiday note answers it
    mail.set_content(text)
    trust = ssl.create_default_context()
    with (smtplib.SMTP_SSL(m.server, m.port, timeout=8, context=trust) if m.security == "tls" else smtplib.SMTP(m.server, m.port, timeout=8)) as s:
        if m.security == "starttls":
            s.starttls(context=trust)
        if m.user and m.password:
            s.login(m.user, m.password)
        s.send_message(mail)


def as_mail(site: Site, events: list[dict]) -> tuple[str, str]:
    """Subject and text: whatever is there at once goes into one mail."""
    zone, de = _zone(site), site.alerts.language == "de"
    events = [e | {"title": m["title"], "text": " ".join(m["message"].split())} for e in events for m in [message(site, e)]]
    lines = [f"{dt.datetime.fromtimestamp(e['at'], zone):{'%d.%m.%Y' if de else '%Y-%m-%d'} %H:%M}  {e['title']}: {e['text']}" for e in events]
    worst = next((e for e in events if e["level"] == "bad"), events[0])
    more = f" {'und' if de else 'and'} {len(events) - 1} {'weitere' if de else 'more'}" if len(events) > 1 else ""
    return f"[{site.name}] {worst['text']}{more}", "\n".join(lines) + "\n"


class Watch:
    def __init__(self, send: Callable[[str, dict], None] = post, mail: Callable[[Mail, str, str], None] = by_mail):
        self.send, self.mail = send, mail
        self.since: dict[tuple[str, str], tuple[int, float]] = {}     # (site, what) → polls it held, since when
        self.waiting: dict[tuple[str, str], list[tuple[float, dict]]] = {}      # (site, way) → since when, what
        self.failing: dict[tuple[str, str], tuple[float, int]] = {}             # (site, way) → since when nothing gets through (0: it does), how many were lost
        self._lock = threading.Lock()

    # --- noticing ------------------------------------------------------------

    def _state(self, store: Store, site: str, what: str, bad: bool | None, now: float, lasts: float = 0) -> tuple[str, float] | None:
        """("bad" or "good", since when) once when it turns over, else None.
        `bad` None: not known this time. `lasts`: how long it has to be bad."""
        if bad is None:
            return None
        was = store.note("state:" + what)
        if (was or "").startswith("bad") == bad:
            self.since.pop((site, what), None)
            return None
        held, began = self.since.get((site, what), (0, now))
        if held + 1 < 2 or bad and now - began < lasts:
            self.since[site, what] = (held + 1, began)
            return None
        self.since.pop((site, what), None)
        if bad:
            store.note("state:" + what, f"bad {int(began)}")
            return "bad", began
        store.note("state:" + what, "good")
        return "good", float((was or "bad 0").split()[1])

    def look(self, site: Site, store: Store, view: dict, new: list[str], first: bool, now: float | None = None, late: list[dict] = []) -> list[dict]:
        """Events of this poll. `view` is what the page gets, `new` the MACs
        never seen before, `first` whether this is the first look at all,
        `late` who was new at the last one and is only told now."""
        now, out = now or time.time(), []

        def event(kind, text, level="info", who=None, at=now, **data):
            out.append(store.event(kind, text, level, who, at, **data))
        if not first:
            for c in [*late, *(c for c in view["clients"] if c["mac"] in new)]:
                if not c["known"]:
                    who = c.get("hostname") or c["mac"]
                    if c.get("login"):
                        who = f"{who}, with the {'password' if c['login']['kind'] == 'password' else 'login'} of {c['login']['name']},"
                    maybe = f". Maybe {c['maybe']} with a new address" if c.get("maybe") else ""
                    joined = f"wants into {c['network']}. Let it in?" if c.get("waiting") and not (c.get("login") or {}).get("id") else f"joined {c.get('network') or 'the network'}"
                    event("new", f"{who} {joined}{maybe}", who=c["mac"],
                          network=c.get("network"), ip=c.get("ip"))
        self._comings(site, store, view, now, event)
        wan = view.get("wan")
        turned = self._state(store, site.id, "line", None if not wan or not wan["reachable"] else
                             not wan["up"] or wan.get("online") is False, now)
        if turned:
            state, since = turned
            event("line", "The internet is gone" + ("" if wan["up"] else ": the line itself is down") if state == "bad" else
                  f"The internet is back after {lasted(now - since)}", state, at=since if state == "bad" else now)
        self._names(site, store, wan, now, event)
        # Of two lines: the one that is not used may be dead for months, and is missed when it is needed.
        for name, called in (("wan", "first"), ("wan2", "second")):
            ok = ((wan or {}).get("lines") or {}).get(name)
            turned = self._state(store, site.id, "line:" + name, None if ok is None or not wan["reachable"] else not ok, now)
            if turned and (wan["up"] and wan.get("online") is not False):
                state, since = turned
                event("line", (f"Nobody answers through the {called} internet line" + (", the second one is used" if name == "wan" else "")) if state == "bad" else
                      f"The {called} internet line works again after {lasted(now - since)}", state, at=since if state == "bad" else now)
        for name, x in (view.get("ddns") or {}).items():
            on = wan and wan["reachable"] and wan["up"] and wan.get("online") is not False
            if turned := self._state(store, site.id, "ddns:" + name, bool(x["error"]) if on else None, now):
                event("line", f"{name} cannot be updated: {x['error']}" if turned[0] == "bad" else f"{name} is up to date again", "info" if turned[0] == "bad" else "good")
        far = (view.get("tunnels") or {}).get(site.links.name) or {} if site.links else {}
        for p in site.links.peers if site.links else []:
            x, on = far.get(p.name), wan and wan["reachable"] and wan["up"] and wan.get("online") is not False
            # Calls come from the other end if it has no address of its own.
            if turned := self._state(store, site.id, "link:" + p.name, not x["up"] if on and x else None, now):
                state, since = turned
                event("line", f"The connection to {p.name} is down" if state == "bad" else f"The connection to {p.name} is back after {lasted(now - since)}",
                      state, at=since if state == "bad" else now)
        for name, x in (view.get("exits") or {}).items():
            on = wan and wan["reachable"] and wan["up"] and wan.get("online") is not False
            if turned := self._state(store, site.id, "exit:" + name, not x["up"] if on else None, now):
                state, since = turned
                event("line", f"The way out through {name} is down. Whoever uses it has no internet" if state == "bad" else f"The way out through {name} is back after {lasted(now - since)}",
                      state, at=since if state == "bad" else now)
        self._ways(site, store, now, event)
        # Not while a device is left out because something is being applied.
        gw = view["devices"].get(site.gateway.name) or {}
        if "detectors" in view and gw.get("last_seen") == now:
            health.watch(site, store, view["detectors"], lambda what, bad: self._state(store, site.id, what, bad, now, health.LASTS), event, now)
        for name, d in view["devices"].items():
            if not d.get("polled"):
                continue
            if turned := self._state(store, site.id, "box:" + name, not d.get("reachable"), now):
                state, since = turned
                event("box", f"{name} does not answer" if state == "bad" else f"{name} is back after {lasted(now - since)}",
                      state, name, since if state == "bad" else now)
            if d.get("reachable") and d.get("uptime"):
                began, was = now - d["uptime"], float(store.note("boot:" + name) or 0)
                if not was or began > was + 120:
                    store.note("boot:" + name, str(int(began)))
                    if was and float(store.note("meant:" + name) or 0) < began - 3600:
                        event("box", f"{name} has restarted by itself", who=name)
            r = d.get("resources") or {}
            t = r.get("temperature")
            most, left_most = site.alerts.hot, 1 - site.alerts.full / 100
            hot = None if t is None or most - COOLER < t < most else t >= most
            if (turned := self._state(store, site.id, "hot:" + name, hot, now)):
                event("load", f"{name} runs hot, {round(t)} °C" if turned[0] == "bad" else f"{name} has cooled down, {round(t)} °C", turned[0], name)
            s = r.get("storage")
            left = s["free"] / s["total"] if s else None
            full = None if left is None or left_most < left < left_most + FREER else left <= left_most
            if (turned := self._state(store, site.id, "full:" + name, full, now)):
                event("load", f"The storage of {name} is " + ("almost full" if turned[0] == "bad" else "fine again"), turned[0], name)
        return out

    def _names(self, site: Site, store: Store, wan: dict | None, now: float, event: Callable) -> None:
        """A line that answers, and names that are not found: for everybody in the house that is no internet either."""
        on = wan and wan["reachable"] and wan["up"] and wan.get("online") is not False
        ok = wan.get("names") if wan and on else None
        # Counted by the router from its start on, so a smaller number is new as well.
        mended, knew = (wan or {}).get("mended"), int(store.note("mended") or 0)
        again = bool(mended) and mended != knew
        if turned := self._state(store, site.id, "names", None if ok is None else not ok, now):
            state, since = turned
            if state == "bad":
                event("line", "The internet is there, but no names are found, so hardly anything works", "bad", at=since)
            else:
                event("line", f"Names on the internet are found again after {lasted(now - since)}" + (". The router started encrypted DNS again" if again else ""), "good")
        elif again and ok and not (store.note("state:names") or "").startswith("bad"):
            event("line", "For a moment no names on the internet were found. The router started encrypted DNS again, and it works", "info")
        elif again:
            return                               # told with the end of it, at the next look
        if mended is not None and mended != knew:
            store.note("mended", str(mended))

    def _ways(self, site: Site, store: Store, now: float, event: Callable) -> None:
        """Whether the messages themselves get through. What does not is told on the other way, if there is one."""
        for way, on in (("webhook", site.alerts.webhook), ("mail", site.alerts.mail)):
            since, lost = self.failing.get((site.id, way), (None, 0))
            if not on or since is None:
                if not on and (store.note(f"state:blind:way:{way}") or "").startswith("bad"):
                    store.note(f"state:blind:way:{way}", "good")
                continue
            turned = self._state(store, site.id, "blind:way:" + way, since > 0, now, health.LASTS)
            if turned and turned[0] == "bad":
                if way == "mail":
                    event("blind", "Messages by mail do not get through", "bad", at=since, detector="mail")
                else:
                    event("blind", "Messages to the web address do not get through", "bad", at=since, detector="webhook")
            elif turned:
                if way == "mail":
                    event("blind", f"Messages by mail get through again. Lost: {lost}", "good", detector="mail")
                else:
                    event("blind", f"Messages to the web address get through again. Lost: {lost}", "good", detector="webhook")
            if since == 0 and lost and not (store.note(f"state:blind:way:{way}") or "").startswith("bad"):
                self.failing[site.id, way] = (0, 0)

    def _comings(self, site: Site, store: Store, view: dict, now: float, event: Callable) -> None:
        """The ones somebody wants to know about. Only while every device
        answers: one that does not takes its Wi-Fi's clients along."""
        if not site.alerts.watch or not all(d.get("reachable") for d in view["devices"].values()):
            return
        here = {c["name"] for c in view["clients"] if c.get("name")}
        for w in site.alerts.watch:
            for c in site.people(w.who):
                key, name = "seen:" + c.name, c.title or c.name
                was = store.note(key)
                if c.name in here:
                    if was and was.startswith("away") and w.back:
                        event("away", f"{name} is here again after {lasted(now - float(was.split()[1]))}", "info", c.name)
                    store.note(key, f"here {int(now)}")
                elif was and was.startswith("here") and now - float(was.split()[1]) >= w.minutes * 60:
                    gone = float(was.split()[1])
                    store.note(key, f"away {int(gone)}")
                    if w.gone:
                        event("away", f"{name} has gone", "info", c.name, gone)

    # --- telling -------------------------------------------------------------

    def tell(self, site: Site, events: list[dict], now: float | None = None) -> None:
        now, a = now or time.time(), site.alerts
        for way, on in (("webhook", a.webhook), ("mail", a.mail)):
            with self._lock:
                wait = self.waiting.setdefault((site.id, way), [])
                wait += [(now, e) for e in events if on and e["kind"] in a.kinds]
                fresh = [w for w in wait if on and now - w[0] < 3600]
                if on and len(fresh) < len(wait):
                    since, lost = self.failing.get((site.id, way), (now, 0))
                    self.failing[site.id, way] = (since, lost + len(wait) - len(fresh))
                held = [w for w in fresh if quiet(site, now) and not (a.quiet.urgent and w[1]["level"] == "bad")]
                # What waits for the morning does not get old meanwhile.
                todo, wait[:] = [w for w in fresh if w not in held], [(now, e) for _, e in held]
            while todo:
                some = todo[:1] if way == "webhook" else todo
                try:
                    if way == "webhook":
                        self.send(a.webhook, message(site, some[0][1]))
                    else:
                        self.mail(a.mail, *as_mail(site, [e for _, e in some]))
                except Exception:  # noqa: BLE001 - the line may be the very thing that is down
                    with self._lock:
                        self.waiting[site.id, way] = todo + self.waiting[site.id, way]
                        since, lost = self.failing.get((site.id, way), (0, 0))
                        self.failing[site.id, way] = (since or now, lost)
                    break
                self.failing[site.id, way] = (0, self.failing.get((site.id, way), (0, 0))[1])
                todo = todo[len(some):]


def _zone(site: Site) -> ZoneInfo | None:
    try:
        return ZoneInfo(site.system.zonename)
    except Exception:  # noqa: BLE001 - a zone this computer does not know
        return None


def quiet(site: Site, now: float) -> bool:
    q = site.alerts.quiet
    if not q:
        return False
    t = dt.datetime.fromtimestamp(now, _zone(site)).strftime("%H:%M")
    return q.start <= t < q.stop if q.start < q.stop else t >= q.start or t < q.stop


def message(site: Site, e: dict) -> dict:
    de = site.alerts.language == "de"
    return {"site": site.name, "title": (GERMAN if de else TITLES)[e["kind"]], "message": german(e["text"]) if de else e["text"], "kind": e["kind"],
            "level": e["level"], "who": e.get("who"), "at": e["at"],
            **({"finding": n} if (n := (e.get("data") or {}).get("finding")) else {})}
