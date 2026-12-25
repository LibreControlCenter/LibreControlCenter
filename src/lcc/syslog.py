"""What the controller itself wrote down, sent on to the site's log server: its
events, what was found, and who did what. The devices send their own logs there themselves.

A finding is sent when it is new, when it gets worse and when somebody has dealt
with it, always with the same fields (docs/operating.md). Whoever makes rules for
them may rely on those.

Everything is sent in order and once. Over TCP what did not arrive stays and is
tried again with the next poll; over UDP nobody can tell. What was written
before a server was named stays here.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import socket
import threading
from typing import Any

from . import findings
from .model import LogServer, Site
from .store import Store

FACILITY, SEVERITY = 16, {"bad": 4, "good": 5, "info": 6}         # local0; warning, notice, informational
AT_ONCE, SECONDS = 500, 3


def line(at: float, level: int, site: str, kind: str, text: str, data: dict[str, Any]) -> bytes:
    """One message after RFC 5424."""
    when = dt.datetime.fromtimestamp(at, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    word = lambda s, n: re.sub(r"[^!-~]", "_", str(s))[:n] or "-"                 # noqa: E731
    inside = lambda v: re.sub(r'(["\\\]])', r"\\\1", re.sub(r"[\x00-\x1f\x7f]", " ", v if isinstance(v, str) else json.dumps(v)))   # noqa: E731
    facts = "".join(f' {re.sub(r"[^A-Za-z0-9_.-]", "_", k)[:32]}="{inside(v)}"' for k, v in data.items() if v not in (None, "", {}, []))
    return (f"<{FACILITY * 8 + level}>1 {when} {word(site, 255)} lcc - {word(kind, 32)} "
            f"{f'[lcc@32473{facts}]' if facts else '-'} {' '.join(text.split())}").encode()


def found(f: dict, site: str) -> bytes:
    """A finding with its fields. Their names stay as they are."""
    level = {"sure": 2, "likely": 4, "look": 5}[f["severity"]] if f["state"] == "open" else 6
    return line(f["last"], level, site, "finding", f"{f['who']}: {f['kind']} {f['subject']}, {f['severity']}, {f['state']}",
                {"finding": str(f["id"]), "state": f["state"], "severity": f["severity"], "kind": f["kind"], "detector": f["family"], "technique": findings.TECHNIQUE.get(f["kind"]),
                 "role": f["role"], "device": f["whose"], "ip": f["ip"], "name": f["who"], "subject": f["subject"], "other": (f["evidence"].get("others") or [""])[0],
                 "count": str(f["n"]), "first": str(f["first"]), "last": str(f["last"])})


def send(server: LogServer, lines: list[bytes]) -> None:
    if server.proto == "tcp":
        with socket.create_connection((server.host, server.port), timeout=SECONDS) as s:
            s.sendall(b"".join(x + b"\n" for x in lines))
            s.shutdown(socket.SHUT_WR)
        return
    family, _, _, _, to = socket.getaddrinfo(server.host, server.port, type=socket.SOCK_DGRAM)[0]
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        for x in lines:
            s.sendto(x[:8000], to)


class Onward:
    def __init__(self) -> None:
        self._busy: dict[str, threading.Lock] = {}

    def pass_on(self, name: str, site: Site, store: Store, acc: Any) -> int:
        """Sends what is new since the last time; says how much that was."""
        server = site.system.log_server
        if server is None:
            if store.note("sent"):
                store.note("sent", "")                                # whoever names one again starts from then
                store.note("sent findings", "")
            return 0
        lock = self._busy.setdefault(name, threading.Lock())
        if not lock.acquire(blocking=False):
            return 0
        try:
            had = store.note("sent")
            newest = [store.newest_event(), acc.newest()]
            all_of = [f | {"state": "fine" if findings.fine(site, f) else f["state"]} for f in store.findings("test = 0")]
            now_ = {str(f["id"]): f"{f['severity']} {f['state']}" for f in all_of}
            if store.note("sent findings") in (None, ""):
                store.note("sent findings", json.dumps(now_))
            told = json.loads(store.note("sent findings") or "{}")
            if not had:
                store.note("sent", json.dumps(newest))
                return 0
            events, did = json.loads(had)
            # A database that was brought back from a copy counts from further down.
            events, did = min(events, newest[0]), min(did, newest[1])
            a, b = store.events_after(events, AT_ONCE), acc.after(name, did, AT_ONCE)
            rows = [(x["at"], line(x["at"], SEVERITY.get(x["level"], 6), name, x["kind"], x["text"], {"who": x["who"]} | x["data"])) for x in a]
            rows += [(x["at"], line(x["at"], 6 if x["status"] < 400 else 4, name, "record", f"{x['user']}: {x['what']}",
                                    {k: x[k] for k in ("user", "address", "site", "status", "args")})) for x in b]
            rows += [(f["last"], found(f, name)) for f in all_of if told.get(str(f["id"])) != now_[str(f["id"])]]
            if not rows:
                return 0
            send(server, [x for _, x in sorted(rows, key=lambda r: r[0])])
            store.note("sent", json.dumps([max([x["id"] for x in a], default=events), max([x["id"] for x in b], default=did)]))
            store.note("sent findings", json.dumps(now_))
            return len(rows)
        finally:
            lock.release()
