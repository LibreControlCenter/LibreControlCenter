"""What somebody who helps needs to see, in one file, without what is private.

It goes by what may stay, never by what has to go. Of the settings: numbers,
switches and choices this program offers. Of sentences: those this program says
itself, with whatever was filled in taken out. Everything else, so every name,
address and password, becomes a word like "text-3"; the same one each time, so
that it can still be seen what belongs together. What is new and forgotten here
is hidden, not shown.
"""

from __future__ import annotations

import ipaddress
import json
import platform
import re
import time
from functools import cache
from pathlib import Path
from typing import Any

from fastapi import FastAPI

from . import __version__, doc as sitedoc, state
from .load import load_facts
from .model import Site

# In OpenWrt's own options: what they are called, and what stands in them.
OPTIONS = {"name", "src", "dest", "src_ip", "dest_ip", "src_mac", "src_port", "dest_port", "src_dip", "src_dport", "proto", "icmp_type", "family", "target", "enabled",
           "limit", "limit_burst", "log", "log_limit", "ipset", "start_time", "stop_time", "weekdays", "start_date", "stop_date", "utc_time", "mark", "direction", "reflection"}
WORDS = {"ACCEPT", "REJECT", "DROP", "DNAT", "SNAT", "MARK", "NOTRACK", "tcp", "udp", "icmp", "esp", "gre", "igmp", "all", "any", "tcp udp", "tcpudp", "ipv4", "ipv6",
         "*", "0", "1", ""}
PORT = re.compile(r"(lan|wan|eth|sfp|port|radio|phy)\d{0,2}\Z")
# Values that say what they are by how they look, only where such a one belongs.
LOOKS = {"src_port": (P := r"\d{1,5}([-:]\d{1,5})?( \d{1,5}([-:]\d{1,5})?)*"), "dest_port": P, "src_dport": P, "leasetime": r"\d{1,3}[smhd]", "htmode": r"(HT|VHT|HE|EHT)\d{2,3}[+-]?",
         "limit": r"\d{1,5}/(s|sec|second|m|min|minute|h|hour|day)", "log_limit": r"\d{1,5}/(s|sec|second|m|min|minute|h|hour|day)", "2g": "", "5g": "", "6g": ""}
MODEL = re.compile(r"[A-Za-z0-9 .,()/+_-]{1,60}\Z")
MOST = {"jobs": 20, "events": 100}


@cache
def _schema() -> dict:
    return Site.model_json_schema()


@cache
def _sentences() -> list[tuple[re.Pattern, str]]:
    """All that this program says, with holes in it. The longest first: it says most."""
    web = Path(__file__).parent / "web" / "next"
    word = r'"(?:[^"\\]|\\.)*"'
    wrong = [json.loads(x) for x in re.findall(rf"\[\s*({word}),\s*{word},?\s*\]", (web / "de-wrong.js").read_text(encoding="utf-8"))]
    every = {*(en for en, _ in json.loads((web / "de-server.json").read_text(encoding="utf-8"))), *wrong}
    own = lambda t: len(re.sub(r"\{\d+\}", "", t))       # noqa: E731
    return [(re.compile("(.+?)".join(map(re.escape, re.split(r"\{\d+\}", t))), re.S), t) for t in sorted(every, key=own, reverse=True) if own(t) > 5]


class Hidden:
    """The words that stand for what is not shown."""
    def __init__(self) -> None:
        self.had: dict[str, str] = {}
        self.count: dict[str, int] = {}

    def word(self, value: Any, kind: str = "") -> str:
        value = str(value)
        if value not in self.had:
            kind = kind or self._kind(value)
            self.count[kind] = self.count.get(kind, 0) + 1
            self.had[value] = f"{kind}-{self.count[kind]}"
        return self.had[value]

    @staticmethod
    def _kind(value: str) -> str:
        if re.fullmatch(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", value):
            return "mac"
        try:
            net = ipaddress.ip_interface(value)
        except ValueError:
            return "text"
        return f"{'private' if net.is_private else 'public'}-ipv{net.version}" + (f"-{net.network.prefixlen}" if "/" in value else "")

    # --- settings

    def _may(self, schema: dict) -> list[dict]:
        """What a value may be there, without references."""
        if "$ref" in schema:
            return self._may(_schema()["$defs"][schema["$ref"].rpartition("/")[2]])
        if some := [*schema.get("anyOf", []), *schema.get("oneOf", [])]:
            return [x for s in some for x in self._may(s)]
        return [schema]

    def settings(self, value: Any, may: list[dict], free: bool = False) -> Any:
        """`may`: what the model says about this place. `free`: it has a name the
        model does not know, so nothing is known about what stands there."""
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, dict):
            if set(value) == {"$secret"}:
                return {"$secret": self.word(value["$secret"], "secret")}
            return dict(self._field(k, v, may) for k, v in value.items())
        if isinstance(value, list):
            inner = [x for s in may if "items" in s for x in self._may(s["items"])]
            return [self.settings(v, inner, free) for v in value]
        if isinstance(value, (int, float)):
            return value if not free and any(s.get("type") in ("integer", "number") for s in may) else self.word(value)
        offered = any(value in s.get("enum", ()) or value == s.get("const", object()) for s in may)
        return value if offered or value in WORDS or PORT.match(value) else self.word(value)

    def _field(self, key: str, value: Any, may: list[dict]) -> tuple[str, Any]:
        if key in LOOKS and not isinstance(value, (dict, list, bool)) and re.fullmatch(LOOKS[key], str(value)):
            return key, value
        for s in may:
            if key in s.get("properties", {}):
                return key, self.settings(value, self._may(s["properties"][key]))
        inner = [x for s in may if isinstance(s.get("additionalProperties"), dict) for x in self._may(s["additionalProperties"])]
        known = key in OPTIONS
        # A name somebody gave, whose value the model knows: a port of a device, a band.
        ours = any("properties" in x for x in inner)
        return key if known or key in LOOKS or PORT.match(key) else self.word(key), self.settings(value, inner, not known and not ours)

    # --- sentences

    def sentence(self, text: str | None) -> str | None:
        if not text:
            return None
        for pattern, ours in _sentences():
            if m := pattern.fullmatch(text):
                return re.sub(r"\{(\d+)\}", lambda n: self._filled(m[int(n[1]) + 1]), ours)
        return f"(not a sentence of this program, {len(text)} characters)"

    def _filled(self, x: str) -> str:
        return x if re.fullmatch(r"\d{1,5}", x) else f"<{self.word(x)}>"


def _model(x: Any) -> str | None:
    """What a device says it is. Nobody types that in, but a device can say anything."""
    return str(x) if x and MODEL.match(str(x)) else None


def report(ctl: Any, name: str, now: float | None = None) -> dict:
    now, d, hide = now or time.time(), ctl.site_dir(name), Hidden()
    ago = lambda t: None if not t else round(now - t)          # noqa: E731
    doc = sitedoc.to_json(ctl.doc(name))
    facts, live, vault = load_facts(d), ctl.monitor.state.get(name, {}), ctl.cfg.vault_password_file
    names = [x["name"] for x in doc.get("devices", [])]
    done = state.applied(d, names) if state.in_repo(d) else {}
    try:
        waiting: Any = len(state.pending(d, names, vault)["changes"]) if any(done.values()) else None
    except Exception as e:  # noqa: BLE001 - a site that is broken is what this is for
        waiting = type(e).__name__
    settings = hide.settings(doc, [_schema()])                 # first, so that its names have the low numbers
    devices = []
    for n in names:
        f, st = facts.get(n) or {}, live.get(n)
        board, system = f.get("board") or {}, ((st.snap if st else None) or {}).get("system") or {}
        devices.append({
            "name": hide.word(n), "model": _model(((f.get("board_json") or {}).get("model") or {}).get("name") or board.get("model")),
            "firmware": _model((board.get("release") or {}).get("description")), "ever_applied": bool(done.get(n)),
            "answers": None if st is None else st.error is None and st.snap is not None, "error": hide.sentence(st.error if st else None),
            "silent_for": ago(st.failing_since) if st else None, "last_seen_ago": ago(st.last_seen) if st else None,
            "running_for": u if isinstance(u := system.get("uptime"), (int, float)) else None})
    jobs = sorted((j for j in list(ctl.jobs.values()) if j.site == name), key=lambda j: j.started, reverse=True)[:MOST["jobs"]]
    data = ctl.data / f"{name}.db" if not ctl.cfg.demo else None
    return {
        "about": "Made by LibreControlCenter for whoever helps. Names, addresses and passwords are replaced; times are in seconds before it was made.",
        "controller": {"version": __version__, "python": platform.python_version(), "system": platform.system(), "machine": platform.machine(),
                       "accounts": ctl.accounts.used(), "ingress": ctl.cfg.ingress, "git_push": ctl.cfg.git_push, "encrypted": bool(vault),
                       "polls_every": ctl.cfg.monitor_interval, "sites": len(ctl.site_names()),
                       "database_kib": data.stat().st_size // 1024 if data and data.exists() else None},
        "devices": devices, "changes_waiting": waiting,
        "jobs": [{"kind": j.kind, "state": j.state, "ago": ago(j.started), "took": round(j.finished - j.started) if j.finished else None,
                  "devices": [hide.word(x) for x in j.devices], "error": hide.sentence(j.error)} for j in jobs],
        "events": [{"kind": e["kind"], "level": e["level"], "ago": ago(e["at"]), "text": hide.sentence(e["text"])} for e in ctl.store(name).events(MOST["events"])],
        "settings": settings}


def add(app: FastAPI, ctl: Any) -> None:
    @app.get("/api/sites/{site}/report")
    def for_help(site: str) -> dict:
        return {"name": f"lcc-report-{time.strftime('%Y-%m-%d')}.json", "text": json.dumps(report(ctl, site), indent=1, ensure_ascii=False)}
