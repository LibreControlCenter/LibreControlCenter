"""What the controller remembers about a site: who used how much, who was
there when, which names were looked up, and what happened.

One SQLite file per site, in the controller's own data folder. It holds the
household's MACs and habits, so it never goes into the site directory or git.
Names are only kept for networks the site lists in `history.names`.

Counters come cumulative from the gateway. The last ones seen are kept here
too, so traffic while the controller was off is not lost: it is spread over
the hours in between.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable

from .db import prepare

HOUR = 3600
MOST = 100_000                             # lines of each log: about 25 MB, whatever happens out there
TOGETHER = 60                              # seconds in which the same packet again is only counted
SCHEMA = """
create table if not exists usage (mac text, hour int, down int, up int, primary key (mac, hour)) without rowid;
create table if not exists here (mac text, hour int, seconds int, signal int, heard int, primary key (mac, hour)) without rowid;
create table if not exists names (mac text, hour int, name text, asked int, blocked int, primary key (mac, hour, name)) without rowid;
create table if not exists counters (mac text primary key, down int, up int, at int) without rowid;
create table if not exists known (mac text primary key, first int, last int, name text, network text) without rowid;
create table if not exists events (id integer primary key, at int, kind text, level text, who text, text text, data text);
create table if not exists notes (key text primary key, value text) without rowid;
create table if not exists credentials (id text primary key, kind text, wlan text, name text, key text, network text, vlan int, until int, made int, seen int, serial text) without rowid;
create table if not exists revoked (serial text primary key, at int) without rowid;
create index if not exists events_at on events (at);
create table if not exists log (id integer primary key, at int, device text, level int, source text, text text);
create index if not exists log_at on log (at);
create table if not exists packets (id integer primary key, at int, last int, n int, device text, act text, rule text, net text, dest text, src text, sport int, dst text, dport int, proto text, mac text, who text, whom text, line text);
create index if not exists packets_last on packets (last);
create index if not exists packets_src on packets (src, last);
"""
FINDINGS = """
create table findings (id integer primary key, whose text not null, ip text not null, who text not null, role text not null, family text not null, kind text not null, subject text not null, severity text not null, first int not null, last int not null, n int not null, state text not null, ended int not null, test int not null, evidence text not null);
create unique index findings_same on findings (whose, role, kind, subject, test);
create index findings_last on findings (last);
"""
MOVES = """
create table owners (id text primary key, client text not null) without rowid;
create table learned (mac text primary key, client text not null, how text not null, at int not null, last int not null, says text not null) without rowid;
"""
PAUSED = """
create table paused (id text primary key, at int not null) without rowid;
"""
STEPS = [SCHEMA, FINDINGS, MOVES, PAUSED]                 # see db.py: only ever added to
BACK = ["drop table findings;", "drop table learned; drop table owners;",
        # An older version knows no pause and would let them in, so there they are revoked.
        "insert or ignore into revoked select serial, cast(strftime('%s', 'now') as int) from credentials where serial != '' and id in (select id from paused); "
        "delete from owners where id in (select id from paused); delete from credentials where id in (select id from paused); drop table paused;"]      # what takes each step after the first away again


class Store:
    def __init__(self, path: Path | None = None):
        """`path` None: in memory, for the demo and for tests."""
        if path:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db = sqlite3.connect(str(path or ":memory:"), check_same_thread=False)
        if path:
            path.chmod(0o600)
        self.lock = threading.RLock()
        with self.lock:
            prepare(self.db, path, STEPS)

    def _all(self, sql: str, args: Iterable = ()) -> list[tuple]:
        with self.lock:
            return self.db.execute(sql, tuple(args)).fetchall()

    # --- writing -------------------------------------------------------------

    def usage(self, now: float, totals: dict[str, tuple[int, int]]) -> None:
        """Cumulative (down, up) bytes per MAC, as the gateway counts them."""
        now = int(now)
        with self.lock, self.db:
            for mac, (down, up) in totals.items():
                old = self.db.execute("select down, up, at from counters where mac = ?", (mac,)).fetchone()
                self.db.execute("replace into counters values (?, ?, ?, ?)", (mac, down, up, now))
                if old is None:
                    # Counted before we looked: no telling when. Only what a
                    # gateway counts after we know it is booked.
                    if self.note("counting") is None:
                        continue
                    old = (0, 0, now)
                # A counter that fell started again (a reboot, a new month).
                d, u = (down - old[0], up - old[1]) if down >= old[0] and up >= old[1] else (down, up)
                if d or u:
                    self._spread(mac, old[2], now, d, u)
            if totals:
                self.note("counting", "1")

    def _spread(self, mac: str, since: int, now: int, down: int, up: int) -> None:
        hours = list(range(since // HOUR, now // HOUR + 1))[-48:]
        for i, h in enumerate(hours):
            # The remainder goes to the last hour, so nothing is lost.
            share = lambda n: n // len(hours) + (n % len(hours) if i == len(hours) - 1 else 0)  # noqa: E731, B023
            self.db.execute("insert into usage values (?, ?, ?, ?) on conflict do update set "
                            "down = down + excluded.down, up = up + excluded.up", (mac, h * HOUR, share(down), share(up)))

    def here(self, now: float, seconds: float, clients: list[dict], keep: bool = True) -> list[str]:
        """Who is on the network right now. Returns the MACs never seen before.
        `keep` off: only that there is such a client, not when it was there."""
        now, hour, new = int(now), int(now) // HOUR * HOUR, []
        with self.lock, self.db:
            for c in clients:
                mac, signal = c["mac"], (c.get("via") or {}).get("signal")
                if keep:
                    self.db.execute("insert into here values (?, ?, ?, ?, ?) on conflict do update set seconds = "
                                    "min(3600, seconds + excluded.seconds), signal = signal + excluded.signal, heard = heard + excluded.heard",
                                    (mac, hour, int(seconds), signal or 0, 1 if signal else 0))
                if not self.db.execute("select 1 from known where mac = ?", (mac,)).fetchone():
                    new.append(mac)
                self.db.execute("insert into known values (?, ?, ?, ?, ?) on conflict do update set last = excluded.last, "
                                "name = coalesce(excluded.name, name), network = coalesce(excluded.network, network)",
                                (mac, now, now, c.get("name") or c.get("hostname"), c.get("network")))
        return new

    def names(self, now: float, asked: Iterable[tuple[str, str, int, int]]) -> None:
        hour = int(now) // HOUR * HOUR
        with self.lock, self.db:
            self.db.executemany("insert into names values (?, ?, ?, ?, ?) on conflict do update set "
                                "asked = asked + excluded.asked, blocked = blocked + excluded.blocked",
                                [(m, hour, n, a, b) for m, n, a, b in asked])

    def forget_names(self) -> None:
        with self.lock, self.db:
            self.db.execute("delete from names")

    def event(self, kind: str, text: str, level: str = "info", who: str | None = None,
              at: float | None = None, **data: Any) -> dict:
        at = int(at or time.time())
        with self.lock, self.db:
            cur = self.db.execute("insert into events (at, kind, level, who, text, data) values (?, ?, ?, ?, ?, ?)",
                                  (at, kind, level, who, text, json.dumps(data) if data else None))
        return {"id": cur.lastrowid, "at": at, "kind": kind, "level": level, "who": who, "text": text, "data": data}

    def note(self, key: str, value: str | None = None) -> str | None:
        """A small fact to keep across restarts."""
        if value is not None:
            with self.lock, self.db:
                self.db.execute("replace into notes values (?, ?)", (key, value))
            return value
        row = self._all("select value from notes where key = ?", (key,))
        return row[0][0] if row else None

    # Who may join a Wi-Fi with something of their own. `until` 0: no end;
    # `key` of a certificate stays empty, only its serial number is kept.

    COLS = ("id", "kind", "wlan", "name", "key", "network", "vlan", "until", "made", "seen", "serial")

    def credentials(self) -> list[dict]:
        """`client`: the known client it is for, if somebody said so.
        `paused`: since when it lets nobody in, 0 while it does."""
        whose, paused = dict(self._all("select id, client from owners")), dict(self._all("select id, at from paused"))
        return [dict(zip(self.COLS, r)) | {"client": whose.get(r[0], ""), "paused": paused.get(r[0], 0)} for r in self._all(f"select {', '.join(self.COLS)} from credentials order by made, name")]

    def put_credential(self, c: dict) -> None:
        with self.lock, self.db:
            self.db.execute(f"replace into credentials ({', '.join(self.COLS)}) values ({', '.join(':' + x for x in self.COLS)})",
                            {"kind": "password", "wlan": "", "key": "", "network": "", "vlan": 0, "until": 0, "seen": 0, "serial": ""} | c)
            if c.get("client"):
                self.db.execute("replace into owners values (?, ?)", (c["id"], c["client"]))
            else:
                self.db.execute("delete from owners where id = ?", (c["id"],))
            if c.get("paused"):
                self.db.execute("replace into paused values (?, ?)", (c["id"], int(c["paused"])))
            else:
                self.db.execute("delete from paused where id = ?", (c["id"],))

    def drop_credential(self, cid: str) -> None:
        with self.lock, self.db:
            self.db.execute("delete from credentials where id = ?", (cid,))
            self.db.execute("delete from owners where id = ?", (cid,))
            self.db.execute("delete from paused where id = ?", (cid,))

    def credentials_here(self, now: float, ids: Iterable[str]) -> None:
        with self.lock, self.db:
            self.db.executemany("update credentials set seen = ? where id = ?", [(int(now), i) for i in ids])

    # Addresses known clients had besides the ones in the settings (moves.py).

    LEARNED = ("mac", "client", "how", "at", "last", "says")

    def learned(self) -> list[dict]:
        return [dict(zip(self.LEARNED, r)) for r in self._all(f"select {', '.join(self.LEARNED)} from learned order by at, mac")]

    def put_learned(self, rows: Iterable[dict]) -> None:
        with self.lock, self.db:
            self.db.executemany(f"replace into learned values ({', '.join(':' + x for x in self.LEARNED)})", list(rows))

    def renamed(self, was: str, now: str) -> None:
        with self.lock, self.db:
            for t in ("learned", "owners"):
                self.db.execute(f"update {t} set client = ? where client = ?", (now, was))

    def forget_learned(self, macs: Iterable[str]) -> None:
        with self.lock, self.db:
            self.db.executemany("delete from learned where mac = ?", [(m,) for m in macs])

    def revoke(self, serial: str, at: float) -> None:
        with self.lock, self.db:
            self.db.execute("insert or ignore into revoked values (?, ?)", (serial, int(at)))

    def revoked(self) -> list[tuple[str, int]]:
        return self._all("select serial, at from revoked order by at, serial")

    # What the detectors found (findings.py), the same at the same device as one.

    FOUND = ("id", "whose", "ip", "who", "role", "family", "kind", "subject", "severity", "first", "last", "n", "state", "ended", "test", "evidence")

    def findings(self, where: str = "1", args: Iterable = (), limit: int = 500) -> list[dict]:
        rows = self._all(f"select {', '.join(self.FOUND)} from findings where {where} order by last desc, id desc limit ?", (*args, limit))
        return [dict(zip(self.FOUND, r)) | {"evidence": json.loads(r[-1])} for r in rows]

    def put_finding(self, f: dict) -> int:
        cols, values = self.FOUND[1:], [json.dumps(f[k]) if k == "evidence" else f[k] for k in self.FOUND[1:]]
        with self.lock, self.db:
            if f.get("id"):
                self.db.execute(f"update findings set {', '.join(k + ' = ?' for k in cols)} where id = ?", (*values, f["id"]))
                return f["id"]
            return self.db.execute(f"insert into findings ({', '.join(cols)}) values ({', '.join('?' * len(cols))})", values).lastrowid

    # The devices' own logs (logs.py).

    ROW = ("at", "last", "n", "device", "act", "rule", "net", "dest", "src", "sport", "dst", "dport", "proto", "mac", "who", "whom", "line")

    # What a list of them can be narrowed to: who it was goes by the name, or else the address.
    WHAT = {"net": "net", "dest": "dest", "act": "act", "rule": "rule", "dport": "dport", "key": "id",
            "who": "case when who != '' then who else src end"}

    def log(self, lines: list[tuple], packets: list[tuple[int, str, dict]]) -> None:
        with self.lock, self.db:
            self.db.executemany("insert into log (at, device, level, source, text) values (?, ?, ?, ?, ?)", lines)
            for at, device, p in packets:
                same = self.db.execute("select id from packets where src = ? and last >= ? and dst = ? and dport = ? and proto = ? and act = ? and rule = ? "
                                       "and device = ? and net = ? order by last desc limit 1",
                                       (p["src"], at - TOGETHER, p["dst"], p["dport"], p["proto"], p["act"], p["rule"], device, p["from"])).fetchone()
                if same:
                    self.db.execute("update packets set n = n + 1, last = max(last, ?) where id = ?", (at, same[0]))
                    continue
                self.db.execute(f"insert into packets ({', '.join(self.ROW)}) values ({', '.join('?' * len(self.ROW))})",
                                (at, at, 1, device, p["act"], p["rule"], p["from"], p["to"], p["src"], p["sport"], p["dst"], p["dport"],
                                 p["proto"], p["mac"], p["who"], p["whom"], p["line"]))
            for t in ("log", "packets"):
                self.db.execute(f"delete from {t} where id <= (select max(id) from {t}) - ?", (MOST,))

    def packets(self, since: int, until: int, q: str = "", network: str = "", act: str = "", limit: int = 200, offset: int = 0,
                only: dict[str, Any] | None = None) -> dict:
        where, args = "last >= ? and last < ?", [since, until]
        for k, v in (only or {}).items():
            where, args = where + f" and {self.WHAT[k]} = ?", [*args, v]
        if network:
            where, args = where + " and (net = ? or dest = ?)", [*args, network, network]
        if act:
            where, args = where + " and act = ?", [*args, act]
        for word in q.split():
            where += " and (src || ' ' || dst || ' ' || who || ' ' || whom || ' ' || rule || ' ' || net || ' ' || dest || ' ' || proto || '/' || dport || ' ' || mac) like ? escape '!'"
            args.append("%" + re.sub(r"([%_!])", r"!\1", word) + "%")
        step = max(60, (until - since) // 72)
        rows = self._all(f"select {', '.join(self.ROW)}, id from packets where {where} order by last desc, id desc limit ? offset ?", (*args, limit, offset))
        n, lines = self._all(f"select coalesce(sum(n), 0), count(*) from packets where {where}", args)[0]
        return {"rows": [dict(zip((*self.ROW, "key"), r)) for r in rows], "packets": n, "total": lines, "step": step,
                "graph": self._all(f"select (last - ?) / ?, act, sum(n) from packets where {where} group by 1, 2 order by 1", (since, step, *args)),
                "pairs": self._all(f"select net, dest, sum(n) from packets where {where} group by 1, 2 order by 3 desc limit 60", args),
                **{k: self._all(f"select {self.WHAT[c]}, sum(n) from packets where {where} and {self.WHAT[c]} != '' group by 1 order by 2 desc limit 8", args)
                   for k, c in (("who", "who"), ("rules", "rule"), ("ports", "dport"))}}

    @staticmethod
    def _wrote(since: int, until: int, q: str, device: str, level: int, source: str) -> tuple[str, list]:
        where, args = "at >= ? and at < ? and level <= ?", [since, until, level]
        for k, v in (("device", device), ("source", source)):
            if v:
                where, args = where + f" and {k} = ?", [*args, v]
        for word in q.split():
            where, args = where + " and (source || ' ' || text) like ? escape '!'", [*args, "%" + re.sub(r"([%_!])", r"!\1", word) + "%"]
        return where, args

    def lines(self, since: int, q: str = "", device: str = "", level: int = 7, limit: int = 200, offset: int = 0,
              source: str = "", until: int = 2**40) -> list[dict]:
        where, args = self._wrote(since, until, q, device, level, source)
        cols = ("at", "device", "level", "source", "text")
        return [dict(zip(cols, r)) for r in self._all(f"select {', '.join(cols)} from log where {where} order by at desc, id desc limit ? offset ?", (*args, limit, offset))]

    def written(self, since: int, until: int, device: str = "", source: str = "") -> list[tuple]:
        """(id, at, device, level, program, line), all of them, the newest first."""
        where, args = self._wrote(since, until, "", device, 7, source)
        return self._all(f"select id, at, device, level, source, text from log where {where} order by at desc, id desc", args)

    def beside(self, at: int, device: str, word: str, seconds: int = 3) -> list[tuple[int, str, str]]:
        """What a device wrote about the same at that moment, the oldest first."""
        return self._all("select at, source, text from log where at between ? and ? and device = ? and instr(text, ?) order by at, id limit 40",
                         (at - seconds, at + seconds, device, word))

    def tally(self, since: int, until: int, q: str = "", device: str = "", level: int = 7, source: str = "") -> dict:
        """How many lines there were over the time, and whose."""
        where, args = self._wrote(since, until, q, device, level, source)
        step = max(60, (until - since) // 72)
        return {"step": step, "graph": self._all(f"select (at - ?) / ?, count(*) from log where {where} group by 1 order by 1", (since, step, *args)),
                **{k + "s": self._all(f"select {k}, count(*) from log where {where} group by 1 order by 2 desc limit 12", args) for k in ("device", "source", "level")}}

    def forget_presence(self) -> None:
        with self.lock, self.db:
            self.db.execute("delete from here")

    def prune(self, now: float, days: int, log_days: int = 30) -> None:
        before = int(now) - days * 86400
        with self.lock, self.db:
            self.db.execute("delete from log where at < ?", (int(now) - log_days * 86400,))
            self.db.execute("delete from packets where last < ?", (int(now) - log_days * 86400,))
            for t in ("usage", "here", "names"):
                self.db.execute(f"delete from {t} where hour < ?", (before,))
            self.db.execute("delete from events where at < ?", (before,))
            self.db.execute("delete from findings where last < ?", (before,))
            self.db.execute("delete from known where last < ?", (before,))
            self.db.execute("delete from learned where last < ?", (before,))

    # --- reading -------------------------------------------------------------

    @staticmethod
    def _in(macs: list[str]) -> str:
        return "(" + ",".join("?" * len(macs)) + ")"

    def totals(self, since: float, until: float = 1e12) -> dict[str, tuple[int, int]]:
        return {m: (d, u) for m, d, u in self._all(
            "select mac, sum(down), sum(up) from usage where hour >= ? and hour < ? group by mac", (since, until))}

    def hours(self, since: float, until: float = 1e12, macs: list[str] | None = None) -> list[tuple]:
        """(hour, down, up) for these MACs together, or for everybody."""
        where = f"and mac in {self._in(macs)}" if macs is not None else ""
        return self._all(f"select hour, sum(down), sum(up) from usage where hour >= ? and hour < ? {where} "
                         "group by hour order by hour", (since, until, *(macs or [])))

    def by_hour(self, since: float) -> list[tuple]:
        """(MAC, hour, down, up), for everybody."""
        return self._all("select mac, hour, down, up from usage where hour >= ? order by hour", (since,))

    def heard(self, since: float) -> list[tuple]:
        """(MAC, hour) in which somebody was there."""
        return self._all("select mac, hour from here where hour >= ? and seconds > 0", (since,))

    def turns(self, since: float) -> list[tuple]:
        """(at, kind, who, whether it is well again): the line and the boxes, gone and back."""
        return [(at, k, w, v == "good") for at, k, w, v in self._all(
            "select at, kind, who, level from events where kind in ('line', 'box') and at >= ? and level in ('good', 'bad') order by at", (since,))]

    def presence(self, macs: list[str], since: float) -> list[tuple]:
        """(hour, minutes, average signal or None)"""
        return [(h, max(1, round(min(s, HOUR) / 60)), round(sig / n) if n else None) for h, s, sig, n in self._all(
            f"select hour, sum(seconds), sum(signal), sum(heard) from here where hour >= ? and mac in {self._in(macs)} "
            "group by hour order by hour", (since, *macs))]

    def looked_up(self, macs: list[str] | None, since: float, until: float = 1e12, limit: int = 200) -> list[tuple]:
        """(name, times, blocked, last hour), the most asked for first."""
        where = f"and mac in {self._in(macs)}" if macs is not None else ""
        return self._all(f"select name, sum(asked), sum(blocked), max(hour) from names where hour >= ? and hour < ? {where} "
                         "group by name order by 2 desc, 1 limit ?", (since, until, *(macs or []), limit))

    def known(self) -> dict[str, dict]:
        return {m: {"first": f, "last": z, "name": n, "network": w}
                for m, f, z, n, w in self._all("select mac, first, last, name, network from known")}

    def newest_event(self) -> int:
        return self._all("select coalesce(max(id), 0) from events")[0][0]

    def events_after(self, eid: int, limit: int) -> list[dict]:
        """The ones that came later, the oldest first."""
        return [{"id": i, "at": at, "kind": k, "level": v, "who": w, "text": t, "data": json.loads(d) if d else {}}
                for i, at, k, v, w, t, d in self._all("select id, at, kind, level, who, text, data from events where id > ? order by id limit ?", (eid, limit))]

    def events(self, limit: int = 100, before: int | None = None, who: str | None = None) -> list[dict]:
        rows = self._all("select id, at, kind, level, who, text, data from events where id < ? and (? is null or who = ?) "
                         "order by at desc, id desc limit ?", (before or 2**62, who, who, limit))
        return [{"id": i, "at": at, "kind": k, "level": v, "who": w, "text": t, "data": json.loads(d) if d else {}}
                for i, at, k, v, w, t, d in rows]
