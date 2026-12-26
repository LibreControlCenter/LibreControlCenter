"""The same step on many sites, some at a time.

Changes or firmware go to one site first, then to a few, then to many. After
each wave it waits, and only goes on when every device that answered before
still does. The first one that fails stops the rest. It is also how one site
gets its changes at a set time.

A rollout only begins what somebody could begin by hand, site by site, and
asks again each time: whether they still may, and whether the site still is
what they saw. It lies in a file, so it goes on when the controller was
restarted. What nobody can say any more stops it.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Literal

from fastapi import Body, FastAPI, Request

from . import access, state
from .access import Person
from .load import load_site

SIZES = [1, 5, 25]                     # and then as many as the last one says
AT_ONCE = 8                            # sites
TICK = 2                               # seconds
LATE = 30 * 60                         # a set time that is longer ago than this has passed
BUSY = 30 * 60                         # how long a site may be busy with something else
SEEN = 180                             # how long to wait for a device to be asked once more
KEEP = 50
OPEN = ("waiting", "running", "watching")       # it still does something by itself
LEFT = ("failed", "unknown")                    # stops the rest


def digest(d: Path) -> str:
    """What a site is right now, its passwords included."""
    h = hashlib.sha256()
    for n in ("site.yml", "secrets.yml"):
        raw = (d / n).read_bytes() if (d / n).exists() else b""
        h.update(len(raw).to_bytes(8, "big") + raw)
    return h.hexdigest()[:16]


def waves(sites: list[str], sizes: list[int]) -> list[list[str]]:
    out, i = [], 0
    while i < len(sites):
        n = sizes[min(len(out), len(sizes) - 1)]
        out.append(sites[i:i + n])
        i += n
    return out


class Rollouts:
    def __init__(self, ctl: Any):
        self.ctl = ctl
        self.file: Path | None = None if ctl.cfg.demo else ctl.data / "rollouts.json"
        self.lock = threading.RLock()
        self.all: list[dict] = []
        if self.file and self.file.exists():
            try:
                self.all = json.loads(self.file.read_text())
            except ValueError as e:
                print(f"{self.file}: {e}", file=sys.stderr)
                self.file.replace(self.file.with_suffix(".broken"))
        self._thread: threading.Thread | None = None

    def begin(self) -> None:
        """After the applies that were under way have been taken up again."""
        with self.lock:
            for r in self.all:
                for name, s in r["sites"].items():
                    if s["state"] == "running" and s["job"] not in self.ctl.jobs:
                        self._after_restart(r, name, s)
            self._save()
        self._thread = threading.Thread(target=self._run, daemon=True, name="lcc-rollouts")
        self._thread.start()

    def _after_restart(self, r: dict, name: str, s: dict) -> None:
        again = next((j.id for j in self.ctl.jobs.values() if j.site == name and j.resumed), None)
        if again:
            s["job"] = again
            return
        try:
            d = self.ctl.site_dir(name)
            names = [x.name for x in load_site(d, self.ctl.cfg.vault_password_file).devices if x.name not in s["off"]]
            done = r["what"] == "apply" and all(
                a and state.same_as_now(d, a["commit"], self.ctl.cfg.vault_password_file) for a in state.applied(d, names).values())
        except Exception:  # noqa: BLE001 - then it is not known either
            done = False
        s |= {"state": "ok", "finished": int(time.time())} if done else \
            {"state": "unknown", "error": "The controller was stopped while this one had its turn. Have a look at it"}

    def _run(self) -> None:
        while not self.ctl._stop.wait(TICK):
            try:
                self.tick()
            except Exception as e:  # noqa: BLE001 - tried again with the next one
                print(f"rollouts: {type(e).__name__}: {e}", file=sys.stderr)

    def _save(self) -> None:
        closed = [r for r in self.all if r["state"] not in OPEN]
        drop = {r["id"] for r in closed[:max(0, len(closed) - KEEP)]}
        self.all = [r for r in self.all if r["id"] not in drop]
        if self.file is None:
            return
        self.file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = self.file.with_suffix(".tmp")
        with os.fdopen(os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as f:
            json.dump(self.all, f)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(self.file)

    # --- who, and what they saw

    def _person(self, r: dict) -> Person | None:
        """Whoever began it, with what they may do today."""
        acc = self.ctl.accounts
        if r["by"] == "token":
            return access.program(self.ctl.cfg.token_role) if self.ctl.cfg.token else None
        return acc.person(r["user"]) if acc.used() else access.anybody(r["user"])

    def _by(self, who: Person) -> str:
        return "token" if self.ctl.cfg.token and self.ctl.accounts.used() and self.ctl.accounts.person(who) is None else "person"

    def _answers(self, name: str, since: float = 0) -> dict[str, bool | None]:
        """Per device whether it answers. None: not asked since then."""
        out: dict[str, bool | None] = {}
        for n, st in list(self.ctl.monitor.state.get(name, {}).items()):
            asked = max(st.last_seen or 0, st.failing_since or 0)
            out[n] = False if st.error else (True if asked >= since else None)
        return out

    # --- one step

    def tick(self, now: float | None = None) -> None:
        with self.lock:
            for r in list(self.all):
                was = json.dumps(r)
                if r["state"] in OPEN:
                    self._step(r, time.time() if now is None else now)
                else:                                          # what was under way when it stopped
                    for s in r["sites"].values():
                        if s["state"] == "running":
                            self._look(s)
                if json.dumps(r) != was:
                    self._save()

    def _step(self, r: dict, now: float) -> None:
        if r["state"] == "waiting":
            if now < (r["at"] or 0):
                return
            if r["at"] and now > r["at"] + LATE:
                return self._stop(r, "The controller was not running at the set time")
            r["state"] = "running"
        wave = {n: r["sites"][n] for n in r["waves"][r["wave"]]}
        if r["state"] == "running":
            for name, s in wave.items():
                if s["state"] == "running":
                    self._look(s)
            for name, s in wave.items():
                if s["state"] == "waiting" and not any(x["state"] in LEFT for x in wave.values()) \
                        and sum(x["state"] == "running" for x in wave.values()) < AT_ONCE and not self._start(r, name, s, now):
                    return
            if any(s["state"] == "running" for s in wave.values()):
                return
            if bad := [n for n, s in wave.items() if s["state"] in LEFT]:
                return self._stop(r, f"It did not work on {', '.join(bad)}")
            if any(s["state"] == "waiting" for s in wave.values()):
                return
            r["until"] = int(now + r["pause"] * 60) if r["pause"] and any(s["state"] == "ok" for s in wave.values()) else None
            r["state"] = "watching"
        if r["until"]:
            if now < r["until"]:
                return
            for name, s in wave.items():
                if s["state"] != "ok":
                    continue
                there = self._answers(name, s["finished"])
                if any(there.get(n) is None for n in s["before"] if n in there) and now < r["until"] + SEEN:
                    return
                if lost := [n for n in s["before"] if there.get(n, True) is not True]:
                    s |= {"state": "failed", "error": f"{', '.join(lost)} does not answer any more"}
            if bad := [n for n, s in wave.items() if s["state"] in LEFT]:
                return self._stop(r, f"Afterwards something was wrong on {', '.join(bad)}")
        r["until"] = None
        if r["wave"] + 1 < len(r["waves"]):
            r |= {"wave": r["wave"] + 1, "state": "running"}
        else:
            r |= {"state": "done", "finished": int(now)}

    def _look(self, s: dict) -> None:
        job = self.ctl.jobs.get(s["job"])
        if job is None:
            s |= {"state": "unknown", "error": "How it ended is not known. Have a look at it"}
        elif job.state != "running":
            s |= {"state": job.state, "error": job.error, "finished": int(job.finished or time.time())}

    def _start(self, r: dict, name: str, s: dict, now: float) -> bool:
        """One site has its turn. False when the whole rollout ended over it."""
        who = self._person(r)
        if who is None:
            self._stop(r, f"{r['user']} has no account any more")
            return False
        try:
            if not who.may(name, "everything" if r["what"] == "firmware" else "everyday"):
                raise PermissionError(f"{r['user']} may not do this here any more")
            d = self.ctl.synced(name)
            if s["digest"] != digest(d):
                s |= {"state": "held", "error": "Somebody changed this site since. Look at what waits there, then apply it by itself"}
                return True
            site, there = load_site(d, self.ctl.cfg.vault_password_file), self._answers(name)
            off = [x.name for x in site.devices if there.get(x.name) is False]
            if site.gateway.name in off:
                s |= {"state": "skipped", "off": off, "error": "It does not answer"}
                return True
            names = [x.name for x in site.devices if x.name not in off]
            # Written down first: a controller that stops now must not begin it twice.
            s |= {"state": "running", "off": off, "before": [n for n in names if there.get(n)], "job": None, "started": int(now)}
            self._save()
            job = self.ctl.push_job(name, who, names, False) if r["what"] == "apply" else self.ctl.firmware_job(name, who, names, None)
            s["job"] = job.id
        except BlockingIOError:
            s["busy"] = s.get("busy") or int(now)
            s |= {"state": "waiting"} if now < s["busy"] + BUSY else {"state": "failed", "error": "It was busy with something else the whole time"}
        except PermissionError as e:
            s |= {"state": "held", "error": str(e)}
        except Exception as e:  # noqa: BLE001 - a site that is broken stops the rest, not the controller
            from .across import plain
            s |= {"state": "failed", "error": plain(e)}
        return True

    def _stop(self, r: dict, why: str) -> None:
        r |= {"state": "stopped", "why": why, "until": None, "finished": int(time.time())}
        left = sum(s["state"] == "waiting" for s in r["sites"].values())
        text = f"{'New firmware' if r['what'] == 'firmware' else 'Changes'} on several sites stopped. {why}." + (f" {left} still wait." if left else "")
        first = next((n for n, s in r["sites"].items() if s["state"] in LEFT), r["waves"][r["wave"]][0])
        try:
            site = load_site(self.ctl.site_dir(first), self.ctl.cfg.vault_password_file)
            self.ctl.monitor.watch.tell(site, [self.ctl.store(first).event("applied", text, "bad", user=r["user"])])
        except Exception as e:  # noqa: BLE001 - it is on the page all the same
            print(f"{first}: {e}", file=sys.stderr)

    # --- from outside

    def _asked(self, who: Person, name: str, what: str, seen: str | None) -> str:
        if who.role(name) is None:
            raise KeyError(f"no site {name!r}")
        if not who.may(name, need := "everything" if what == "firmware" else "everyday"):
            raise PermissionError(f"{name}: this needs {need}.")
        now = digest(self.ctl.synced(name))
        if seen and seen != now:
            raise BlockingIOError(f"{name} was changed in the meantime. Have a look at it, then begin again.")
        if what == "apply":
            from .agree import gate
            d = self.ctl.site_dir(name)
            try:
                gate(self.ctl, name, d, load_site(d, self.ctl.cfg.vault_password_file), who, None)
            except PermissionError as e:
                raise PermissionError(f"{name}: {e}") from None
        return now

    def _free(self, sites: set[str]) -> None:
        taken = sorted({n for r in self.all if r["state"] in OPEN for n, s in r["sites"].items() if s["state"] in ("waiting", "running")} & sites)
        if taken:
            raise BlockingIOError(f"{', '.join(taken[:4])} already {'waits' if len(taken) == 1 else 'wait'} in another one. Stop that first.")

    def new(self, who: Person, what: str, sites: list[str], sizes: list[int], pause: int, at: int | None, seen: dict[str, str]) -> dict:
        sites = list(dict.fromkeys(sites))
        if at and at < time.time() - 60:
            raise ValueError("that time has passed")
        fresh = {n: {"state": "waiting", "digest": self._asked(who, n, what, seen.get(n)), "job": None, "error": None, "off": [], "before": [],
                     "finished": None} for n in sites}
        r = {"id": uuid.uuid4().hex[:12], "what": what, "user": str(who), "by": self._by(who), "made": int(time.time()), "at": at, "pause": pause,
             "waves": waves(sites, sizes), "wave": 0, "state": "waiting", "until": None, "why": None, "finished": None, "sites": fresh}
        with self.lock:
            self._free(set(sites))
            self.all.append(r)
            self._save()
        return r

    def _one(self, who: Person, rid: str) -> dict:
        r = next((r for r in self.all if r["id"] == rid and any(who.role(n) for n in r["sites"])), None)
        if r is None:
            raise KeyError(f"no rollout {rid!r}")
        need = "everything" if r["what"] == "firmware" else "everyday"
        if str(who) != r["user"] and not all(who.may(n, need) for n in r["sites"]):
            raise PermissionError("This needs the right to do it on every one of these sites.")
        return r

    def stop(self, who: Person, rid: str) -> dict:
        """What is under way comes to its end, nothing new begins."""
        with self.lock:
            r = self._one(who, rid)
            if r["state"] in OPEN:
                r |= {"state": "stopped", "why": f"{who} stopped it", "until": None, "finished": int(time.time())}
                self._save()
            return r

    def hold(self, why: str) -> None:
        """All of them, until somebody who has had a look goes on with them."""
        with self.lock:
            for r in self.all:
                if r["state"] in OPEN:
                    r |= {"state": "stopped", "why": why, "until": None, "finished": int(time.time())}
            self._save()

    def go_on(self, who: Person, rid: str, again: bool) -> dict:
        """After it stopped. `again`: with those that did not work, or without them.
        Whoever says so has seen how things are now, and it is theirs from here on."""
        with self.lock:
            r = self._one(who, rid)
            if r["state"] != "stopped":
                raise ValueError("it has not stopped")
            for name, s in r["sites"].items():
                if s["state"] == "running":
                    self._look(s)
                if s["state"] == "running":
                    raise BlockingIOError(f"{name} is not finished yet")
            self._free({n for n, s in r["sites"].items() if s["state"] != "ok"})
            for name, s in r["sites"].items():
                if s["state"] in (*LEFT, "held", "skipped"):
                    s |= {"state": "waiting", "error": None, "job": None, "busy": None} if again else {"state": "skipped"}
                if s["state"] == "waiting":
                    s["digest"] = self._asked(who, name, r["what"], None)
            first = next((i for i, w in enumerate(r["waves"]) if any(r["sites"][n]["state"] == "waiting" for n in w)), None)
            r |= {"user": str(who), "by": self._by(who), "at": None, "why": None, "finished": None}
            r |= {"state": "done", "finished": int(time.time())} if first is None else {"state": "running", "wave": first}
            self._save()
            return r

    def shown(self, who: Person) -> list[dict]:
        """The newest first, with only those sites somebody may see."""
        with self.lock:
            every = json.loads(json.dumps(self.all))
        out = []
        for r in reversed(every):
            may = {n for n in r["sites"] if who.role(n)}
            if may:
                r["hidden"] = len(r["sites"]) - len(may)
                r["sites"] = {n: {k: v for k, v in s.items() if k != "digest"} for n, s in r["sites"].items() if n in may}
                r["waves"] = [[n for n in w if n in may] for w in r["waves"]]
                r["why"] = r["why"] if not r["hidden"] or r["why"] is None else "It stopped"
                out.append(r)
        return out


def add(app: FastAPI, ctl: Any) -> None:
    ro: Rollouts = ctl.rollouts

    def one(who: Person, rid: str) -> dict:
        return next(r for r in ro.shown(who) if r["id"] == rid)

    @app.get("/api/rollouts")
    def rollouts(request: Request) -> list[dict]:
        return ro.shown(request.state.user)

    @app.post("/api/rollouts")
    def new(request: Request, sites: list[str] = Body(..., min_length=1, max_length=1000), what: Literal["apply", "firmware"] = Body("apply"),
            sizes: list[int] = Body(SIZES, min_length=1, max_length=20), pause: int = Body(10, ge=0, le=10080), at: int | None = Body(None),
            seen: dict[str, str] = Body({})) -> dict:
        """`at`: seconds since 1970, or now. `pause`: minutes after each wave.
        `seen`: per site the digest of what somebody looked at (GET /api/across)."""
        if any(not 1 <= n <= 1000 for n in sizes):
            raise ValueError("a wave has at least one site")
        return one(request.state.user, ro.new(request.state.user, what, sites, sizes, pause, at, seen)["id"])

    @app.post("/api/rollouts/{rollout}/stop")
    def stop(rollout: str, request: Request) -> dict:
        return one(request.state.user, ro.stop(request.state.user, rollout)["id"])

    @app.post("/api/rollouts/{rollout}/go-on")
    def go_on(rollout: str, request: Request, again: bool = Body(True, embed=True)) -> dict:
        return one(request.state.user, ro.go_on(request.state.user, rollout, again)["id"])
