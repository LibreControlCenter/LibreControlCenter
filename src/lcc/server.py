"""lcc serve: the controller's HTTP API.

Sites are the directories under one folder (each with site.yml, secrets.yml
and facts/). Every change is validated against the whole site before it is
written, and becomes a git commit when that folder is in a git repository,
with the user who made it as the author. Secrets go in, never out: the API
shows `{"$secret": "<name>"}` where site.yml says `!secret <name>`.

Talking to devices (facts, plan, apply, adopt) runs as a job, one at a time
per site; GET /api/jobs/<id> shows its progress and result.

Who may call it:
  --token-file   a bearer token (Authorization: Bearer <token>)
  --ingress      Home Assistant's ingress proxy (172.30.32.2), which has
                 already logged the user in and names them in a header
  accounts       made with `lcc user add`: a name and a password, or a token
                 of theirs, with a role per site (access.py)
Without any it only listens on the loopback address.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from contextlib import asynccontextmanager
import subprocess
import sys
import threading
import time
import traceback
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from fastapi import Body, Depends, FastAPI, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError

from . import __version__, access
from . import adopt as adoption
from . import actions
from . import doc as sitedoc
from . import state
from . import across, advice, agree, air, allowance, apart, apps, attacks, backup, config, credentials, ddns, doors, drift, exits, figures, findings, firmware, inside, join, learn, links, lists, logs, mesh, month, moves, names, oidc, paper, people, privacy, remember, report, rogue, rollouts, second, signatures, signed_in, start, stolen, syslog, trial, unused, visit, vouchers
from .model import Connect
from .monitor import Monitor
from .store import Store
from .origin import PAUSE, Origin
from .load import _rt, edit_site, load_facts, load_secrets, load_site, put_whole, whole, write_secrets
from .render import render
from .transport import Result, Ssh, asking, bootstrap, forget_key, gather_facts, look, new_ident, push, read_fresh, resume

LOOK = 300                               # seconds between two looks at the git server
APPLYING = "applying"                    # in the store: the apply that is under way
THERE = "put there"                      # in the store: which commit this controller put onto each device
INGRESS_PROXY = "172.30.32.2"


@dataclass
class Config:
    sites: Path
    ssh: Ssh = field(default_factory=Ssh)
    vault_password_file: str | None = None
    token: str | None = None
    ingress: bool = False
    git_push: bool = False
    monitor_interval: int = 30            # seconds between polls; 0 = off
    data: Path | None = None              # what the controller remembers; default: ~/.local/state/lcc/…
    loopback: bool = True                 # only this computer can reach it: without accounts, who does is let in
    demo: bool = False                    # simulated devices (lcc.demo); nothing is dialled
    oidc: Path | None = None              # the company's login (lcc.oidc)
    second_factor: bool = False           # everybody with a password needs one
    partner: str | None = None            # the address of the other controller (lcc.second)
    partner_ca: str | None = None         # who signed its certificate, if that is the company's own
    token_role: str = "everything"        # look | everyday | home | everything (access.program)


@dataclass
class Job:
    id: str
    site: str
    kind: str
    user: str
    devices: list[str]
    state: str = "running"                 # running | ok | failed
    started: float = field(default_factory=time.time)
    finished: float | None = None
    result: Any = None
    error: str | None = None
    log: str = ""
    step: dict | None = None               # {"device", "name", "text"}: where a long one is
    resumed: bool = False                  # the controller was stopped meanwhile

    def view(self, log: bool = False) -> dict:
        out = {k: getattr(self, k) for k in ("id", "site", "kind", "user", "devices", "state",
                                              "started", "finished", "result", "error", "step", "resumed")}
        if log:
            out["log"] = self.log
        return out


class Controller:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.jobs: dict[str, Job] = {}
        self._edit = threading.Lock()
        self._stop = threading.Event()
        self._handing: threading.Thread | None = None
        self._to_hand = False
        self._hand_lock = threading.Lock()
        self.onward = syslog.Onward()
        self.origin = Origin(self._valid, self._edit, self._on_their_way, cfg.vault_password_file)
        self._busy: dict[str, Job] = {}
        self._jobs_lock = threading.Lock()
        self._stores_lock = threading.Lock()
        self._facts_lock = threading.Lock()
        self.credentials_lock = threading.RLock()
        self.together: dict[tuple[str, str], float] = {}      # since when two are here with one password
        self.now = time.time
        self.sim = None
        poll = None
        if cfg.demo:
            from . import demo
            demo.seed(cfg.sites)
            self.sim = demo.Devices(cfg.sites)
            poll = demo.Live()
            poll.sim = self.sim
        self.stores: dict[str, Store] = {}
        self._names: set[str] = set()                 # the sites, when somebody last asked
        self.data = cfg.data or access.folder(cfg.sites)
        accounts = self.data / "accounts.db"
        self.accounts = access.Accounts(None if cfg.demo and not accounts.exists() else accounts)
        self.company = oidc.Company(oidc.read(cfg.oidc)) if cfg.oidc else None
        self.accounts.by_company = bool(self.company)
        self.origin.book = self.accounts
        self.monitor = Monitor(self.site_names,
                               lambda n: moves.overlay(load_site(self.site_dir(n), cfg.vault_password_file), self.store(n)),
                               self.busy_devices, cfg.ssh, cfg.monitor_interval, poll, self.store,
                               daily=self.daily, onward=self.pass_on, settle=self.after_poll, moved=self.moved)
        self.supervisor = visit.Supervisor()
        self.signatures = signatures.Signatures(None if cfg.demo else self.data)
        self.monitor.refused = self.signatures.said
        self.lists = self.monitor.lists = lists.Lists(None if cfg.demo else self.data)
        self.apps = self.monitor.apps = apps.Apps(None if cfg.demo else self.data)
        self.names = self.monitor.names = names.Names(None if cfg.demo else self.data)
        self.apart = apart.Neighbours()
        self.apart_lock, self.apart_busy = threading.Lock(), set[str]()
        self.rollouts = rollouts.Rollouts(self)
        self.second: second.First | None = None      # there is another controller, and this is the first
        self.closed: str | None = None                # why nothing may be changed here any more
        if cfg.demo:
            self.apps.kept.given[apps.APPS] = demo.apps()
            for n in self.site_names():
                self.monitor.history[n] = demo.history()
                demo.remember(self.store(n), load_site(self.site_dir(n)))

    def store(self, name: str) -> Store:
        with self._stores_lock:
            if name not in self.stores:
                self.stores[name] = Store(None if self.cfg.demo else self.data / f"{name}.db")
            return self.stores[name]

    def _no_demo(self, what: str) -> None:
        if self.cfg.demo:
            raise ValueError(f"{what} needs a real device; this is the demo")

    def busy_devices(self, site: str) -> set[str]:
        with self._jobs_lock:
            job = self._busy.get(site)
            return set(job.devices) if job else set()

    def moved(self, name: str, site: Site, seen: dict, snaps: dict[str, dict], now: float) -> list[dict]:
        with self.credentials_lock:
            return moves.take(self, name, site, seen, snaps, now)

    def after_poll(self, name: str, site: Site, seen: dict, snaps: dict[str, dict], now: float) -> None:
        if any(x.minutes for x in site.limits):
            allowance.settle(self, name, site, snaps, now)
        if any(credentials.needs(site, d.name) for d in site.devices):
            credentials.settle(self, name, site, seen, snaps, now)
        if any(n.welcome for n in site.networks):
            vouchers.settle(self, name, site, snaps, now)
        signatures.settle(self, name, site, snaps, now)
        names.settle(self, site, now)
        lists.settle(self, name, site, snaps, now)
        apps.settle(self, name, site, snaps, now)
        if (counted := (snaps.get(site.gateway.name) or {}).get("rules")) is not None:
            unused.settle(site, self.store(name), counted, now)
        signed_in.settle(self, site, seen, snaps)
        apart.settle(self, name, site, seen, snaps, now)
        doors.settle(self, name, site, seen, now)

    # --- sites ---------------------------------------------------------------

    def running(self, name: str) -> Site:
        """The site as it is right now: with another router, if one has taken over."""
        site = load_site(self.site_dir(name), self.cfg.vault_password_file)
        return moves.overlay(site.stood_in(keep=True) if site.spare and self.store(name).note("standing") == site.spare.name else site, self.store(name))

    def site_dir(self, name: str) -> Path:
        d = self.cfg.sites / name
        if "/" in name or name.startswith("."):
            raise KeyError(f"no site {name!r}")
        if not (d / "site.yml").is_file():
            try:
                whole(d / "site.yml")                    # git may be writing it right now
            except OSError:
                raise KeyError(f"no site {name!r}") from None
        return d

    def site_names(self) -> list[str]:
        """One whose file git is writing right now is still there."""
        there = {p.parent.name for p in self.cfg.sites.glob("*/site.yml")}
        for name in self._names - there:
            try:
                self.site_dir(name)
                there.add(name)
            except KeyError:
                pass
        self._names = there
        return sorted(there)

    def doc(self, name: str) -> Any:
        return _rt().load(whole(self.site_dir(name) / "site.yml"))

    def edit(self, name: str, change: Callable[[Any], Any], message: str | Callable[[Any], str],
             user: str, seen: str | None = None) -> Any:
        """`seen` is the commit that whoever changes it had in front of them.
        What others changed since then stays."""
        d = self.site_dir(name)
        result = []
        with self._edit:
            self._ready(d)
            make = lambda doc: result.append(change(doc))   # noqa: E731
            old = state.doc_at(d, seen) if seen and seen != state.head(d) else None
            if old is not None:
                mine = state.doc_at(d, seen)
                make(mine)
                make = lambda doc: join.onto(doc, old, mine)   # noqa: E731
            edit_site(d, self._allowed(user, name, make), self.cfg.vault_password_file)
            text = message(result[0]) if callable(message) else message
            commit = self._commit(d, ["site.yml"], text, user)
            if commit:
                commit = self._publish(d)
        return {"result": result[0], "commit": commit}

    def secrets(self, name: str, change: Callable[[dict], None], message: str, user: str, seen: str | None = None) -> dict:
        d, pw = self.site_dir(name), self.cfg.vault_password_file
        with self._edit:
            self._ready(d)
            if seen and seen != state.head(d) and state.file_at(d, seen, "site.yml") is not None:
                old, simple = state.secrets_at(d, seen, pw), change
                mine = dict(old)
                simple(mine)

                def change(now: dict) -> None:
                    new = join.secrets(old, mine, dict(now))
                    now.clear()
                    now.update(new)
            write_secrets(d, change, self.cfg.vault_password_file)
            commit = self._commit(d, ["secrets.yml"], message, user)
            return {"commit": self._publish(d) if commit else None}

    def _allowed(self, user: str, name: str, change: Callable[[Any], Any]) -> Callable[[Any], None]:
        """`change`, and then a look at whether `user` may do what it did."""
        def checked(doc: Any) -> None:
            old = sitedoc.to_json(doc)
            change(doc)
            access.check(user, name, state.changes(old, doc, {}, {}))
        return checked

    # --- the copy on a git server (origin.py) ---

    def _git(self, d: Path, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "-C", str(d), *args], capture_output=True, text=True)

    def _valid(self, folder: Path) -> None:
        for p in folder.rglob("site.yml"):
            load_site(p.parent, self.cfg.vault_password_file)

    def _on_their_way(self) -> list[str]:
        """Commits that are going to devices right now."""
        left = [self.store(n).note(APPLYING) for n in self.site_names()]
        return [c for c in (json.loads(x)["commit"] for x in left if x) if c]

    def _ready(self, d: Path) -> None:
        if self.cfg.git_push:
            self.origin.ready(d)

    def _publish(self, d: Path) -> str | None:
        """The commit just made goes to the git server while whoever made it
        goes on. Returns its id."""
        self._hand_over(d)
        return self._git(d, "rev-parse", "HEAD").stdout.strip()

    def _hand_over(self, d: Path) -> None:
        if not self.cfg.git_push:
            return
        with self._hand_lock:
            self._to_hand = True
            if self._handing is None:
                self._handing = threading.Thread(target=self._hand, args=(d,), daemon=True)
                self._handing.start()

    def _hand(self, d: Path) -> None:
        while True:
            with self._hand_lock:
                if not self._to_hand:
                    self._handing = None
                    return
                self._to_hand = False
            try:
                self.origin.give(d)
            except Exception as e:  # noqa: BLE001 - tried again with the next look
                print(f"git server: {e}", file=sys.stderr)

    def handed(self, seconds: float = 30) -> None:
        """Waits until what was changed has been offered to the git server."""
        t = self._handing
        if t:
            t.join(seconds)

    def mark_applied(self, d: Path, devices: list[str], commit: str) -> None:
        with self._edit:
            mine = self._put_there(d) | dict.fromkeys(devices, commit)
            state.record(d, devices, commit)
            self.store(d.name).note(THERE, json.dumps(mine))
        self._hand_over(d)

    def _put_there(self, d: Path) -> dict[str, str]:
        """device → the commit this controller put onto it. The git server has its
        own word for that, and whoever may push there can change it."""
        store = self.store(d.name)
        if (had := store.note(THERE)) is None:             # from before this was written down
            store.note(THERE, json.dumps(had := state.runs(d)))
            return had
        return json.loads(had)

    def _sure(self, d: Path) -> dict[str, str] | None:
        return self._put_there(d) if self.cfg.git_push and state.in_repo(d) else None

    def waits(self, name: str, d: Path, devices: list[str]) -> dict:
        """What the next apply changes, for whoever has to say yes to it."""
        return state.pending(d, devices, self.cfg.vault_password_file, self._sure(d))

    def copy(self, name: str) -> dict:
        """How the copy on the git server is doing."""
        return self.origin.view(self.site_dir(name)) if self.cfg.git_push else {"state": "off"}

    def choose(self, name: str, side: str, theirs: str) -> dict:
        self.origin.choose(self.site_dir(name), side, theirs)
        return self.copy(name)

    def _look_there(self) -> None:
        """What is new on the git server, every few minutes; what had to wait
        for it follows a minute after it is back."""
        looked = -LOOK - 1.0
        while True:
            for name in self.site_names()[:1]:           # all sites are in one repository
                try:
                    d = self.site_dir(name)
                    if self.origin.waits(d) or time.monotonic() - looked > LOOK:
                        looked = time.monotonic()
                        self.origin.take(d)
                        self.origin.give(d)
                except Exception as e:  # noqa: BLE001 - tried again in a minute
                    print(f"git server: {e}", file=sys.stderr)
            if self._stop.wait(PAUSE):
                return

    def begin(self) -> None:
        if self.second:
            self.second.begin()
        self.monitor.start()
        self.resume_applies()
        self.rollouts.begin()
        threading.Thread(target=self.across.warm, args=(self._stop,), daemon=True).start()
        if self.cfg.git_push:
            threading.Thread(target=self._look_there, daemon=True).start()

    def end(self) -> None:
        self._stop.set()
        self.monitor.stop()
        self.handed(10)

    def discard(self, name: str, user: str, objects: list[dict] | None) -> dict:
        """Put objects (or everything) back the way the devices have them."""
        d = self.site_dir(name)
        with self._edit:
            self._ready(d)
            site = load_site(d, self.cfg.vault_password_file)
            there = self._sure(d) if agree.rule(self, name) else None
            b = state.base(d, [x.name for x in site.devices], there)
            if b is None:
                raise ValueError("nothing has been applied yet, so there is nothing to go back to")
            old_doc = state.doc_at(d, b)
            files = ["site.yml"]
            pw = self.cfg.vault_password_file
            if objects is None or any("secret" in o for o in objects):
                access.check(user, name, [c for c in state.pending(d, [x.name for x in site.devices], pw, there)["changes"]
                                          if objects is None or "secret" in c], "This takes back")
            if objects is None:
                put_whole(d / "site.yml", state.file_at(d, b, "site.yml"))
                old_secrets = state.file_at(d, b, "secrets.yml")
                if old_secrets is not None:
                    put_whole(d / "secrets.yml", old_secrets)
                    files.append("secrets.yml")
                load_site(d, self.cfg.vault_password_file)
                what = "all changes"
            else:
                secrets = [o["secret"] for o in objects if "secret" in o]
                if secrets:
                    old_values = state.secrets_at(d, b, self.cfg.vault_password_file)

                    def restore(s: dict) -> None:
                        for n in secrets:
                            if n in old_values:
                                s[n] = old_values[n]
                            else:
                                s.pop(n, None)
                    write_secrets(d, restore, self.cfg.vault_password_file)
                    files.append("secrets.yml")
                edit_site(d, self._allowed(user, name, lambda doc: sitedoc.restore(
                    doc, old_doc, [o for o in objects if "secret" not in o])),
                          self.cfg.vault_password_file)
                what = ", ".join(_describe(o) for o in objects)
            commit = self._commit(d, files, f"Discard {what}", user)
            return {"commit": self._publish(d) if commit else None}

    def put_back(self, name: str, files: dict[str, bytes | None], message: str, user: str,
                 secrets: dict | None = None, seen: str | None = None) -> dict:
        """An earlier state as the newest change. Nothing is lost: what is
        there now stays in the history. `secrets` instead of a secrets.yml
        are written the way this site keeps its own. `seen`: the commit all of
        this was made from; nothing newer may be there by now."""
        d = self.site_dir(name)
        with self._edit:
            self._ready(d)
            if seen and seen != state.head(d):
                raise BlockingIOError("Somebody changed this site in the meantime. Try again.")
            old = {n: (d / n).read_bytes() if (d / n).exists() else None for n in ("site.yml", "secrets.yml")}
            try:
                for n, raw in files.items():
                    if raw is not None:
                        put_whole(d / n, raw)
                if secrets is not None:
                    write_secrets(d, lambda s: (s.clear(), s.update(secrets)), self.cfg.vault_password_file)
                load_site(d, self.cfg.vault_password_file)
            except Exception:
                for n, raw in old.items():
                    if raw is not None:
                        put_whole(d / n, raw)
                raise
            commit = self._commit(d, [n for n in old if (d / n).exists()], message, user)
            return {"commit": self._publish(d) if commit else None}

    def synced(self, name: str) -> Path:
        """The site with what is new on the git server: what goes to devices."""
        d = self.site_dir(name)
        if self.cfg.git_push:
            self.origin.take(d)
        return d

    def _commit(self, d: Path, files: list[str], message: str, user: str) -> str | None:
        git = lambda *a: self._git(d, *a)   # noqa: E731
        if git("rev-parse", "--is-inside-work-tree").returncode != 0:
            return None
        git("add", "--", *files)
        if git("diff", "--cached", "--quiet", "--", *files).returncode == 0:
            return None
        ident = [] if git("config", "user.email").stdout.strip() else \
            ["-c", "user.name=LibreControlCenter", "-c", "user.email=lcc@localhost"]
        author = f"{user} <{user.replace(' ', '.')}@lcc>"
        r = subprocess.run(["git", "-C", str(d), *ident, "commit", "-q", "--author", author,
                            "-m", message, "--", *files], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError("git commit failed: " + r.stderr.strip())
        new = git("rev-parse", "HEAD").stdout.strip()
        self.accounts.made({new: user})
        return new

    def history(self, name: str, limit: int) -> list[dict]:
        d = self.site_dir(name)
        r = subprocess.run(["git", "-C", str(d), "log", f"-n{limit}",
                            "--format=%H%x1f%an%x1f%aI%x1f%s", "--", "."],
                           capture_output=True, text=True)
        out, when = [], state.applies(d)
        for line in r.stdout.splitlines():
            sha, author, date, subject = line.split("\x1f", 3)
            out.append({"commit": sha, "author": author, "date": date, "subject": subject, "applied": when.get(sha)})
        return out

    # --- jobs ----------------------------------------------------------------

    def start(self, site: str, kind: str, user: str, devices: list[str],
              work: Callable[[Job], Any]) -> Job:
        self.site_dir(site)
        with self._jobs_lock:
            if self.closed:
                raise BlockingIOError(self.closed)
            if site in self._busy:
                raise BlockingIOError(f"{site}: job {self._busy[site].id} is still running")
            job = Job(uuid.uuid4().hex[:12], site, kind, user, devices)
            self._busy[site] = job
            self.jobs[job.id] = job
        if kind in ("apply", "firmware", "bootstrap"):          # these may restart a device
            for n in devices:
                self.store(site).note(f"meant:{n}", str(int(time.time())))
            for old in sorted(self.jobs.values(), key=lambda j: j.started)[:-100]:
                if old.state != "running":
                    del self.jobs[old.id]

        def run() -> None:
            try:
                job.result = work(job)
                job.state = "ok" if job.error is None else "failed"
            except Exception as e:     # noqa: BLE001 - a job reports, never raises
                job.error = f"{type(e).__name__}: {e}"
                job.log += "\n" + traceback.format_exc()
                job.state = "failed"
            finally:
                job.finished = time.time()
                with self._jobs_lock:
                    self._busy.pop(site, None)
        threading.Thread(target=run, daemon=True).start()
        return job

    def _devices(self, site, devices: list[str] | None) -> list[str]:
        names = devices or [d.name for d in site.devices]
        for n in names:
            site.device(n)
        return names

    def facts_of(self, site: Site, d: Path, device: str) -> dict | None:
        """What a device said about itself. A controller that has not talked to
        it yet, because the first apply came from somewhere else, asks now."""
        got = load_facts(d).get(device)
        if got is not None or self.sim:
            return got
        with self._facts_lock:                                 # two pages at once ask it once
            got = load_facts(d).get(device)
            if got is None:
                r = gather_facts(site, [device], d / "facts", self.cfg.ssh)
                got = load_facts(d).get(device) if r.ok else None
        if got is None:
            raise RuntimeError(f"{device} does not answer, so its settings cannot be read")
        return got

    def push_job(self, name: str, user: str, devices: list[str] | None, check: bool, alone: str | None = None) -> Job:
        """`alone`: why nobody else looked at it first, where somebody should (agree.py)."""
        told: list[str] = []
        job = self._push(name, user, devices, check, alone, told)
        for text in told:
            site = load_site(self.site_dir(name), self.cfg.vault_password_file)
            self.monitor.watch.tell(site, [self.store(name).event("agree", text, "bad", user=user)])
        return job

    def _push(self, name: str, user: str, devices: list[str] | None, check: bool, alone: str | None, told: list[str]) -> Job:
        d = self.synced(name)
        with self._edit:                                       # one and the same state, whatever comes in meanwhile
            site = load_site(d, self.cfg.vault_password_file)
            commit = state.head(d) if state.in_repo(d) else None
            if not check and (text := agree.gate(self, name, d, site, user, " ".join((alone or "").split()))):
                told.append(text)
            names = self._devices(site, devices)
            if not check and isinstance(user, access.Person) and not user.may(name, "everything"):
                # Everything that waits goes along, whoever changed it.
                waits = self.waits(name, d, [x.name for x in site.devices])
                if waits["never_applied"]:
                    raise PermissionError("The first time, somebody has to apply who may do everything on this site.")
                access.check(user, name, waits["changes"], "What waits to be applied also changes")

        if self.sim:
            def simulated(job: Job) -> dict:
                out = self.sim.push(name, site, names, check)
                job.log += "demo: simulated devices, nothing was sent\n"
                if not check and commit:
                    self.mark_applied(d, names, commit)
                if not check:
                    self.noted(name, site, out, None, user)
                    credentials.applied(self, name, site, names)
                    learn.settled(site, self.store(name), names)
                return out
            return self.start(name, "plan" if check else "apply", user, names, simulated)

        def work(job: Job) -> dict:
            ask = asking(site, d / "facts", self.cfg.ssh, lambda t: setattr(job, "log", job.log + t))

            def tell(device: str, stage: str, text: str) -> None:
                job.step = {"device": device, "name": stage, "text": text}
            if check:
                return self._pushed(job, d, site, push(site, names, ask, self.cfg.ssh, check=True, tell=tell), None, user, check=True)
            ident, store, group = new_ident(), self.store(name), mesh.together(site, d, names, self.cfg.vault_password_file)
            store.note(APPLYING, json.dumps({"ident": ident, "names": names, "commit": commit, "user": user, "together": group}))
            try:
                return self._pushed(job, d, site, push(site, names, ask, self.cfg.ssh, check=False, tell=tell, ident=ident, together=group), commit, user)
            finally:
                store.note(APPLYING, "")
        return self.start(name, "plan" if check else "apply", user, names, work)

    def _pushed(self, job: Job, d: Path, site: Site, r: Result, commit: str | None, user: str, check: bool = False) -> dict:
        """What came of it: into the job, and into what the site remembers."""
        job.log += r.log
        if not r.ok:
            job.error = "; ".join(f"{n}: {e}" for n, e in r.errors.items())
        done = [n for n in job.devices if n not in r.errors]
        if not check:
            gw = site.gateway.name
            ran = state.runs(d).get(gw) if commit and gw in done else None
            was = state.doc_at(d, ran) if ran else None                # before it is marked
            if commit and done:
                self.mark_applied(d, done, commit)
            self.noted(job.site, site, r.plans, job.error, user)
            if was:
                job.log += people.fetch_again(self, job.site, was, site)
            drift.forget(self, job.site, list(r.errors))
            drift.settle(self, job.site, site, done)
            if done:
                learn.settled(site, self.store(job.site), done)
                for dev, what in credentials.applied(self, job.site, site, done).items():
                    job.log += f"logins, {dev}: {what}\n"      # the next poll tries again
        return {n: (r.plans.get(n, {"write": None, "reload": None})
                    | {"changed": r.changed.get(n), "ok": n not in r.errors}) for n in job.devices}

    def resume_applies(self) -> list[Job]:
        """The applies that were under way when the controller was stopped. The
        devices went on without it, so it asks them, and says how it ended."""
        out = []
        for name in self.site_names():
            left = None if self.sim else self.store(name).note(APPLYING)
            if left:
                out.append(self._resume(name, json.loads(left)))
        return out

    def _resume(self, name: str, was: dict) -> Job:
        def work(job: Job) -> dict:
            d = self.site_dir(name)
            site = load_site(d, self.cfg.vault_password_file)
            job.devices = [n for n in was["names"] if n in {x.name for x in site.devices}]
            job.log += "The controller was stopped in the middle of this one.\n"
            job.resumed = True

            def tell(device: str, stage: str, text: str) -> None:
                job.step = {"device": device, "name": stage, "text": text}
            try:
                return self._pushed(job, d, site, resume(site, job.devices, self.cfg.ssh, was["ident"], tell, was.get("together") or []), was["commit"], was["user"])
            finally:
                self.store(name).note(APPLYING, "")
        return self.start(name, "apply", was["user"], was["names"], work)

    def noted(self, name: str, site, plans: dict, error: str | None, user: str) -> None:
        """An apply is something that happened, too."""
        wrote = [n for n, p in plans.items() if p.get("write")]
        if not wrote and not error:
            return
        text = f"The changes did not go through. {error}" if error else f"Changes are on {', '.join(wrote)}"
        self.monitor.watch.tell(site, [self.store(name).event("applied", text, "bad" if error else "good", user=user)])

    def tell_all(self, kind: str, text: str, level: str) -> None:
        """About the controller itself: every site that wants to know."""
        def work() -> None:
            for name in self.site_names():
                try:
                    site = load_site(self.site_dir(name), self.cfg.vault_password_file)
                    self.monitor.watch.tell(site, [self.store(name).event(kind, text, level)])
                except Exception as e:  # noqa: BLE001 - the others hear of it all the same
                    print(f"{name}: {e}", file=sys.stderr)
        threading.Thread(target=work, daemon=True).start()

    def firmware_job(self, name: str, user: str, devices: list[str] | None, version: str | None) -> Job:
        """Access points first, the gateway last: each carries the ones before it."""
        d = self.synced(name)
        site = load_site(d, self.cfg.vault_password_file)
        names = sorted(self._devices(site, devices), key=lambda n: ("ap", "switch", "gateway").index(site.device(n).role))

        def work(job: Job) -> dict:
            out = {}
            drift.forget(self, name, names)
            for n in names:
                def step(what: str, text: str) -> None:
                    job.step = {"device": n, "name": what, "text": text}         # noqa: B023
                if self.sim:
                    out[n] = self.sim.upgrade(name, n, step)
                else:
                    out[n] = firmware.upgrade(site, n, version, self.cfg.ssh, self.data / "backups" / name, step,
                                              lambda t: setattr(job, "log", job.log + t),
                                              look=lambda: look(site, n, load_facts(d).get(n), self.cfg.ssh))      # noqa: B023
                if out[n]["changed"]:
                    self.store(name).note(f"firmware:{n}", json.dumps({"now": out[n]["to"], "new": None, "packages": 0, "ok": True,
                                                                       "downgrade": False, "problem": None, "asked": int(time.time())}))
                    self.store(name).event("firmware", f"{n} runs {out[n]['to']} now", "good", n)
                if not self.sim:
                    r = gather_facts(site, [n], d / "facts", self.cfg.ssh)
                    job.log += r.log
                if out[n].get("problem"):
                    raise RuntimeError(out[n]["problem"])
            return out
        return self.start(name, "firmware", user, names, work)

    def firmware_news(self, name: str, ask: bool = False) -> dict:
        """What is new for each device; asked now, or as last heard."""
        site, out, store = load_site(self.site_dir(name), self.cfg.vault_password_file), {}, self.store(name)
        for x in site.devices:
            if ask:
                if self.sim:
                    got = self.sim.firmware(name, x.name)
                else:
                    cmd, seconds = actions.command(site, x.name, "firmware", {})
                    rc, text = firmware.ssh(site, x.name, self.cfg.ssh, cmd, seconds)
                    got = firmware.parse(text) if "Version-from" in text else {"problem": (text.strip().splitlines() or ["no answer"])[-1]}
                store.note(f"firmware:{x.name}", json.dumps(got | {"asked": int(time.time())}))
            out[x.name] = json.loads(store.note(f"firmware:{x.name}") or "null")
        return out

    def pass_on(self, name: str, site: Site) -> None:
        """Our own record to the site's log server, beside the poll: it may not answer."""
        def work() -> None:
            self.backed_up(name, site)
            try:
                rogue.look(self, name, site)
            except Exception as e:  # noqa: BLE001 - asked again in an hour
                print(f"{name}: nobody was asked for addresses: {e}", file=sys.stderr)
            try:
                self.onward.pass_on(name, site, self.store(name), self.accounts)
            except OSError as e:
                print(f"{name}: the log server was not reached: {e}", file=sys.stderr)
        if not self.sim:
            threading.Thread(target=work, daemon=True).start()

    def backed_up(self, name: str, site: Site) -> None:
        """Told once when `lcc backup` stopped, and once when it goes on."""
        late, store = backup.late(self.data), self.store(name)
        if self.second and bool(why := self.second.late()) != bool(store.note("second late")):
            store.note("second late", "yes" if why else "")
            self.monitor.watch.tell(site, [store.event("backup", why or "The second controller could take over again", "bad" if why else "good")])
        if bool(late) == bool(store.note("backup late")):
            return
        store.note("backup late", "yes" if late else "")
        self.monitor.watch.tell(site, [store.event("backup", f"The controller was last backed up {time.strftime('%Y-%m-%d %H:%M', time.localtime(late['at']))}", "bad")
                                       if late else store.event("backup", "The controller is backed up again", "good")])

    def daily(self, name: str) -> None:
        """Once a day: did somebody change a device past us, who else uses our
        names, and is there new firmware? Told once per version."""
        site, store = load_site(self.site_dir(name), self.cfg.vault_password_file), self.store(name)
        for dev in site.devices:
            if not self.busy_devices(name):
                try:
                    drift.look(self, name, site, dev.name)
                except Exception as e:  # noqa: BLE001 - one that is off is looked at tomorrow
                    print(f"{name}: {dev.name} was not compared: {e}", file=sys.stderr)
        if site.alerts.listen and site.wifi and not self.busy_devices(name):
            for dev in site.devices:
                try:
                    air.hear(self, name, site, dev.name, air.listen(self, site, dev.name))
                except Exception as e:  # noqa: BLE001 - one that is off tonight is heard tomorrow
                    print(f"{name}: {dev.name} could not listen: {e}", file=sys.stderr)
        if "firmware" not in site.alerts.kinds:
            return
        for dev, got in self.firmware_news(name, ask=True).items():
            new = (got or {}).get("new")
            if new and not got.get("downgrade") and store.note(f"told:{dev}") != new:
                store.note(f"told:{dev}", new)
                self.monitor.watch.tell(site, [store.event("firmware", f"OpenWrt {new} is there for {dev}", who=dev, version=new)])

    def facts_job(self, name: str, user: str, devices: list[str] | None) -> Job:
        d = self.synced(name)
        site = load_site(d, self.cfg.vault_password_file)
        names = self._devices(site, devices)
        self._no_demo("reading a device")

        def work(job: Job) -> None:
            r = gather_facts(site, names, d / "facts", self.cfg.ssh)
            job.log += r.log
            if not r.ok:
                job.error = "; ".join(f"{n} does not answer: {e}" for n, e in r.errors.items())
        return self.start(name, "facts", user, names, work)

    def adopt_job(self, name: str, user: str, req: dict) -> Job:
        Connect.model_validate({k: req[k] for k in ("host", "port") if k in req} | ({} if "host" in req else {"host": "192.168.1.1"}))
        d = self.synced(name)
        site = load_site(d, self.cfg.vault_password_file)
        dev = req["device"]
        self._no_demo("adopting a device")
        if any(x.name == dev for x in site.devices):
            raise ValueError(f"a device {dev!r} is already in the site")

        def work(job: Job) -> dict | None:
            facts, log = read_fresh(dev, req.get("host", "192.168.1.1"), req.get("port", 22))
            job.log += log
            if facts is None:
                job.error = "reading the device failed"
                return None
            connect = req.get("connect")
            entry = adoption.propose(site, facts, dev, req["role"], req.get("address"),
                                     req.get("hostname"), connect)
            out = {"entry": sitedoc.to_json(entry)}
            if req.get("dry_run"):
                return out
            out |= self.edit(name, lambda doc: adoption.add(doc, entry),
                             f"Adopt {req['role']} {dev}", user)
            if req.get("bootstrap", True):
                new = load_site(d, self.cfg.vault_password_file)
                r = bootstrap(new, dev, req.get("host", "192.168.1.1"), req.get("port", 22), self.cfg.ssh)
                job.log += r.log
                if not r.ok:
                    job.error = f"setting up {dev} did not work: {r.errors.get(dev)}. It is in the site already, so set it up again"
            return out
        return self.start(name, "adopt", user, [dev], work)

    def bootstrap_job(self, name: str, user: str, req: dict) -> Job:
        Connect.model_validate({k: req[k] for k in ("host", "port") if k in req} | ({} if "host" in req else {"host": "192.168.1.1"}))
        d = self.synced(name)
        site = load_site(d, self.cfg.vault_password_file)
        dev = req["device"]
        site.device(dev)
        self._no_demo("setting up a device")

        def work(job: Job) -> None:
            nonlocal site
            drift.forget(self, name, [dev])
            at = req.get("host", "192.168.1.1"), req.get("port", 22)
            if site.device(dev).role == "gateway" and not site.device(dev).hardware:
                facts, _ = read_fresh(dev, *at)
                if facts:
                    self.edit(name, lambda doc: adoption.fit(doc, facts, dev, site.management_network), f"Ports of {dev} as it has them", user)
                    site = load_site(d, self.cfg.vault_password_file)
            r = bootstrap(site, dev, *at, self.cfg.ssh)
            job.log += r.log
            if not r.ok:
                job.error = f"setting up {dev} did not work: {r.errors.get(dev)}"
        return self.start(name, "bootstrap", user, [dev], work)


def create_app(cfg: Config) -> FastAPI:
    ctl = Controller(cfg)
    # No /docs or /openapi.json: only /api/ is behind the login.
    @asynccontextmanager
    async def lifespan(_: FastAPI):
        ctl.begin()
        yield
        ctl.end()

    async def allowed(request: Request) -> None:           # a coroutine: it costs no thread
        if request.url.path.startswith("/api/"):
            access.allow(request)

    app = FastAPI(title="LibreControlCenter", version=__version__, docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan, dependencies=[Depends(allowed)])
    app.state.controller = ctl
    app.add_middleware(access.Small)
    app.state.page = _page_version()
    guards = _guards()

    @app.middleware("http")
    async def auth(request: Request, call_next):
        response = await answer(request, call_next)
        for k, v in guards.items():
            response.headers.setdefault(k, v)
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    async def answer(request: Request, call_next):
        if not request.url.path.startswith("/api/"):
            return await call_next(request)          # the UI's files hold no site data
        try:
            user, why = await run_in_threadpool(_user, ctl, request), None
        except PermissionError as e:
            user, why = None, str(e)
        if user is None and access.ROUTES.get(f"{request.method} {request.url.path}") != access.OPEN:
            if why:
                return JSONResponse({"detail": why}, status_code=403)
            return JSONResponse({"detail": "not authorised", "accounts": ctl.accounts.used()}, status_code=401)
        request.state.user = user or access.Person("", {})
        if request.url.path == second.PATH:
            return await call_next(request)          # every few seconds, and nobody did anything
        if ctl.closed and request.method != "GET":
            return JSONResponse({"detail": ctl.closed}, status_code=409)
        try:
            response = await call_next(request)
        except Exception:
            await run_in_threadpool(_note, ctl, request, 500)
            raise
        if request.method != "GET" or response.status_code == 403 or request.url.path.endswith("/about"):       # all about somebody
            await run_in_threadpool(_note, ctl, request, response.status_code)
        response.headers["LCC-Page"] = app.state.page       # a page that is older loads itself again
        return response

    @app.exception_handler(KeyError)
    async def not_found(_: Request, e: KeyError):
        return JSONResponse({"detail": str(e.args[0]) if e.args else "not found"}, status_code=404)

    @app.exception_handler(PermissionError)
    async def refused(_: Request, e: PermissionError):
        if e.errno is not None:                            # a file, not a person
            return JSONResponse({"detail": str(e)}, status_code=500)
        return JSONResponse({"detail": str(e)}, status_code=403)

    @app.exception_handler(ValidationError)
    async def invalid(_: Request, e: ValidationError):
        # Never the input: it is the whole site with its secrets resolved.
        errors = e.errors(include_url=False, include_context=False, include_input=False)
        return JSONResponse({"detail": [{"loc": list(x["loc"]), "msg": x["msg"], "type": x["type"]}
                                        for x in errors]}, status_code=422)

    @app.exception_handler(ValueError)
    async def bad(_: Request, e: ValueError):
        return JSONResponse({"detail": str(e)}, status_code=422)

    @app.exception_handler(BlockingIOError)
    async def busy(_: Request, e: BlockingIOError):
        return JSONResponse({"detail": str(e)}, status_code=409)

    @app.exception_handler(RuntimeError)
    async def failed(_: Request, e: RuntimeError):
        return JSONResponse({"detail": str(e)}, status_code=500)

    def user(request: Request) -> access.Person:
        return request.state.user

    def seen_by(request: Request, site: str, what: Any) -> Any:
        return what if user(request).may(site, "everything") else access.hide(what)

    def seen(request: Request) -> str | None:
        c = request.headers.get("LCC-Seen", "")
        return c if re.fullmatch(r"[0-9a-f]{40,64}", c) else None

    access.add(app, ctl)
    figures.add(app, ctl)
    oidc.add(app, ctl)
    people.add(app, ctl)
    apart.add(app, ctl)
    learn.add(app, ctl)
    apps.add(app, ctl)
    allowance.add(app, ctl)
    credentials.add(app, ctl)
    moves.add(app, ctl)
    vouchers.add(app, ctl)
    attacks.add(app, ctl)
    findings.add(app, ctl)
    month.add(app, ctl)
    doors.add(app, ctl)
    trial.add(app, ctl)
    stolen.add(app, ctl)
    paper.add(app, ctl)
    report.add(app, ctl)
    across.add(app, ctl)
    links.add(app, ctl)
    exits.add(app, ctl)
    rollouts.add(app, ctl)
    start.add(app, ctl)
    agree.add(app, ctl)
    privacy.add(app, ctl)
    second.add(app, ctl)
    inside.add(app, ctl)
    config.add(app, ctl)
    air.add(app, ctl)
    logs.add(app, ctl)
    advice.add(app, ctl)
    remember.add(app, ctl)           # before /{collection}, which takes any name

    # --- reading -------------------------------------------------------------

    @app.get("/api/sites")
    def sites(request: Request) -> list[dict]:
        out = []
        for n in access.sites_of(user(request), ctl.site_names()):
            try:
                s = load_site(ctl.site_dir(n), cfg.vault_password_file)
                out.append({"id": n, "name": s.title or s.name, "devices": [d.name for d in s.devices]})
            except Exception:  # noqa: BLE001 - one that somebody broke by hand is in the list all the same
                doc = ctl.doc(n)
                out.append({"id": n, "name": doc.get("title") or doc.get("name", n), "devices": [d["name"] for d in doc.get("devices", [])]})
        return out

    @app.get("/api/sites/{site}")
    def site(site: str, request: Request, response: Response) -> dict:
        # A page sends this back with what it changes, as `LCC-Seen`.
        d = ctl.site_dir(site)
        if state.in_repo(d) and (head := state.head(d)):
            response.headers["LCC-Commit"] = head
        return seen_by(request, site, state.plain_now(ctl.site_dir(site)))

    @app.get("/api/zones")
    def zones() -> dict[str, str]:
        """The time zones there are, and how OpenWrt writes each."""
        return start.zones()

    @app.get("/api/schema")
    def schema() -> dict:
        from typing import get_args
        from .model import REDIRECT_KEYS, RULE_KEYS, Band, Encryption, Site
        return {"version": __version__, "site": Site.model_json_schema(), "rule_keys": sorted(RULE_KEYS),
                "redirect_keys": sorted(REDIRECT_KEYS), "encryption": list(get_args(Encryption)),
                "bands": list(get_args(Band)),
                "ddns": {x: {"zone": ddns.needs_zone(x), "user": ddns.takes_user(x)} for x in ddns.SERVICES},
                "collections": {k: {"path": list(p), "key": f} for k, (p, f) in sitedoc.COLLECTIONS.items()}}

    @app.get("/api/sites/{site}/pending")
    def pending(site: str, request: Request) -> dict:
        d = ctl.site_dir(site)
        devices = [x["name"] for x in state.plain_now(d).get("devices", [])]
        # Where a second person has to agree, everybody sees what they agree to.
        waits = ctl.waits(site, d, devices) if agree.rule(ctl, site) else state.pending(d, devices, cfg.vault_password_file)
        return seen_by(request, site, waits) | {"agree": agree.look(ctl, site, d, waits, user(request))}

    @app.post("/api/sites/{site}/discard")
    def discard(site: str, request: Request,
                objects: list[dict] | None = Body(None, embed=True)) -> dict:
        return ctl.discard(site, user(request), objects)

    @app.get("/api/sites/{site}/status")
    def status(site: str) -> dict:
        d = ctl.site_dir(site)
        doc = state.plain_now(ctl.site_dir(site))
        devices = [x["name"] for x in doc.get("devices", [])]
        done = state.applied(d, devices) if state.in_repo(d) else {}
        head = state.head(d) if state.in_repo(d) else None
        facts = load_facts(d)
        out = []
        for dev in doc.get("devices", []):
            f = facts.get(dev["name"]) or {}
            board = f.get("board") or {}
            path = d / "facts" / f"{dev['name']}.json"
            out.append({
                "name": dev["name"], "role": dev["role"], "address": dev["address"],
                "model": ((f.get("board_json") or {}).get("model") or {}).get("name") or board.get("model"),
                "firmware": (board.get("release") or {}).get("description"),
                "facts_read": path.stat().st_mtime if path.exists() else None,
                "applied": done.get(dev["name"]),
                "current": bool(done.get(dev["name"])) and (
                    done[dev["name"]]["commit"] == head
                    or state.same_as_now(d, done[dev["name"]]["commit"], cfg.vault_password_file)),
            })
        jobs = sorted((j for j in ctl.jobs.values() if j.site == site), key=lambda j: j.started,
                      reverse=True)
        return {"devices": out, "jobs": [j.view() for j in jobs[:10]], "copy": ctl.copy(site)}

    @app.post("/api/sites/{site}/copy")
    def choose(site: str, side: str = Body(..., embed=True), theirs: str = Body(..., embed=True)) -> dict:
        """Both sides changed and do not fit together: how it goes on."""
        return ctl.choose(site, side, theirs)

    @app.get("/api/sites/{site}/live")
    def live(site: str, now: bool = False) -> dict:
        """`now`: asks the devices first, instead of saying what they said last."""
        if cfg.monitor_interval <= 0:
            return {"enabled": False}
        if now:
            ctl.monitor.look_again(site)
        s = moves.overlay(load_site(ctl.site_dir(site), cfg.vault_password_file), ctl.store(site))
        return {"enabled": True, "credentials": credentials.listed(ctl, site, s), "learned": [x for x in ctl.store(site).learned() if x["how"] != "not"],
                "copy": ctl.copy(site), "allowance": allowance.today(ctl.store(site), s), "isolated": apart.listed(ctl, site, s), "open_findings": findings.waiting(s, ctl.store(site))} | ctl.monitor.live(site, s)

    @app.get("/api/sites/{site}/history")
    def history(site: str, limit: int = 50) -> list[dict]:
        return ctl.history(site, min(limit, 500))

    @app.get("/api/sites/{site}/secrets")
    def secret_names(site: str) -> list[dict]:
        d = ctl.site_dir(site)
        have = load_secrets(d / "secrets.yml", cfg.vault_password_file)
        used = sitedoc.secrets_in(state.plain_now(ctl.site_dir(site)))
        return [{"name": n, "set": n in have, "used": n in used} for n in sorted(set(have) | used)]

    @app.get("/api/sites/{site}/devices/{device}/files")
    def files(site: str, device: str) -> list[dict]:
        d = ctl.site_dir(site)
        s = load_site(d, cfg.vault_password_file)
        s.device(device)
        out = []
        for f in render(s, device, ctl.facts_of(s, d, device)):
            out.append({"dest": f.dest, "mode": f.mode, "reload": f.reload, "secret": f.secret,
                        "content": None if f.secret else f.content})
        return out

    @app.get("/api/sites/{site}/devices/{device}/facts")
    def facts(site: str, device: str) -> dict:
        d = ctl.site_dir(site)
        return load_facts(d).get(device) or {}

    @app.get("/api/sites/{site}/firmware")
    def firmware_known(site: str) -> dict:
        return ctl.firmware_news(site)

    @app.get("/api/sites/{site}/{collection}")
    def collection(site: str, collection: str, request: Request) -> list:
        return seen_by(request, site, sitedoc.items(ctl.doc(site), collection))

    # --- changing ------------------------------------------------------------

    @app.put("/api/sites/{site}/secrets/{name}")
    def put_secret(site: str, name: str, request: Request,
                   value: str = Body(..., embed=True), hashed: bool = Body(False, embed=True)) -> dict:
        """`hashed`: the password of a login on the devices. They need its hash
        only, and that is all that is kept; one that is a hash already stays."""
        if not name.replace("_", "").isalnum():
            raise ValueError("a secret's name is letters, digits and _")
        if hashed and not re.fullmatch(r"\$[0-9a-z]+\$[./0-9A-Za-z=,$+-]{20,}", value):
            if len(value) < 8:
                raise ValueError("a password has at least 8 characters")
            value = stolen.crypt(value)

        def change(s: dict) -> None:
            s[name] = value
        return ctl.secrets(site, change, f"Set secret {name}", user(request), seen(request))

    @app.delete("/api/sites/{site}/secrets/{name}")
    def delete_secret(site: str, name: str, request: Request) -> dict:
        if name in sitedoc.secrets_in(state.plain_now(ctl.site_dir(site))):
            raise ValueError(f"secret {name!r} is still used in site.yml")

        def change(s: dict) -> None:
            if name not in s:
                raise KeyError(f"no secret {name!r}")
            del s[name]
        return ctl.secrets(site, change, f"Remove secret {name}", user(request), seen(request))

    @app.put("/api/sites/{site}/sections/{section}")
    def put_section(site: str, section: str, request: Request, value: Any = Body(...)) -> dict:
        return ctl.edit(site, lambda doc: sitedoc.set_section(doc, section, value),
                        f"Change {section}", user(request), seen(request))

    @app.post("/api/sites/{site}/changes")
    def changes(site: str, request: Request, ops: list[dict] = Body(...),
                message: str = Body("Change the site", max_length=200)) -> dict:
        """Several changes in one commit, valid together or not made at all."""
        try:
            r = ctl.edit(site, lambda doc: sitedoc.apply(doc, ops), " ".join(message.split()),
                         user(request), seen(request))
        except KeyError as e:
            if e.args and e.args[0] in ("collection", "key", "value", "to", "section"):
                raise ValueError(f"a change is missing {e.args[0]!r}") from None
            raise
        for o in ops:                      # what was learned of it goes with it
            if o.get("op") == "rename" and o.get("collection") == "clients":
                ctl.store(site).renamed(o["key"], o["to"])
        return {"commit": r["commit"]}

    @app.put("/api/sites/{site}/{collection}/{key}")
    def put_item(site: str, collection: str, key: str, request: Request,
                 value: dict = Body(...), before: str | None = None) -> dict:
        what = f"{_singular(collection)} {key}"
        r = ctl.edit(site, lambda doc: sitedoc.put(doc, collection, key, value, before),
                     lambda created: f"Add {what}" if created else f"Change {what}", user(request), seen(request))
        return {"created": r["result"], "commit": r["commit"]}

    @app.post("/api/sites/{site}/{collection}/{key}/move")
    def move_item(site: str, collection: str, key: str, request: Request,
                  before: str | None = Body(None, embed=True)) -> dict:
        where = f"before {before}" if before else "to the end"
        r = ctl.edit(site, lambda doc: sitedoc.move(doc, collection, key, before),
                     f"Move {_singular(collection)} {key} {where}", user(request), seen(request))
        return {"commit": r["commit"]}

    @app.delete("/api/sites/{site}/{collection}/{key}")
    def delete_item(site: str, collection: str, key: str, request: Request) -> dict:
        r = ctl.edit(site, lambda doc: sitedoc.delete(doc, collection, key),
                     f"Remove {_singular(collection)} {key}", user(request), seen(request))
        return {"commit": r["commit"]}

    # --- VPN -----------------------------------------------------------------

    @app.post("/api/sites/{site}/vpn")
    def vpn_on(site: str, request: Request, endpoint: str = Body(..., embed=True),
               address: str | None = Body(None, embed=True), port: int = Body(51820, embed=True)) -> dict:
        """Sets WireGuard up with a fresh key: reaches the networks the
        management network reaches, and the internet."""
        doc = state.plain_now(ctl.site_dir(site))
        if doc.get("vpn"):
            raise ValueError("this site already has a VPN")
        s = load_site(ctl.site_dir(site), cfg.vault_password_file)
        name = next(n for n in ("vpn", "wg", "vpn2") if n not in {x.name for x in s.networks})
        value = {"name": name, "address": address or wireguard_address(s), "port": port,
                 "private_key": {"$secret": "vpn_private_key"}, "endpoint": endpoint.strip(), "peers": []}
        fw = doc.get("firewall") or {}
        to = ["wan", *(n.name for n in s.networks)]
        fw["forwardings"] = [*(fw.get("forwardings") or []), *({"src": name, "dest": z} for z in to)]
        ops = [{"op": "section", "section": "vpn", "value": value},
               {"op": "section", "section": "firewall", "value": fw}]
        from . import wireguard
        ctl.secrets(site, lambda x: x.__setitem__("vpn_private_key", wireguard.keypair()[0]),
                    "Set secret vpn_private_key", user(request))
        return {"commit": ctl.edit(site, lambda d: sitedoc.apply(d, ops), "Set up the VPN",
                                   user(request))["commit"]}

    @app.post("/api/sites/{site}/vpn/peers")
    def vpn_peer(site: str, request: Request, name: str = Body(..., embed=True),
                 everything: bool = Body(True, embed=True)) -> dict:
        """Adds a peer and answers with its configuration, the only time its
        private key is seen."""
        from . import wireguard
        s = load_site(ctl.site_dir(site), cfg.vault_password_file)
        if s.vpn is None:
            raise ValueError("this site has no VPN yet")
        name = " ".join(name.split())
        slug = "".join(ch if ch.isalnum() and ch.isascii() else "_" for ch in name.lower()).strip("_")
        if not slug or any(p.name == name for p in s.vpn.peers):
            raise ValueError("needs a name no other peer has")
        used = {p.host for p in s.vpn.peers} | {int(s.vpn.address.ip) - int(s.vpn.address.network.network_address)}
        host = next((h for h in range(2, s.vpn.address.network.num_addresses - 1) if h not in used), None)
        if host is None:
            raise ValueError("the VPN has no address left")
        private, public = wireguard.keypair()
        # Another one may have had this name, or one that looks the same here.
        psk, secret, taken = wireguard.preshared(), f"vpn_peer_{slug}", load_secrets(ctl.site_dir(site) / "secrets.yml", cfg.vault_password_file)
        secret = next(k for k in (secret, *(f"{secret}_{i}" for i in range(2, len(taken) + 3))) if k not in taken)
        ctl.secrets(site, lambda x: x.__setitem__(secret, psk), f"Set secret {secret}", user(request))

        def add(doc) -> None:
            v = sitedoc.to_json(doc["vpn"])
            v["peers"] = [*(v.get("peers") or []), {"name": name, "host": host, "public_key": public,
                                                    "preshared_key": {"$secret": secret}}]
            sitedoc.set_section(doc, "vpn", v)
        ctl.edit(site, add, f"Add VPN peer {name}", user(request))
        s = load_site(ctl.site_dir(site), cfg.vault_password_file)
        text = wireguard.peer_config(s, next(p for p in s.vpn.peers if p.name == name), private, everything)
        return {"config": text, "qr": _qr(text)}

    # --- devices -------------------------------------------------------------

    @app.get("/api/actions")
    def action_list() -> list[dict]:
        return [{"name": k, "what": v[0], "gateway": v[2]} for k, v in actions.ACTIONS.items()]

    @app.post("/api/sites/{site}/devices/{device}/do/{action}")
    def do(site: str, device: str, action: str, args: dict = Body(default={})) -> dict:
        s = load_site(ctl.site_dir(site), cfg.vault_password_file)
        if device not in {d.name for d in s.devices}:
            raise KeyError(f"no device {device!r}")
        if action == "wake":
            macs = next((c.all_macs for c in s.clients if c.name == args.get("client")), [])
            seen = ctl.store(site).known()
            args = args | {"seen_in": [seen[m]["network"] for m in macs if m in seen]}
        if ctl.sim:
            cmd, _ = actions.command(s, device, action, args)
            return {"output": f"(demo: nothing was sent)\n{device} would run:\n{cmd}"}
        if action == "reboot":
            ctl.store(site).note(f"meant:{device}", str(int(time.time())))
        return {"output": actions.run(s, device, action, args, cfg.ssh)}

    @app.post("/api/sites/{site}/devices/{device}/trust")
    def trust(site: str, device: str) -> dict:
        """It was replaced: whoever answers there now is it from here on."""
        s = load_site(ctl.site_dir(site), cfg.vault_password_file)
        if device not in {d.name for d in s.devices}:
            raise KeyError(f"no device {device!r}")
        ctl._no_demo("Accepting a new key")
        forget_key(s, device, cfg.ssh)
        ctl.monitor.look_again(site)
        return {}

    @app.post("/api/sites/{site}/plan", status_code=202)
    def plan(site: str, request: Request,
             devices: list[str] | None = Body(None, embed=True)) -> dict:
        return ctl.push_job(site, user(request), devices, check=True).view()

    @app.post("/api/sites/{site}/apply", status_code=202)
    def apply(site: str, request: Request,
              devices: list[str] | None = Body(None), alone: str | None = Body(None, max_length=500)) -> dict:
        return ctl.push_job(site, user(request), devices, check=False, alone=alone).view()

    @app.post("/api/sites/{site}/firmware/ask")
    def firmware_ask(site: str) -> dict:
        return ctl.firmware_news(site, ask=True)

    @app.post("/api/sites/{site}/firmware", status_code=202)
    def firmware_install(site: str, request: Request, devices: list[str] | None = Body(None, embed=True),
                         version: str | None = Body(None, embed=True)) -> dict:
        return ctl.firmware_job(site, user(request), devices, version).view()

    @app.post("/api/sites/{site}/facts", status_code=202)
    def refresh_facts(site: str, request: Request,
                      devices: list[str] | None = Body(None, embed=True)) -> dict:
        return ctl.facts_job(site, user(request), devices).view()

    @app.post("/api/sites/{site}/adopt", status_code=202)
    def adopt(site: str, request: Request, req: dict = Body(...)) -> dict:
        if req.get("role") not in ("gateway", "ap", "switch") or not req.get("device"):
            raise ValueError("adopt needs device and role (gateway, ap or switch)")
        return ctl.adopt_job(site, user(request), req).view()

    @app.post("/api/sites/{site}/bootstrap", status_code=202)
    def do_bootstrap(site: str, request: Request, req: dict = Body(...)) -> dict:
        return ctl.bootstrap_job(site, user(request), req).view()

    @app.get("/api/jobs")
    def jobs(request: Request, site: str | None = None) -> list[dict]:
        js = sorted(ctl.jobs.values(), key=lambda j: j.started, reverse=True)
        return [j.view() for j in js if site in (None, j.site) and user(request).role(j.site)]

    @app.get("/api/jobs/{job}")
    def job(job: str, request: Request, log: bool = False) -> dict:
        j = ctl.jobs.get(job)
        if j is None or not user(request).role(j.site):
            raise KeyError(f"no job {job!r}")
        return j.view(log and user(request).may(j.site, "everything"))

    # Last, so every /api route wins. Every URL in the UI is relative, so it
    # works under a prefix too (Home Assistant's ingress).
    app.mount("/", Pages(app.state.page, directory=Path(__file__).parent / "web", html=True), name="ui")
    return app


class Pages(StaticFiles):
    """The page's files. The one at /next/ is asked for each time and names the
    version in the address of all the others (/next/v-…/app.js). A browser that
    keeps files without asking, as the one in Home Assistant's phone app did,
    so cannot go on with old ones after an update."""
    def __init__(self, version: str, **k: Any) -> None:
        super().__init__(**k)
        self.version = version
        text = (Path(str(k["directory"])) / "next/index.html").read_text()
        self.first = re.sub(r'(href|src)="(style\.css|app\.js)"', rf'\1="v-{version}/\2"', text)

    async def get_response(self, path: str, scope: Any) -> Any:
        if path in ("next", "next/", "next/.", "next/index.html") and scope["path"].endswith(("/next/", "/index.html")):
            return Response(self.first, media_type="text/html", headers={"cache-control": "no-store"})
        m = re.fullmatch(r"next/v-([0-9a-f]+)/(.+)", path)
        r = await super().get_response(f"next/{m[2]}" if m else path, scope)
        # Only what the address names for good may stay without asking.
        r.headers["cache-control"] = "private, max-age=31536000, immutable" if m and m[1] == self.version and r.status_code in (200, 304) else "no-cache"
        return r


def _guards() -> dict[str, str]:
    """What a browser is told to keep away from this page: scripts from
    elsewhere, and other sites that show it in a frame to catch a click. Home
    Assistant's frame has the same address as itself, so it still works."""
    web, inline = Path(__file__).parent / "web", set()
    for p in web.glob("**/index.html"):
        for m in re.finditer(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", p.read_text(), re.S):
            inline.add(f"'sha256-{base64.b64encode(hashlib.sha256(m[1].encode()).digest()).decode()}'")
    return {
        "Content-Security-Policy": "; ".join([
            "default-src 'self'", " ".join(["script-src 'self'", *sorted(inline)]), "style-src 'self' 'unsafe-inline'", "img-src 'self' data: blob:",
            "object-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'self'"]),
        "X-Frame-Options": "SAMEORIGIN", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()"}


def _page_version() -> str:
    h = hashlib.sha256()
    for p in sorted((Path(__file__).parent / "web/next").rglob("*")):
        if p.is_file():
            h.update(p.name.encode() + p.read_bytes())
    return h.hexdigest()[:12]


def wireguard_address(s) -> str:
    """A /24 next to the site's own networks that nothing uses."""
    import ipaddress
    base = s.networks[0].address.ip.packed
    for a, b in [base[:2], *((10, x) for x in range(256))]:            # one of them may be all of 10.0.x.x
        for third in (90, *range(91, 255), *range(1, 90)):
            i = ipaddress.IPv4Interface(f"{a}.{b}.{third}.1/24")
            if not any(i.network.overlaps(n.address.network) for n in s.networks):
                return str(i)
    raise ValueError("no free /24 for the VPN; give an address")


def _png(text: str) -> str | None:
    """As a picture (base64), for a program that sends it on to a chat."""
    try:
        import segno
    except ImportError:
        return None
    return segno.make(text, error="m", micro=False).png_data_uri(scale=12, border=4).partition(",")[2]


def _qr(text: str) -> str | None:
    """As an SVG, or None without segno."""
    try:
        import segno
    except ImportError:
        return None
    import io
    out = io.BytesIO()
    segno.make(text, error="l", micro=False).save(out, kind="svg", scale=4, border=3, dark="#000", light="#fff",
                                                  xmldecl=False, svgns=True, omitsize=True)      # as large as the page likes
    return out.getvalue().decode()


def _singular(collection: str) -> str:
    return {"networks": "network", "clients": "client", "groups": "group", "wlans": "WLAN", "rules": "rule",
            "redirects": "port forward", "devices": "device", "lists": "list"}.get(collection, collection)


def _describe(o: dict) -> str:
    if "secret" in o:
        return f"secret {o['secret']}"
    if "section" in o:
        return o["section"]
    return f"{_singular(o['collection'])} {o['key']}" if o.get("key") else f"order of {o['collection']}"


def _user(ctl: Controller, request: Request) -> access.Person | None:
    """Raises where no login would be needed, but not like this."""
    cfg, acc = ctl.cfg, ctl.accounts
    given = request.headers.get("authorization", "").removeprefix("Bearer ")
    if cfg.token and hmac.compare_digest(given.encode(), cfg.token.encode()):
        return access.program(cfg.token_role)
    accounts = acc.used()
    if accounts and given and (who := acc.who(given)):
        return who
    if cfg.ingress and request.client and request.client.host == INGRESS_PROXY:
        said = lambda h: request.headers.get(h, "").encode("latin1").decode(errors="replace")   # noqa: E731
        name = said("x-remote-user-name")
        if accounts:                                       # known by the name nobody can change for themselves
            who = acc.person(name) if name and not acc.is_company(name) else None
            return who and access.Person(who, who.rights, login=name)
        visit.administrator(request, ctl.supervisor)
        return access.anybody(said("x-remote-user-display-name") or name or "Home Assistant user", name or None)
    if not cfg.loopback or accounts or cfg.token or cfg.ingress:
        return None
    visit.at_this_computer(request)
    return access.anybody("local")


def _note(ctl: Controller, request: Request, status: int) -> None:
    """One line in the record. Only what is in the address, never what was sent."""
    path = getattr(request.scope.get("route"), "path", request.url.path)
    if access.ROUTES.get(f"{request.method} {path}") == access.OPEN and (
            path.endswith("/passkey/new") or status >= 400 and not ctl.accounts.room()):
        return
    args = {k: v for k, v in request.path_params.items() if k != "site"} if "route" in request.scope else {}
    ctl.accounts.note(request.state.user, access.address(request), request.path_params.get("site"), f"{request.method} {path}", args, status)
