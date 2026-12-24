"""A second controller that can take over.

Both are started the same way, each with the other's address (`--partner`).
One is the first: it does everything. The second dials no device; it fetches
what the first has, every few seconds, and waits. The networks need neither,
so nothing is lost by waiting for a person: whether the first is gone or only
the line between the two is cut, neither can know. Somebody who may do
everything takes over on the page of the second.

Each time somebody takes over a new turn begins, and has a number. Every
device keeps the number of the latest turn it heard of and refuses commands of
an earlier one (`transport.FENCE`). So one that comes back after months, with
the network as it was then, changes nothing: it is told so by its partner, or
else by the first device it asks, and becomes the second.

What the two say to each other is sealed with a key made from the vault
password, which both have. It also says that the other one is who it claims.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
import shutil
import ssl
import sqlite3
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, RedirectResponse, Response

from . import access, alerts, backup, credentials, drift, state, store
from .load import load_site

EVERY, WHOLE = 10, 300                 # seconds between two looks, and until counts of traffic are fetched again
SILENT, MISSED = 300, 3600             # seconds until the second says that the first is silent, and the other way round
FRESH, MOST = 120, 65536               # how old a question may be, and how long
KEEP = 3                               # so many folders with what was here before
PATH = "/api/partner"


class No(Exception):
    """The partner did not answer, or not with a yes."""


# --- whose turn it is ----------------------------------------------------------------

@dataclass
class Standing:
    role: str                              # first | second | taking (it became the first and still has to move in)
    turn: int
    id: str                                # which of the two this one is
    forced: bool = False                   # the one before did not answer
    at: float = 0

    @property
    def mark(self) -> str:
        return f"{self.turn} {self.id}"

    def save(self, data: Path) -> None:
        data.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = data / "standing.tmp"
        with os.fdopen(os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as f:
            json.dump(asdict(self), f)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(data / "standing.json")

    @classmethod
    def load(cls, data: Path) -> "Standing | None":
        try:
            return cls(**json.loads((data / "standing.json").read_text()))
        except FileNotFoundError:
            return None


def data_of(cfg: Any) -> Path:
    return cfg.data or access.folder(cfg.sites)


def again() -> None:
    """The same program anew, as what it is from now on."""
    sys.stdout.flush()
    os.execv(sys.executable, [sys.executable, *sys.orig_argv[1:]])


# --- talking to the other one -----------------------------------------------------------

def key_of(vault_password_file: str) -> bytes:
    return hashlib.scrypt(Path(vault_password_file).read_bytes().strip(), salt=b"LibreControlCenter partner", n=2 ** 15, r=8, p=1, dklen=32, maxmem=2 ** 26)


def seal(key: bytes, what: bytes, about: bytes) -> bytes:
    n = secrets.token_bytes(12)
    return n + AESGCM(key).encrypt(n, what, about)


def unseal(key: bytes, raw: bytes, about: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(raw[:12], raw[12:], about)
    except (InvalidTag, ValueError):
        raise No("it has another vault password") from None


class Peer:
    def __init__(self, cfg: Any, me: Standing):
        self.url, self.key, self.me = cfg.partner.rstrip("/") + PATH, key_of(cfg.vault_password_file), me
        self._opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=cfg.partner_ca)))

    def ask(self, what: str, seconds: float = 30, **more: Any) -> bytes:
        body = seal(self.key, json.dumps({"what": what, "at": time.time(), "turn": self.me.turn, "id": self.me.id} | more).encode(), b"ask")
        try:
            with self._opener.open(urllib.request.Request(self.url, body, {"Content-Type": "application/octet-stream"}), timeout=seconds) as r:
                return unseal(self.key, r.read(), b"answer" + body[:12])
        except urllib.error.HTTPError as e:
            raise No({401: "it has another vault password, or its clock is wrong", 404: "it was started without --partner"}.get(e.code, f"it answers {e.code}")) from None
        except (OSError, ValueError) as e:
            why = getattr(e, "reason", e)
            raise No(f"it does not answer ({getattr(why, 'strerror', None) or why})") from None

    def status(self, seconds: float = 30, **more: Any) -> dict:
        return json.loads(self.ask("status", seconds, **more))


def answer(app: FastAPI, key_now: Any, reply: Any) -> None:
    """The other end. `reply(question)` returns bytes or something for JSON."""
    @app.post(PATH)
    async def partner(request: Request) -> Response:
        raw, key = b"", key_now()
        if not key:
            raise HTTPException(404, "there is no other controller")
        async for part in request.stream():
            raw += part
            if len(raw) > MOST:
                raise HTTPException(413)
        try:
            q = json.loads(unseal(key, raw, b"ask"))
        except (No, ValueError):
            raise HTTPException(401, "not the partner") from None
        if abs(time.time() - q["at"]) > FRESH:
            raise HTTPException(401, "the clocks of the two do not agree")
        got = await run_in_threadpool(reply, q)
        return Response(seal(key, got if isinstance(got, bytes) else json.dumps(got).encode(), b"answer" + raw[:12]), media_type="application/octet-stream")


# --- what there is to copy -----------------------------------------------------------------

def stamps(ctl: Any) -> dict[str, list[str]]:
    """Per part [what must not be lost, everything]: another text when it changed."""
    sites, out = ctl.cfg.sites, {}
    h = hashlib.sha256()
    if (sites / ".git").exists():
        h.update((state.git(sites, "for-each-ref").stdout + state.git(sites, "symbolic-ref", "HEAD").stdout).encode())
    for p in sorted(sites.rglob("*")):
        if ".git" not in p.relative_to(sites).parts and p.is_file():
            s = p.stat()
            h.update(f"{p.relative_to(sites)} {s.st_mtime_ns} {s.st_size}\n".encode())
    out["sites"] = [h.hexdigest()] * 2
    for p in [ctl.data / "accounts.db", ctl.data / "rollouts.json", *(ctl.data / f"{n}.db" for n in ctl.site_names())]:
        full = ""
        for x in (p, p.with_name(p.name + "-wal")):
            if x.exists():
                s = x.stat()
                full += f"{s.st_mtime_ns} {s.st_size} "
        if full:
            out[p.name] = [full, full]
    for n in ctl.site_names():
        if f"{n}.db" in out:
            st = ctl.store(n)
            what = [[{k: v for k, v in c.items() if k != "seen"} for c in st.credentials()], st.revoked(), [st.note(k) for k in (*credentials.NOTES, "applying")]]
            out[f"{n}.db"][0] = hashlib.sha256(json.dumps(what).encode()).hexdigest()
    return out


def part(ctl: Any, name: str) -> bytes:
    if name not in stamps(ctl):
        raise KeyError(name)
    with tempfile.TemporaryDirectory(dir=ctl.data, prefix=".part-") as tmp:
        t = Path(tmp)
        if name.endswith(".db"):
            backup._database(ctl.data / name, t / name)
            return (t / name).read_bytes()
        if name != "sites":
            return (ctl.data / name).read_bytes()
        about = {"git": (ctl.cfg.sites / ".git").exists()}
        with ctl._edit, tarfile.open(t / "all", "w:gz", compresslevel=1) as tar:
            backup.pack_sites(tar, ctl.cfg.sites, t, about)
            text = json.dumps(about).encode()
            m = tarfile.TarInfo("about.json")
            m.size = len(text)
            tar.addfile(m, io.BytesIO(text))
        return (t / "all").read_bytes()


def put(copy: Path, name: str, raw: bytes) -> None:
    """A part into the copy: all of it, or it stays as it was."""
    copy.mkdir(parents=True, exist_ok=True, mode=0o700)
    if name != "sites":
        tmp = copy / f"{name}.new"
        tmp.touch(0o600)
        tmp.write_bytes(raw)
        if name.endswith(".db"):
            db = sqlite3.connect(tmp)
            try:
                if (said := db.execute("pragma quick_check").fetchone()[0]) != "ok":
                    raise No(f"its {name} is damaged: {said}")
                if db.execute("pragma user_version").fetchone()[0] > len(access.STEPS if name == "accounts.db" else store.STEPS):
                    raise No("the first controller has a newer version of LibreControlCenter. Update this one")
            finally:
                db.close()
        tmp.replace(copy / name)
        return
    tmp, old = copy / "sites.new", copy / "sites.old"
    for d in (tmp, old):
        shutil.rmtree(d, ignore_errors=True)
    tmp.mkdir(mode=0o700)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        tar.extractall(tmp, filter="data")
    backup.unpack_sites(tmp, json.loads((tmp / "about.json").read_text()))
    if (copy / "sites").exists():
        (copy / "sites").rename(old)
    (tmp / "sites").rename(copy / "sites")
    shutil.rmtree(old, ignore_errors=True)
    shutil.rmtree(tmp)


def _over(src: Any, dst: Any) -> None:
    """In place of whatever is there: git's own files may not be written to."""
    Path(dst).unlink(missing_ok=True)
    shutil.copy2(src, dst)


def move_in(cfg: Any, me: Standing) -> None:
    """The copy becomes what this controller works with. What was here stays
    beside it. Begins anew where it was stopped."""
    data, sites = data_of(cfg), cfg.sites
    copy, before = data / "copy", data / f"before-{me.turn}"
    if (copy / "sites").is_dir():
        for sub, there in (("sites", sites), ("data", data)):
            (before / sub).mkdir(parents=True, exist_ok=True, mode=0o700)
            there.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not (before / "all").exists():
            for p in list(sites.iterdir()):
                shutil.move(p, before / "sites" / p.name)
            for p in [*data.glob("*.db"), *data.glob("*.db-*"), *data.glob("rollouts.json")]:
                shutil.move(p, before / "data" / p.name)
            (before / "all").touch()
        for p in (copy / "sites").iterdir():
            if p.is_dir():
                shutil.copytree(p, sites / p.name, copy_function=_over, dirs_exist_ok=True)
            else:
                _over(p, sites / p.name)
        for p in [*copy.glob("*.db"), *copy.glob("rollouts.json")]:
            _over(p, data / p.name)
        os.sync()
    replace(me, role="first", at=time.time()).save(data)
    shutil.rmtree(copy, ignore_errors=True)
    old = sorted((p for p in data.glob("before-*") if p.name[7:].isdigit()), key=lambda p: int(p.name[7:]))
    for p in old[:-KEEP]:
        shutil.rmtree(p, ignore_errors=True)


# --- which of the two this one is --------------------------------------------------------------

def choose(cfg: Any, again: Any = again) -> FastAPI:
    """The program for what this controller is now."""
    from .server import create_app
    data = data_of(cfg)
    me = Standing.load(data)
    if not cfg.partner:
        if me and me.role == "second":
            raise RuntimeError("this one is the second of two controllers, and what it has may be old. Start it with --partner as before, or say `lcc take-over` first")
        if me and me.role == "taking":
            move_in(cfg, me)
        return create_app(cfg)
    if not cfg.vault_password_file:
        raise RuntimeError("--partner needs --vault-password-file: the two know each other by it")
    if cfg.demo or cfg.ingress:
        raise RuntimeError("--partner does not go together with --demo or --ingress")
    own = any(cfg.sites.glob("*/site.yml"))
    if own and state.in_repo(cfg.sites) and not (cfg.sites / ".git").exists():
        raise RuntimeError("--partner needs a sites folder that is a git repository of its own, not a part of one")
    if me and me.role == "taking":
        move_in(cfg, me)
        me = Standing.load(data)
    peer = Peer(cfg, me or Standing("first", 0, ""))
    if me is None or me.role == "first":
        try:
            there = peer.status(8)
        except No as e:
            there = {}
            print(f"lcc: the partner: {e}", file=sys.stderr)
        # New here: the second, if there is a first. Known here: only a later turn counts.
        after = there.get("role") in ("first", "taking") and (me is None or (there["turn"], there["id"]) > (me.turn, me.id))
        if me is None:
            me = Standing("second" if after or not own else "first", there.get("turn", 0) if after else 1, secrets.token_hex(6), at=time.time())
            me.save(data)
        elif after:
            me = replace(me, role="second", at=time.time())
            me.save(data)
    if me.role == "second":
        return waiting(cfg, me, again)
    cfg.ssh.turn = me.mark
    app = create_app(cfg)
    First(app.state.controller, cfg, me, again)
    return app


# --- the first ------------------------------------------------------------------------------

class First:
    """What the one that does everything does for the other."""
    def __init__(self, ctl: Any, cfg: Any, me: Standing, again: Any):
        self.ctl, self.cfg, self.me, self.again = ctl, cfg, me, again
        self.peer = Peer(cfg, me)
        self.seen, self.about, self.since = 0.0, {}, time.time()
        self.let_go = threading.Event()
        self._lock = threading.Lock()
        self.ctl.second = self
        cfg.ssh.lost = lambda turn: self.step_down(turn)

    def begin(self) -> None:
        if self.me.forced:
            self._after_a_loss()
        threading.Thread(target=self._look, daemon=True, name="lcc-partner").start()

    def _after_a_loss(self) -> None:
        """The last moments before this one took over are missing here."""
        ctl = self.ctl
        for n in ctl.site_names():
            ctl.store(n).note(credentials.LEARN, "yes")
        ctl.rollouts.hold("Another controller has taken over in the middle of it")
        self.me = replace(self.me, forced=False)
        self.me.save(ctl.data)

        def compare() -> None:
            for n in ctl.site_names():
                try:
                    site = load_site(ctl.site_dir(n), self.cfg.vault_password_file)
                except Exception as e:  # noqa: BLE001 - one site that makes no sense does not keep the others from it
                    print(f"{n}: {e}", file=sys.stderr)
                    continue
                for d in site.devices:
                    try:
                        drift.look(ctl, n, site, d.name)
                    except Exception as e:  # noqa: BLE001 - it is looked at again every day
                        print(f"{n}: {d.name} was not compared: {e}", file=sys.stderr)
        threading.Thread(target=compare, daemon=True).start()

    def _look(self) -> None:
        while not self.ctl._stop.wait(EVERY * 3):
            try:
                there = self.peer.status(8)
            except No:
                continue
            if there["role"] in ("first", "taking") and (there["turn"], there["id"]) > (self.me.turn, self.me.id):
                self.step_down(there["turn"])

    def reply(self, q: dict) -> Any:
        if q["what"] == "status":
            if q.get("role") == "second":
                self.seen, self.about = time.time(), {k: q.get(k) for k in ("problems", "checked")}
            closed = self.ctl.closed is not None
            return {"role": "second" if closed else "first", "turn": self.me.turn, "id": self.me.id} | ({} if q.get("role") != "second" else {"parts": stamps(self.ctl)})
        if q["what"] == "part":
            return part(self.ctl, q["name"])
        if q["what"] == "over":
            with self.ctl._jobs_lock:
                if self.ctl._busy:
                    return {"no": f"it is still at work on {', '.join(sorted(self.ctl._busy))}. Try again when that is through"}
                self.ctl.closed = "The other controller is taking over."
            self.step_down(q["turn"], wait=60)
            return {"ok": True}
        if q["what"] == "through":
            self.let_go.set()
            return {"ok": True}
        raise KeyError(q["what"])

    def step_down(self, turn: int, wait: float = 0) -> None:
        """From here on this one changes nothing. `wait`: so long the other one
        may still fetch what it needs."""
        with self._lock:
            if self.me.role == "second":
                return
            # Written before anything else: whatever happens now, it does not come back as the first.
            self.me = replace(self.me, role="second", turn=max(turn, self.me.turn) if not wait else self.me.turn, at=time.time())
            self.me.save(self.ctl.data)
        self.ctl.closed = self.ctl.closed or "Another controller has taken over. This one is the second now."
        print(f"lcc: {self.ctl.closed}", file=sys.stderr)

        def go() -> None:
            self.ctl.end()
            if wait:
                self.let_go.wait(wait)
            else:
                end = time.time() + 30                       # what still runs is refused by the devices
                while self.ctl._busy and time.time() < end:
                    time.sleep(0.2)
            self.again()
        threading.Thread(target=go, daemon=True).start()

    def late(self) -> str | None:
        """What is wrong with the second, in words."""
        at = self.seen or self.since
        if time.time() - at > MISSED:
            return "The second controller has " + (f"not been heard of since {time.strftime('%Y-%m-%d %H:%M', time.localtime(at))}." if self.seen else "not been heard of yet.")
        if self.about.get("problems"):
            return "The second controller could not take over fully: " + "; ".join(self.about["problems"]) + "."
        return None


# --- the second --------------------------------------------------------------------------------

class Second:
    def __init__(self, cfg: Any, me: Standing, again: Any):
        self.cfg, self.me, self.again = cfg, me, again
        self.data = data_of(cfg)
        self.copy = self.data / "copy"
        self.peer = Peer(cfg, me)
        self.why: str | None = "it was not asked yet"
        self.heard = self.since = time.time()
        self.there: dict = {}
        self.problems: list[str] = []
        self.stuck: str | None = None                # it answers, and something is wrong all the same
        self.checked = 0.0
        self.have: dict[str, list] = {}              # part → [stamps, when]
        try:
            self.have = json.loads((self.copy / "parts.json").read_text())
        except (OSError, ValueError):
            pass
        self.watch, self.told = alerts.Watch(), False
        self._lock, self._stop = threading.RLock(), threading.Event()
        self._tries = access.Tries()

    def begin(self) -> None:
        threading.Thread(target=self._run, daemon=True, name="lcc-second").start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.look()
                self.check()
            except Exception as e:  # noqa: BLE001 - tried again with the next one
                self.why = f"{type(e).__name__}: {e}"
                print(f"lcc: the partner: {self.why}", file=sys.stderr)
            self.tell()
            self._stop.wait(EVERY)

    def look(self, all_of_it: bool = False) -> None:
        """Fetches what is new there."""
        with self._lock:
            stuck, self.stuck = self.stuck, None
            try:
                self.there = there = self.peer.status(role="second", problems=[*self.problems, *([stuck] if stuck else [])], checked=self.checked)
                self.stuck = "it did not get everything"              # until it has
                if there["turn"] > self.me.turn:
                    self.me = self.peer.me = replace(self.me, turn=there["turn"])
                    self.me.save(self.data)
                if there["role"] != "first" and not all_of_it:
                    raise No("neither of the two is the first. Take over on one of them")
                now = time.time()
                for name, (soon, full) in there["parts"].items():
                    was = self.have.get(name)
                    if was and was[0][0] == soon and (was[0][1] == full or now - was[1] < WHOLE and not all_of_it):
                        continue
                    put(self.copy, name, self.peer.ask("part", 120, name=name))
                    self.have[name] = [[soon, full], now]
                    self._note()
                    if name == "sites":
                        self.checked = 0
                for name in set(self.have) - set(there["parts"]):
                    (self.copy / name).unlink(missing_ok=True)
                    del self.have[name]
                self._note()
            except No as e:
                self.why = str(e)
                self.stuck = self.stuck and self.why
                raise_it = all_of_it
            else:
                self.why = self.stuck = None
                self.heard, raise_it = time.time(), False
            if raise_it:
                raise No(self.why)

    def _note(self) -> None:
        self.copy.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = self.copy / "parts.tmp"
        tmp.write_text(json.dumps(self.have))
        tmp.replace(self.copy / "parts.json")

    @property
    def ready(self) -> bool:
        return "sites" in self.have

    def sites(self) -> list[Path]:
        return sorted(p.parent for p in (self.copy / "sites").glob("*/site.yml"))

    def check(self) -> None:
        """Once a day, and after every change: would it work?"""
        from .transport import Ssh, Unreachable, remote
        if not self.ready or time.time() - self.checked < 86400:
            return
        ssh, out = Ssh(self.cfg.ssh.key, self.cfg.ssh.args), []
        for d in self.sites():
            try:
                site = load_site(d, self.cfg.vault_password_file)
            except Exception as e:  # noqa: BLE001 - whatever it is, it would be in the way
                out.append(f"{d.name} does not open: {str(e).splitlines()[0][:200]}")
                continue

            def one(name: str) -> str | None:
                try:
                    remote(site, name, ssh, "true")                    # noqa: B023
                    return None
                except (Unreachable, KeyError) as e:
                    return f"{name}: {e}"
            with ThreadPoolExecutor(max_workers=8) as ex:
                out += [x for x in ex.map(one, [x.name for x in site.devices]) if x]
        self.problems, self.checked = out, time.time()

    def tell(self) -> None:
        """The one that is there says that the other is not."""
        gone = time.time() - self.heard > SILENT
        if gone != self.told and self.ready:
            self.told = gone
            e = {"at": int(self.heard if gone else time.time()), "kind": "backup", "level": "bad" if gone else "good",
                 "text": "The first controller does not answer the second any more. The networks go on without it" if gone else "The first controller answers again"}
            for d in self.sites():
                try:
                    self.watch.tell(load_site(d, self.cfg.vault_password_file), [e])
                except Exception as x:  # noqa: BLE001 - the others are told all the same
                    print(f"{d.name}: {x}", file=sys.stderr)

    # --- taking over

    def person(self, name: str, password: str, code: str | None, address: str) -> access.Person | None:
        """Who may do that. None: a code is missing."""
        file = (self.copy if self.ready else self.data) / "accounts.db"
        if not file.exists():
            raise PermissionError("There are no accounts in the copy. Say `lcc take-over` on this machine instead.")
        acc = access.Accounts(file, self._tries)
        try:
            got = acc.login(name, password, address, code)
            if got is None:
                return None
            acc.end(name, got["id"])
            who = acc.person(name)
            if not who or who.rights.get(access.ALL) != "everything":
                raise PermissionError("Only somebody who may do everything on all sites can do that.")
            if self.cfg.second_factor and who.alone:
                raise PermissionError("Everybody here has a second factor, and this account has no app for codes. Say `lcc take-over` on this machine instead.")
            return who
        finally:
            acc.db.close()

    def take(self, sure: bool) -> None:
        """Raises No if the first is silent and nobody is sure."""
        with self._lock:
            if self.me.role != "second":
                raise BlockingIOError("It is under way already.")
            forced = False
            turn = max(self.me.turn, self.there.get("turn", 0)) + 1
            try:
                said = json.loads(self.peer.ask("over", 10, turn=turn))
                if "no" in said:
                    raise BlockingIOError(f"The first controller is there, but {said['no']}.")
                self.look(all_of_it=True)
            except No:
                if not sure:
                    raise
                forced = True
            if not self.ready and not any(self.cfg.sites.glob("*/site.yml")):
                raise ValueError("There is nothing to take over with: nothing was copied yet.")
            self.me = Standing("taking", turn, self.me.id, forced, time.time())
            self.me.save(self.data)
        self._stop.set()

        def go() -> None:
            if not forced:
                try:
                    self.peer.ask("through", 5)
                except No:
                    pass
            time.sleep(0.3)                                      # the answer is still on its way
            self.again()
        threading.Thread(target=go, daemon=True).start()


def waiting(cfg: Any, me: Standing, again: Any) -> FastAPI:
    """All that the second shows: how it is, and the way to take over."""
    from contextlib import asynccontextmanager
    from .server import Pages, _guards, _page_version
    s = Second(cfg, me, again)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        s.begin()
        yield
        s._stop.set()
    app = FastAPI(title="LibreControlCenter", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.second = s
    app.add_middleware(access.Small, everywhere=True)
    guards = _guards()

    @app.middleware("http")
    async def careful(request: Request, call_next):
        r = await call_next(request)
        for k, v in guards.items():
            r.headers.setdefault(k, v)
        return r

    @app.exception_handler(PermissionError)
    async def refused(_: Request, e: PermissionError):
        return JSONResponse({"detail": str(e)}, 403)

    @app.exception_handler(BlockingIOError)
    async def busy(_: Request, e: BlockingIOError):
        return JSONResponse({"detail": str(e)}, 409)

    @app.exception_handler(ValueError)
    async def bad(_: Request, e: ValueError):
        return JSONResponse({"detail": str(e)}, 422)

    answer(app, lambda: s.peer.key, lambda q: {"role": s.me.role, "turn": s.me.turn, "id": s.me.id} if q["what"] == "status" else {"no": "it is the second itself"})

    @app.get("/api/health")
    def health() -> JSONResponse:
        """That this one is there, and whether it could take over."""
        return JSONResponse({"ok": s.ready, "role": s.me.role, "wrong": [] if s.ready else ["it has no whole copy yet"]}, 200 if s.ready else 503)

    @app.get("/api/second")
    def how() -> dict:
        copied = [w for _, w in s.have.values()]
        return {"first": cfg.partner, "silent": s.why, "heard": s.heard if s.ready or not s.why else None, "copied": s.ready and max(copied, default=None),
                "problems": len(s.problems), "role": s.me.role}

    @app.post("/api/second/take")
    def take(request: Request, name: str = Body(...), password: str = Body(...), code: str | None = Body(None, max_length=40), sure: bool = Body(False)) -> dict:
        access.private(request, False)
        if s.person(name, password, code or None, access.address(request)) is None:
            return {"code": True}
        try:
            s.take(sure)
        except No as e:
            return {"silent": str(e), "heard": s.heard}
        return {"ok": True}

    @app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    def other(rest: str) -> JSONResponse:
        return JSONResponse({"detail": "This is the second controller. It does nothing until somebody takes over.", "second": True}, 503)

    @app.get("/")
    @app.get("/next/")
    def page() -> RedirectResponse:
        return RedirectResponse("/second/")
    app.mount("/", Pages(_page_version(), directory=Path(__file__).parent / "web", html=True), name="ui")
    return app


def add(app: FastAPI, ctl: Any) -> None:
    answer(app, lambda: ctl.second and ctl.second.peer.key, lambda q: ctl.second.reply(q))

    @app.get("/api/second")
    def second() -> dict:
        """For the page of the first: whether there is another one, and how it is."""
        s = ctl.second
        return {} if not s else {"at": ctl.cfg.partner, "seen": s.seen or None, "problems": s.about.get("problems") or [], "late": s.late()}
