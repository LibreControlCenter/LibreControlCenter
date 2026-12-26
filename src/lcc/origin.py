"""The copy of the sites on a git server (`--git-push`).

The clone here is what the controller works with; the server has a copy, for
other controllers and people. A change is made here and handed over right
after, while whoever made it goes on. Before a job, and every few minutes, the
controller takes what is new there. Nobody waits for the server with the sites
locked, and without it everything goes on: what waits follows when it is back.

If both sides changed, both changes are kept: one on top of the other, or
joined. If they contradict each other, nothing is thrown away and nobody
guesses: the site here goes on as it is, `view()` shows both sides, and
somebody chooses.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

from . import join, limit, state
from .load import _rt, dump_site, pack_secrets

SECONDS = 8                                # the server gets this long to answer
PAUSE = 60                                 # and is left alone this long if it did not
THEIRS = "refs/lcc-origin/"                # the server's refs/lcc/…, as last seen
KINDS = ("applied", "applies")
JOINED = "Join what was changed here and elsewhere"


def _identity(d: Path) -> list[str]:
    if state.git(d, "config", "user.email").stdout.strip():
        return []
    return ["-c", "user.name=LibreControlCenter", "-c", "user.email=lcc@localhost"]


class Origin:
    def __init__(self, valid: Callable[[Path], None], sites: Any, in_use: Callable[[], Iterable[str]] = lambda: (), vault: str | None = None) -> None:
        """`valid(folder)` raises if the sites in it make no sense; `sites` is
        the lock whoever changes them holds, and nobody holds it who calls
        here; `in_use` names commits that are on their way to devices."""
        self.valid, self.sites, self.in_use, self.vault = valid, sites, in_use, vault
        self.book: Any = None              # who made which commit here (access.Accounts)
        self.why: str | None = None        # what the server said last, if it was no good
        self.since: float | None = None
        self.split = False                 # both sides changed, and it does not fit together
        self._again, self._plain = 0.0, False
        self._lock = threading.RLock()

    # --- git -----------------------------------------------------------------

    def _far(self, d: Path, *args: str) -> tuple[bool, str]:
        """A git command that talks to the server: whether it worked, and what it said."""
        env = os.environ | {"GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"}
        rc, said = limit.run(["git", "-C", str(d), *args], SECONDS, env)
        if rc is None:
            return False, "no answer in time"
        lines = [x for x in said.strip().splitlines() if x.strip()]
        # With its advice git says so much that what happened is lost in it.
        lines = [x for x in lines if not x.startswith("hint:")]
        return rc == 0, "" if rc == 0 else "\n".join(lines[-6:]) or f"exit {rc}"

    def _here(self, d: Path, *args: str) -> str:
        r = state.git(d, *args)
        if r.returncode:
            raise RuntimeError(f"git {args[0]}: " + (r.stderr.strip() or f"exit {r.returncode}"))
        return r.stdout.strip()

    def _refs(self, d: Path, under: str) -> dict[str, str]:
        out = self._here(d, "for-each-ref", "--format=%(refname) %(objectname)", under)
        return {ref[len(under):]: sha for ref, sha in (line.split() for line in out.splitlines())}

    def _made(self, d: Path) -> None:
        """The newest commit is the controller's own, and nobody's change."""
        if self.book:
            self.book.made({self._here(d, "rev-parse", "HEAD"): ""})

    def _ours(self, d: Path) -> list[tuple[str, str]]:
        """(commit, what stays the same when it is put on top of another one) of what is only here."""
        rows = self._here(d, "log", "--format=%H%x1f%an%x1f%at%x1f%B%x1e", "@{u}..HEAD").split("\x1e")
        return [(sha, rest) for sha, _, rest in (r.strip().partition("\x1f") for r in rows) if sha]

    def _apart(self, d: Path) -> tuple[int, int]:
        """How many commits only we have, and how many only they."""
        a, b = self._here(d, "rev-list", "--left-right", "--count", "HEAD...@{u}").split()
        return int(a), int(b)

    def _answer(self, why: str | None) -> None:
        if why is None:
            self.why = self.since = None
            self._again = 0.0
        else:
            self.why, self.since, self._again = why, self.since or time.time(), time.monotonic() + PAUSE

    # --- both ways -------------------------------------------------------------

    def ready(self, d: Path) -> None:
        """Raises if nothing may be changed here."""
        if not self._plain:                            # a link in the repository stays a text: it could lead to any file here
            state.git(d, "config", "core.symlinks", "false")
            self._plain = True
        if state.git(d, "rev-parse", "@{u}").returncode:
            raise RuntimeError("--git-push, but the repository has no upstream branch")
        if state.git(d, "status", "--porcelain", "--untracked-files=no").stdout.strip():
            raise BlockingIOError("the repository has uncommitted changes; nothing was changed")

    def take(self, d: Path, now: bool = False) -> None:
        """What is new on the server. Never raises because of the server."""
        with self._lock:
            with self.sites:
                self.ready(d)
            if not now and time.monotonic() < self._again:
                return
            before = {k: self._refs(d, f"{THEIRS}{k}/") for k in KINDS}
            ok, said = self._far(d, "fetch", "-q", "origin", "+refs/heads/*:refs/remotes/origin/*",
                                 *(f"+refs/lcc/{k}/*:{THEIRS}{k}/*" for k in KINDS))
            self._answer(None if ok else said)
            if ok:
                with self.sites:
                    self.ready(d)
                    self._take_applied(d, before)
                    self._join(d)

    def _take_applied(self, d: Path, before: dict[str, dict[str, str]]) -> None:
        """What the devices run, as far as somebody else has applied it. What
        we applied and could not hand over yet is not forgotten."""
        for at, sha in self._refs(d, f"{THEIRS}applies/").items():
            state.git(d, "update-ref", f"{state.DONE}/{at}", sha)
        ours = self._refs(d, f"{state.REF}/")
        for dev, sha in self._refs(d, f"{THEIRS}applied/").items():
            mine, was = ours.get(dev), before["applied"].get(dev)
            if mine == sha or (mine and was == sha):
                continue
            if mine and mine != was:                   # both of us have since: the later one is what it runs
                when = {}
                for at, c in self._refs(d, f"{state.DONE}/{dev.split('/')[0]}/").items():
                    when[c] = max(when.get(c, 0), int(at))
                if when.get(sha, 0) < when.get(mine, 0):
                    continue
            state.git(d, "update-ref", f"{state.REF}/{dev}", sha)

    def _join(self, d: Path) -> None:
        ours, theirs = self._apart(d)
        self.split = False
        if not theirs:
            return
        if not ours:
            self._here(d, "merge", "-q", "--ff-only", "@{u}")
            return
        # The history on the server was written anew, and what is here is in it:
        # nothing gets lost, and a choice would only bring the old one back.
        if state.git(d, "merge-base", "HEAD", "@{u}").returncode == 1:
            there = self._here(d, "log", "--format=%T", "@{u}").split()
            if self._here(d, "rev-parse", "HEAD^{tree}") in there and self._makes_sense(d, "@{u}"):
                self._here(d, "reset", "-q", "--hard", "@{u}")
                return
        top = Path(self._here(d, "rev-parse", "--show-toplevel"))             # the names are seen from here
        r = state.git(top, "merge-tree", "--write-tree", "--name-only", "--no-messages", "HEAD", "@{u}")
        tree, *clash = r.stdout.splitlines() or [""]
        by_object = r.returncode == 1
        if by_object:
            tree = self._by_object(top, tree, [x for x in clash if x])
        if r.returncode > 1 or not tree or not self._makes_sense(d, tree):
            self.split = True
            return
        if by_object:
            new = self._here(d, *_identity(d), "commit-tree", "-p", "HEAD", "-p", "@{u}", "-m", JOINED, tree)
            self._here(d, "reset", "-q", "--hard", new)
            self._made(d)
            return
        # Ours on top of theirs reads best. But a commit that a device runs
        # has to stay the one it is.
        used = {*self._refs(d, f"{state.REF}/").values(), *self._refs(d, f"{state.DONE}/").values(), *self.in_use()}
        if not used & set(self._here(d, "rev-list", "@{u}..HEAD").split()):
            was = self._ours(d)
            if state.git(d, *_identity(d), "rebase", "-q", "@{u}").returncode == 0:
                if self.book:                          # the same changes under other names
                    known = self.book.makers(c for c, _ in was)
                    by = {same: known[c] for c, same in was if c in known} if len({same for _, same in was}) == len(was) else {}
                    self.book.made({c: by[same] for c, same in self._ours(d) if same in by})
                return
            state.git(d, "rebase", "--abort")
        self._here(d, *_identity(d), "merge", "-q", "-m", JOINED, "@{u}")
        self._made(d)

    def _by_object(self, top: Path, tree: str, clash: list[str]) -> str | None:
        """The tree with what clashes line by line joined object by object;
        None if it contradicts itself, or is something else than a site."""
        base = self._here(top, "merge-base", "HEAD", "@{u}")
        with tempfile.TemporaryDirectory(prefix="lcc-") as t:
            index = os.environ | {"GIT_INDEX_FILE": f"{t}/index"}

            def git(*args: str, given: bytes | None = None) -> str:
                return subprocess.run(["git", "-C", str(top), *args], input=given, capture_output=True, env=index, check=True).stdout.decode().strip()
            git("read-tree", tree)
            for path in clash:
                p = top / path
                sides = [state.file_at(p.parent, rev, p.name) for rev in (base, "HEAD", "@{u}")]
                if None in sides or p.name not in ("site.yml", "secrets.yml"):
                    return None
                try:
                    if p.name == "site.yml":
                        old, ours, theirs = (_rt().load(x.decode()) for x in sides)
                        join.onto(theirs, old, ours)
                        raw = dump_site(theirs).encode()
                    else:
                        raw = pack_secrets(join.secrets(*(state._secret_values(x, self.vault) for x in sides)), sides[2].startswith(b"$ANSIBLE_VAULT"), self.vault)
                except (join.Contradiction, KeyError, ValueError):
                    return None
                blob = git("hash-object", "-w", "--stdin", given=raw)
                git("update-index", "--cacheinfo", f"100644,{blob},{path}")
            return git("write-tree")

    def _makes_sense(self, d: Path, tree: str) -> bool:
        """Lines that fit together can still be a site that does not: the same
        address given away twice."""
        top = self._here(d, "rev-parse", "--show-toplevel")
        new = self._here(Path(top), "diff-tree", "-r", "--diff-filter=d", "--name-only", "HEAD", tree).splitlines()
        folders = sorted({str(Path(x).parent) for x in new if Path(x).name in ("site.yml", "secrets.yml")})
        if not folders:
            return True
        with tempfile.TemporaryDirectory(prefix="lcc-") as t:
            a = subprocess.Popen(["git", "-C", top, "archive", tree, "--", *folders], stdout=subprocess.PIPE)
            b = subprocess.run(["tar", "x", "-C", t], stdin=a.stdout, capture_output=True)
            if a.wait() or b.returncode:
                return False
            try:
                self.valid(Path(t))
            except Exception:              # noqa: BLE001 - whatever is wrong with it, it is not taken
                return False
        return True

    def _waiting(self, d: Path) -> dict[str, str]:
        """Refs that the server does not have like this."""
        out = {}
        for k in KINDS:
            theirs = self._refs(d, f"{THEIRS}{k}/")
            out |= {f"refs/lcc/{k}/{x}": sha for x, sha in self._refs(d, f"refs/lcc/{k}/").items() if theirs.get(x) != sha}
        return out

    def give(self, d: Path) -> None:
        """Hand over what is only here. Never raises because of the server."""
        with self._lock:
            for _ in range(3):
                if time.monotonic() < self._again:
                    return
                if self.split or not self._apart(d)[0]:
                    break
                branch = self._here(d, "rev-parse", "--symbolic-full-name", "@{u}").removeprefix("refs/remotes/origin/")
                ok, said = self._far(d, "push", "-q", "origin", f"HEAD:refs/heads/{branch}")
                if ok:
                    break
                if not re.search(r"\[(remote )?rejected\]|fetch first|non-fast-forward", said) or "hook" in said:
                    self._answer(said)
                    return
                self.take(d)                           # somebody was faster
            refs = self._waiting(d)
            if refs:
                ok, said = self._far(d, "push", "-q", "-f", "origin", *(f"{sha}:{ref}" for ref, sha in refs.items()))
                self._answer(None if ok else said)
                for ref, sha in refs.items() if ok else []:
                    self._here(d, "update-ref", ref.replace("refs/lcc/", THEIRS, 1), sha)

    def waits(self, d: Path) -> bool:
        return bool(self.why or self.split or self._apart(d)[0] or self._waiting(d))

    # --- to be seen, and to be chosen --------------------------------------------

    def view(self, d: Path) -> dict:
        """state: ok, waiting (something is only here), or both (somebody has to choose)."""
        ours, theirs = self._apart(d)

        def log(what: str) -> list[dict]:
            rows = self._here(d, "log", "-n50", "--format=%H%x1f%an%x1f%aI%x1f%s", what).splitlines()
            return [dict(zip(("commit", "author", "date", "subject"), r.split("\x1f", 3))) for r in rows]
        out = {"state": "both" if self.split else "waiting" if self.why else "ok", "why": self.why, "since": self.since, "waits": ours}
        if self.split:
            out |= {"here": log("@{u}..HEAD"), "there": log("HEAD..@{u}"), "theirs": self._here(d, "rev-parse", "@{u}")}
        return out

    def choose(self, d: Path, side: str, theirs: str) -> None:
        """`here` or `there` is how it goes on. The other side stays in the history."""
        with self._lock:
            self.take(d, now=True)
            if not self.split:
                raise ValueError("there is nothing to choose any more: both sides fit together")
            if theirs != self._here(d, "rev-parse", "@{u}"):
                raise BlockingIOError("the site was changed elsewhere again; have a look at it first")
            with self.sites:
                self.ready(d)
                self._settle(d, side)
            self.split = False
            self.give(d)

    def _settle(self, d: Path, side: str) -> None:
        if side == "here":
            self._here(d, *_identity(d), "merge", "-q", "-s", "ours", "-m", "Keep what was changed here", "@{u}")
        elif side == "there":
            if not self._makes_sense(d, "@{u}"):
                raise ValueError("the site on the git server is not valid, so it cannot be taken")
            new = self._here(d, *_identity(d), "commit-tree", "-p", "HEAD", "-p", "@{u}", "-m", "Take what was changed elsewhere", "@{u}^{tree}")
            self._here(d, "reset", "-q", "--hard", new)
        else:
            raise ValueError("here or there")
        self._made(d)
