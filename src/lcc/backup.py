"""Everything the controller has in one file, made while it runs, and brought
back from there on another machine.

In it: the git repository of the sites with all its refs (what runs on which
device is one of them) and the files beside it, the databases, and what else is
asked for, as the keys. With a vault password it is encrypted the way
`secrets.yml` is, so `ansible-vault decrypt` opens it too.

Each one that went through is noted in the data folder. From that the
controller knows when they stopped.
"""

from __future__ import annotations

import io
import json
import re
import sqlite3
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

from . import state

NOTE, FORMAT = "backup.json", 1
NAME = re.compile(r"lcc-\d{4}-\d\d-\d\d-\d{6}\.tar\.gz(\.vault)?")
LATE = 1.5                              # so many times as long as between two of them


def _vault(password_file: str):
    from ansible.parsing.vault import VaultLib, VaultSecret
    return VaultLib([("default", VaultSecret(Path(password_file).read_bytes().strip()))])


def _database(path: Path, to: Path) -> None:
    """A copy that is whole although somebody is writing."""
    src, dst = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=30), sqlite3.connect(to)
    try:
        src.backup(dst)
        if (said := dst.execute("pragma quick_check").fetchone()[0]) != "ok":
            raise RuntimeError(f"{path.name} is damaged: {said}")
    finally:
        src.close()
        dst.close()


def _git(d: Path, *args: str) -> str:
    r = state.git(d, *args)
    if r.returncode:
        raise RuntimeError(f"git {args[0]}: {r.stderr.strip()}")
    return r.stdout.strip()


def make(sites: Path, data: Path, to: Path, also: list[Path] | None = None, password_file: str | None = None,
         keep: int = 14, hours: float = 24) -> Path:
    sites, now = sites.resolve(), time.time()
    if not any(sites.glob("*/site.yml")):
        raise RuntimeError(f"there is no site in {sites}")
    if not (data / "accounts.db").exists() and not list(data.glob("*.db")):
        raise RuntimeError(f"there is no database in {data}")
    to.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(dir=data, prefix=".backup-") as tmp:
        t = Path(tmp)
        about: dict[str, Any] = {"format": FORMAT, "at": int(now), "git": (sites / ".git").exists()}
        with tarfile.open(t / "all", "w:gz") as tar:
            pack_sites(tar, sites, t, about)
            for db in sorted(data.glob("*.db")):
                _database(db, t / db.name)
                tar.add(t / db.name, f"data/{db.name}")
                (t / db.name).unlink()
            for p in also or []:
                tar.add(p, f"also/{p.resolve().name}")
            text = json.dumps(about).encode()
            m = tarfile.TarInfo("about.json")
            m.size, m.mode = len(text), 0o600
            tar.addfile(m, io.BytesIO(text))
        raw = (t / "all").read_bytes()
    if password_file:
        raw = _vault(password_file).encrypt(raw)
    out = to / f"lcc-{time.strftime('%Y-%m-%d-%H%M%S', time.localtime(now))}.tar.gz{'.vault' if password_file else ''}"
    part = out.with_name("." + out.name + ".part")
    part.touch(0o600)
    part.write_bytes(raw)
    if part.read_bytes() != raw:
        raise RuntimeError(f"what was written to {to} is not what is there now")
    part.replace(out)
    for old in sorted(p for p in to.iterdir() if NAME.fullmatch(p.name))[:-keep]:
        old.unlink()
    note = data / (NOTE + ".new")
    note.write_text(json.dumps({"at": int(now), "file": str(out), "hours": hours}))
    note.replace(data / NOTE)
    return out


def restore(file: Path, to: Path, password_file: str | None = None) -> dict:
    """Into an empty folder: `sites`, `data` and `also`."""
    if to.exists() and any(to.iterdir()):
        raise RuntimeError(f"{to} is not empty")
    raw = file.read_bytes()
    if raw.startswith(b"$ANSIBLE_VAULT"):
        from ansible.errors import AnsibleError
        if not password_file:
            raise RuntimeError("it is encrypted: --vault-password-file is missing")
        try:
            raw = _vault(password_file).decrypt(raw)
        except AnsibleError:
            raise RuntimeError("it does not open with that password, or it is damaged") from None
    to.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
            tar.extractall(to, filter="data")
        about = json.loads((to / "about.json").read_text())
    except (tarfile.TarError, OSError, EOFError, ValueError) as e:
        raise RuntimeError(f"this is not a whole backup of LibreControlCenter: {e}") from None
    if about["format"] > FORMAT:
        raise RuntimeError("it was made by a newer version of LibreControlCenter")
    unpack_sites(to, about)
    (to / "about.json").unlink()
    return about


def pack_sites(tar: tarfile.TarFile, sites: Path, tmp: Path, about: dict) -> None:
    """The files, and beside them the repository with all its refs."""
    if about["git"]:
        _git(sites, "bundle", "create", "-q", str(tmp / "bundle"), "--all")
        about["origin"] = state.git(sites, "remote", "get-url", "origin").stdout.strip()
        about["head"] = _git(sites, "symbolic-ref", "HEAD")
        tar.add(tmp / "bundle", "sites.bundle")
    # Not what is being written right now: it is gone before it is packed.
    tar.add(sites, "sites", recursive=False)
    for p in sorted(sites.rglob("*")):
        inside = p.relative_to(sites)
        if inside.parts[0] != ".git" and p.suffix != ".tmp":
            tar.add(p, f"sites/{inside}", recursive=False)


def unpack_sites(to: Path, about: dict) -> None:
    if (to / "sites/.git").exists() or (to / "sites/.git").is_symlink():       # never packed; git would do what its settings say
        raise RuntimeError("there is a git repository in it that LibreControlCenter did not put there")
    if about["git"]:
        d, bundle = to / "sites", to / "sites.bundle"
        _git(d, "init", "-q")
        _git(d, "symbolic-ref", "HEAD", "refs/heads/lcc-restoring")     # so that no branch in the bundle is the current one
        _git(d, "fetch", "-q", str(bundle.resolve()), "+refs/*:refs/*")
        _git(d, "symbolic-ref", "HEAD", about["head"])
        _git(d, "reset", "-q")                                           # the files are there already
        if about["origin"]:
            _git(d, "remote", "add", "origin", about["origin"])
            branch = about["head"].removeprefix("refs/heads/")
            if state.git(d, "rev-parse", "--verify", "-q", f"refs/remotes/origin/{branch}").returncode == 0:
                _git(d, "branch", "-q", "--set-upstream-to", f"origin/{branch}")
        bundle.unlink()


def last(data: Path) -> dict | None:
    try:
        return json.loads((data / NOTE).read_text())
    except (OSError, ValueError):
        return None


def late(data: Path, now: float | None = None) -> dict | None:
    """The last one, if the next should have been here by now."""
    got = last(data)
    return got if got and (now or time.time()) - got["at"] > got["hours"] * 3600 * LATE else None
