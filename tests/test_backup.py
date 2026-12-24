"""`lcc backup` and `lcc restore`, and the notice when backups stop."""

import json
import os
import shutil
import sqlite3
import subprocess
import tarfile
import time
from pathlib import Path

import pytest

from lcc import backup, state
from lcc.access import Accounts
from lcc.cli import main
from lcc.load import load_site
from lcc.server import Config, Controller, create_app
from lcc.store import Store

DEMO = Path(__file__).parent.parent / "examples" / "demo"


@pytest.fixture
def home(tmp_path):
    sites, data, keys = tmp_path / "sites", tmp_path / "data", tmp_path / "keys"
    shutil.copytree(DEMO, sites / "demo")
    git = lambda *a: subprocess.run(["git", "-C", str(sites), "-c", "user.name=x", "-c", "user.email=x@example.com", *a], check=True, capture_output=True)   # noqa: E731
    git("init", "-q", "-b", "trunk")
    git("add", "-A")
    git("commit", "-qm", "first")
    git("remote", "add", "origin", "ssh://git@git.example.com/sites.git")
    git("update-ref", "refs/remotes/origin/trunk", "HEAD")
    state.record(sites / "demo", ["gw"], state.head(sites / "demo"))
    (sites / "demo" / "note.txt").write_text("not in git")
    Accounts(data / "accounts.db").put("robin", {"*": "everything"}, "a long password")
    Store(data / "demo.db").event("new", "somebody joined", "info")
    keys.mkdir(mode=0o700)
    (keys / "devices").write_text("PRIVATE KEY")
    (keys / "devices").chmod(0o600)
    (tmp_path / "vault").write_text("the vault password\n")
    return tmp_path


def run(home, *more, vault=True):
    return main([*(["--vault-password-file", str(home / "vault")] if vault else []), "backup", str(home / "sites"),
                 "--data", str(home / "data"), "--to", str(home / "to"), "--also", str(home / "keys"), *more])


@pytest.mark.parametrize("vault", [True, False])
def test_there_and_back(home, vault):
    writing = sqlite3.connect(home / "data" / "demo.db")
    assert run(home, vault=vault) == 0
    writing.close()
    (file,) = (home / "to").iterdir()
    assert file.stat().st_mode & 0o777 == 0o600 and backup.NAME.fullmatch(file.name)
    assert (b"PRIVATE KEY" not in file.read_bytes()) and file.read_bytes().startswith(b"$ANSIBLE_VAULT") == vault
    new = home / "new"
    assert main(["--vault-password-file", str(home / "vault"), "restore", str(file), "--to", str(new)]) == 0
    assert sorted(p.name for p in new.iterdir()) == ["also", "data", "sites"]
    git = lambda d, *a: subprocess.run(["git", "-C", str(d), *a], check=True, capture_output=True, text=True).stdout    # noqa: E731
    for ask in (["for-each-ref"], ["status", "--porcelain", "--branch"], ["log", "--format=%H %s"], ["remote", "-v"]):
        got, was = git(new / "sites", *ask), git(home / "sites", *ask)
        assert got.replace("...origin/trunk", "") == was.replace("...origin/trunk", ""), ask
    assert "refs/lcc/applied" in git(new / "sites", "for-each-ref")
    assert (new / "sites" / "demo" / "note.txt").read_text() == "not in git"
    assert load_site(new / "sites" / "demo") == load_site(home / "sites" / "demo")
    assert Accounts(new / "data" / "accounts.db").users()[0]["name"] == "robin"
    assert Store(new / "data" / "demo.db").events()[0]["text"] == "somebody joined"
    assert os.stat(new / "also" / "keys" / "devices").st_mode & 0o777 == 0o600


def test_what_does_not_open(home, capsys):
    run(home)
    (file,) = (home / "to").iterdir()
    (home / "wrong").write_text("another password")
    back = lambda f, *v: main([*v, "restore", str(f), "--to", str(home / "new")])                 # noqa: E731
    assert back(file) == 1 and "--vault-password-file" in capsys.readouterr().err
    assert back(file, "--vault-password-file", str(home / "wrong")) == 1 and "does not open" in capsys.readouterr().err
    half = home / "half"
    half.write_bytes(file.read_bytes()[:-200])
    assert back(half, "--vault-password-file", str(home / "vault")) == 1
    assert not (home / "new").exists()
    assert main(["restore", str(file), "--to", str(home / "data")]) == 1 and "not empty" in capsys.readouterr().err


def test_old_ones_go_and_others_stay(home):
    (home / "to").mkdir()
    for d in range(1, 6):
        (home / "to" / f"lcc-2026-01-0{d}-030000.tar.gz").write_text("old")
    (home / "to" / "holiday.jpg").write_text("mine")
    assert run(home, "--keep", "3") == 0
    left = sorted(p.name for p in (home / "to").iterdir())
    assert left[:3] == ["holiday.jpg", "lcc-2026-01-04-030000.tar.gz", "lcc-2026-01-05-030000.tar.gz"] and len(left) == 4


def test_one_that_fails_does_not_count(home, capsys):
    (home / "data" / "demo.db").write_bytes(b"no database at all" * 100)
    assert run(home) == 1 and "backup failed" in capsys.readouterr().err
    assert backup.last(home / "data") is None and list((home / "to").iterdir()) == []


def test_told_when_they_stop_and_when_they_go_on(home):
    from fastapi.testclient import TestClient
    cfg = Config(home / "sites", data=home / "data", monitor_interval=0, token="t")
    ctl = Controller(cfg)
    site = load_site(home / "sites" / "demo")
    told = lambda: [e["text"] for e in ctl.store("demo").events() if e["kind"] == "backup"]       # noqa: E731
    says = lambda: [a["what"] for a in TestClient(create_app(cfg)).get("/api/sites/demo/advice", headers={"Authorization": "Bearer t"}).json() if a["collection"] == "backup"]   # noqa: E731
    ctl.backed_up("demo", site)
    assert told() == [] and says() == ["none"]                # nobody set one up: said on the page, no alarm
    run(home)
    ctl.backed_up("demo", site)
    assert told() == [] and says() == []
    note = home / "data" / backup.NOTE
    note.write_text(json.dumps(json.loads(note.read_text()) | {"at": time.time() - 37 * 3600}))
    ctl.backed_up("demo", site)
    ctl.backed_up("demo", site)
    assert len(told()) == 1 and "last backed up" in told()[0] and says() == ["late"]
    run(home)
    ctl.backed_up("demo", site)
    ctl.backed_up("demo", site)
    assert len(told()) == 2 and says() == []


def test_a_file_that_is_being_written_is_left_out(home):
    (home / "sites/demo/facts/gw.json.x1.tmp").write_text("half")
    assert run(home, vault=False) == 0
    with tarfile.open(next((home / "to").glob("*.tar.gz"))) as t:
        names = t.getnames()
    assert "sites/demo/facts/gw.json" in names and "sites/demo/note.txt" in names
    assert not [n for n in names if n.endswith(".tmp") or n.startswith("sites/.git")]
