"""`lcc start`: one folder, one line, and it runs. And the certificate it does
without a restart."""
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

from lcc import first, tls
from lcc.access import Accounts

SRC = str(Path(__file__).parent.parent / "src")


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Running:
    def __init__(self, home, *more):
        self.port, self.log = port(), home.parent / "log"
        self.p = subprocess.Popen([sys.executable, "-m", "lcc.cli", "start", str(home), "--name", "lcc.test", "--listen", f"127.0.0.1:{self.port}", *more],
                                  env=os.environ | {"PYTHONPATH": SRC, "HOME": "/nowhere"}, stdout=open(self.log, "w"), stderr=subprocess.STDOUT)
        end = time.time() + 40
        while True:
            try:
                self.get("health")
                return
            except OSError:
                if self.p.poll() is not None or time.time() > end:
                    raise AssertionError(self.log.read_text()) from None
                time.sleep(0.2)

    def get(self, path, body=None, token=None):
        c = ssl._create_unverified_context()
        q = urllib.request.Request(f"https://127.0.0.1:{self.port}/api/{path}", None if body is None else json.dumps(body).encode(),
                                   {"content-type": "application/json"} | ({"authorization": f"Bearer {token}"} if token else {}))
        with urllib.request.urlopen(q, context=c, timeout=20) as r:
            return json.load(r)

    def stop(self):
        self.p.terminate()
        assert self.p.wait(20) is not None


def test_an_empty_folder_becomes_a_controller(tmp_path):
    home = tmp_path / "lcc"
    r = Running(home)
    try:
        said = r.log.read_text()
        password = re.search(r"First account: admin, password (\S+)", said)[1]
        assert "https://lcc.test:" in said and tls.fingerprint(home / "keys/cert.pem") in said
        for f in ("keys/devices", "keys/vault", "keys/key.pem", "data/accounts.db"):
            assert (home / f).stat().st_mode & 0o77 == 0, f
        me = r.get("login", {"name": "admin", "password": password})["token"]
        assert r.get("sites", token=me) == []
        got = r.get("sites", {"id": "office", "password": "correct horse", "ssid": "Office", "country": "GB"}, me)
        assert got["ssid"] == "Office"
        assert (home / "sites/office/secrets.yml").read_text().startswith("$ANSIBLE_VAULT")
        with pytest.raises(urllib.error.HTTPError):
            r.get("sites")
    finally:
        r.stop()
    was = {p: p.read_bytes() for p in (home / "keys").iterdir()}
    r = Running(home)                   # again: nothing is made anew, nothing secret is said
    try:
        assert "password" not in r.log.read_text() and was == {p: p.read_bytes() for p in (home / "keys").iterdir()}
        assert [s["id"] for s in r.get("sites", token=me)] == ["office"]
    finally:
        r.stop()


def test_what_somebody_put_there_stays(tmp_path):
    first.prepare(tmp_path / "a", "a.test")
    keys = tmp_path / "a/keys"
    line, said = first.prepare(tmp_path / "a", "b.test")
    assert any("New certificate for b.test" in s for s in said) and len(said) == 1       # ours is for the name it has
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj", "/CN=mine",
                    "-keyout", keys / "key.pem", "-out", keys / "cert.pem"], check=True, capture_output=True)
    was = (keys / "cert.pem").read_bytes()
    assert first.prepare(tmp_path / "a", "c.test")[1] == [] and (keys / "cert.pem").read_bytes() == was
    (keys / "key.pem").unlink()
    with pytest.raises(RuntimeError, match="go together"):
        first.prepare(tmp_path / "a", "c.test")
    (tmp_path / "b/sites/x").mkdir(parents=True)
    (tmp_path / "b/sites/x/secrets.yml").write_text("$ANSIBLE_VAULT;1.1;AES256\n")
    with pytest.raises(RuntimeError, match="put its password into"):
        first.prepare(tmp_path / "b", "b.test")


def test_the_sites_from_a_git_server(tmp_path, monkeypatch):
    monkeypatch.delenv("GIT_SSH_COMMAND", raising=False)
    g = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], check=True, capture_output=True)     # noqa: E731
    g("init", "-q", "-b", "main", str(tmp_path / "from"))
    g("-C", str(tmp_path / "from"), "commit", "-q", "--allow-empty", "-m", "start")
    line, _ = first.prepare(tmp_path / "a", "a.test", str(tmp_path / "from"))
    assert "--git-push" in line and (tmp_path / "a/sites/.git").is_dir()
    with pytest.raises(RuntimeError, match="Let this key read and write there: ssh-ed25519"):
        first.prepare(tmp_path / "b", "b.test", str(tmp_path / "nowhere"))
    monkeypatch.delenv("GIT_SSH_COMMAND", raising=False)


def test_a_backup_every_day(tmp_path, caplog):
    first.prepare(tmp_path / "a", "a.test")
    once = first.back_up(tmp_path / "a", tmp_path / "to")
    assert once() == 600 and not (tmp_path / "to").exists()             # nothing to keep yet
    from lcc import start
    new = start.NewSite(id="office", password="correct horse")
    start.write(tmp_path / "a/sites", new, *start.document(new, "ssh-ed25519 AAAA x"), str(tmp_path / "a/keys/vault"))
    for a in (["add", "."], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"]):
        subprocess.run(["git", "-C", str(tmp_path / "a/sites"), *a], check=True)
    got = once()
    assert got == 24 * 3600, caplog.text
    assert 23 * 3600 < once() <= 24 * 3600
    assert len(list((tmp_path / "to").glob("*.vault"))) == 1
    assert Accounts(tmp_path / "a/data/accounts.db").used()


def test_a_renewed_certificate_without_a_restart(tmp_path):
    cert, key = tmp_path / "c", tmp_path / "k"
    assert tls.own(cert, key, "one.test") and not tls.own(cert, key, "one.test")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)

    def shown():
        me, you = ssl.MemoryBIO(), ssl.MemoryBIO()
        c = ssl._create_unverified_context()
        a, b = c.wrap_bio(me, you), ctx.wrap_bio(you, me, server_side=True)
        for _ in range(4):
            for x in (a, b):
                try:
                    x.do_handshake()
                except ssl.SSLWantReadError:
                    pass
        return a.getpeercert(True)
    f, was = tls.Fresh(ctx, str(cert), str(key)), shown()
    assert not f.look() and shown() == was
    assert tls.own(cert, key, "two.test") and f.look() and shown() != was
    now = shown()
    cert.write_text("half written")
    assert not f.look() and shown() == now
    cert.unlink()
    assert not f.look() and shown() == now


def test_the_unit_in_the_guide_and_the_container_say_what_there_is():
    """Every option they name exists."""
    root = Path(__file__).parent.parent
    if not (root / "deploy").exists():
        pytest.skip("only in the repository")
    from lcc.cli import _parser
    for line in ("start /data --name lcc.example.com --backup-to /backups", "start /data", "start x -- --second-factor --oidc /x"):
        a = _parser().parse_args(line.split())
        assert a.folder and (not a.more or a.more[0] == "--second-factor")
    guide, compose = (root / "docs/operating.md").read_text(), (root / "deploy/compose.yaml").read_text()
    assert "--backup-to /mnt/backup/lcc" in guide and '"--backup-to", "/backups"' in compose and "read_only: true" in compose
