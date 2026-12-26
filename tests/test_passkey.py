"""Signing in with a passkey (lcc.passkey), with a device made up in here, and
what somebody could try with it. The page with a browser's own: test_next.py."""
import hashlib
import json
import secrets
import shutil
import sqlite3
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from fastapi.testclient import TestClient

from lcc import access, passkey
from lcc.passkey import b64
from lcc.server import Config, create_app

DEMO = Path(__file__).parent.parent / "examples" / "demo"
US, WORD = "https://lcc.example", "long-enough-password"


class Device:
    """A phone that makes a passkey and signs with it."""
    def __init__(self, key=None, count=0):
        self.key, self.count, self.id = key or ec.generate_private_key(ec.SECP256R1()), count, secrets.token_bytes(32)

    def said(self, kind, question, origin, **more):
        return json.dumps({"type": kind, "challenge": question, "origin": origin, "crossOrigin": False} | more).encode()

    def data(self, host, flags, count):
        return hashlib.sha256(host.encode()).digest() + bytes([flags]) + count.to_bytes(4, "big")

    def make(self, question, origin=US, host="lcc.example", flags=0x45, kind="webauthn.create", **more):
        der = self.key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        data = self.data(host, flags, self.count) + bytes(16) + len(self.id).to_bytes(2, "big") + self.id + b"\xa0"
        return {"id": b64(self.id), "client": b64(self.said(kind, question, origin, **more)), "device": b64(data), "key": b64(der)}

    def sign(self, question, origin=US, host="lcc.example", flags=5, kind="webauthn.get", key=None, **more):
        said, data = self.said(kind, question, origin, **more), self.data(host, flags, self.count)
        key, what = key or self.key, data + hashlib.sha256(said).digest()
        if isinstance(key, ed25519.Ed25519PrivateKey):
            sig = key.sign(what)
        elif isinstance(key, rsa.RSAPrivateKey):
            sig = key.sign(what, padding.PKCS1v15(), hashes.SHA256())
        else:
            sig = key.sign(what, ec.ECDSA(hashes.SHA256()))
        return {"id": b64(self.id), "client": b64(said), "device": b64(data), "signature": b64(sig)}


@pytest.fixture
def app(tmp_path):
    shutil.copytree(DEMO, tmp_path / "s" / "demo")
    app = create_app(Config(sites=tmp_path / "s"))
    acc = app.state.controller.accounts
    acc.put("kim", {"*": "everything"}, WORD)
    acc.put("ben", {"*": "look"}, WORD)
    return app


def client(app, token=None):
    c = TestClient(app, base_url=US, headers={"origin": US})
    if token:
        c.headers["Authorization"] = f"Bearer {token}"
    return c


def signed_in(app, name="kim"):
    return client(app, client(app).post("/api/login", json={"name": name, "password": WORD}).json()["token"])


def question(c):
    return c.post("/api/me/passkeys/new", json={"password": WORD}).json()["question"]


def add(c, d, **more):
    return c.post("/api/me/passkeys", json={"label": "My phone", "answer": d.make(question(c), **more)})


def enter(app, d, **more):
    c = client(app)
    return c.post("/api/login/passkey", json={"answer": d.sign(c.post("/api/login/passkey/new").json()["question"], **more)})


@pytest.mark.parametrize("key", [None, ed25519.Ed25519PrivateKey.generate(), rsa.generate_private_key(public_exponent=65537, key_size=2048)])
def test_in_with_a_passkey(app, key):
    assert client(app).get("/api/login/ways").json()["passkey"] is False
    c, d = signed_in(app), Device(key)
    assert [p["label"] for p in add(c, d).json()] == ["My phone"]
    assert client(app).get("/api/login/ways").json()["passkey"] is True
    got = enter(app, d)
    assert got.status_code == 200, got.text
    me = client(app, got.json()["token"]).get("/api/me").json()
    assert me["name"] == "kim" and me["passkeys"] == 1
    assert c.get("/api/me/passkeys").json()[0]["used"]
    log = client(app, got.json()["token"]).get("/api/record").json()
    assert any(r["what"] == "POST /api/login/passkey" and r["user"] == "kim" for r in log)
    assert c.delete(f"/api/me/passkeys/{b64(d.id)}").status_code == 200
    assert enter(app, d).status_code == 401


def test_only_with_the_password_and_only_ones_own(app):
    c, d = signed_in(app), Device()
    assert c.post("/api/me/passkeys/new", json={"password": "something else"}).status_code == 401
    assert client(app).post("/api/me/passkeys/new", json={"password": WORD}).status_code == 401
    q, ben = question(c), signed_in(app, "ben")
    assert ben.post("/api/me/passkeys", json={"label": "", "answer": d.make(q)}).status_code == 422   # asked for kim
    assert add(c, d).status_code == 200
    assert add(ben, d).status_code == 422                                         # known, and kim's
    assert ben.delete(f"/api/me/passkeys/{b64(d.id)}").status_code == 404
    for _ in range(passkey.EACH - 1):
        assert add(c, Device()).status_code == 200
    assert "the most" in add(c, Device()).text


@pytest.mark.parametrize("bent", [
    {"origin": "https://lcc.example.evil"}, {"host": "evil"}, {"flags": 0x41}, {"flags": 0x44}, {"flags": 5}, {"kind": "webauthn.get"}, {"crossOrigin": True}])
def test_what_does_not_become_a_passkey(app, bent):
    assert add(signed_in(app), Device(), **bent).status_code == 422


@pytest.mark.parametrize("bent", [
    {"origin": "https://lcc.example.evil"}, {"host": "evil"}, {"flags": 1}, {"flags": 4}, {"kind": "webauthn.create"}, {"crossOrigin": True},
    {"key": ec.generate_private_key(ec.SECP256R1())}])
def test_what_lets_nobody_in(app, bent):
    d = Device()
    add(signed_in(app), d)
    assert enter(app, d, **bent).status_code == 401
    assert enter(app, d).status_code == 200


def test_an_answer_works_once_and_a_copy_is_noticed(app, monkeypatch):
    d, c = Device(count=5), client(app)
    add(signed_in(app), d)
    assert enter(app, d).status_code == 401                                       # the counter stood still
    d.count = 6
    answer = d.sign(c.post("/api/login/passkey/new").json()["question"])
    assert c.post("/api/login/passkey", json={"answer": answer}).status_code == 200
    assert "too long" in c.post("/api/login/passkey", json={"answer": answer}).text
    d.count = 7
    late = c.post("/api/login/passkey/new").json()["question"]
    now = passkey.time.time()
    monkeypatch.setattr(passkey.time, "time", lambda: now + passkey.WAIT + 1)
    assert "too long" in c.post("/api/login/passkey", json={"answer": d.sign(late)}).text


def test_nonsense(app):
    c, d = client(app), Device()
    add(signed_in(app), d)
    q = c.post("/api/login/passkey/new").json()["question"]
    fine = d.sign(q)
    for bad in ({}, {"id": fine["id"]}, fine | {"client": "%%"}, fine | {"client": b64(b"[]")}, fine | {"client": b64(b"\xff")},
                fine | {"device": b64(b"short")}, fine | {"signature": ""}, fine | {"id": "nobody"}):
        assert c.post("/api/login/passkey", json={"answer": bad}).status_code == 401, bad
    small = Device(ec.generate_private_key(ec.SECP384R1()))
    assert "not known here" in add(signed_in(app), small).text


def test_an_address_of_numbers_has_none(app):
    c = signed_in(app)
    c.headers["origin"] = "https://192.0.2.1"
    assert "a name and HTTPS" in add(c, Device(), origin="https://192.0.2.1").text


def test_it_counts_as_the_second_factor(app):
    d, ctl = Device(), app.state.controller
    add(signed_in(app), d)
    ctl.cfg.second_factor = True
    assert client(app, enter(app, d).json()["token"]).get("/api/sites").status_code == 200
    # The password alone opens nothing, and above all adds no other factor.
    c = signed_in(app)
    assert c.get("/api/me").json()["factor_needed"] is True
    for path in ("factor", "passkeys/new"):
        assert "with your passkey" in c.post(f"/api/me/{path}", json={"password": WORD}).text
    assert signed_in(app, "ben").post("/api/me/factor", json={"password": WORD}).status_code == 200


def test_a_lost_phone_and_a_deleted_account(app):
    acc, d, b = app.state.controller.accounts, Device(), Device()
    c = signed_in(app)
    add(c, d)
    add(signed_in(app, "ben"), b)
    assert c.delete("/api/users/ben/factor").status_code == 200
    assert enter(app, b).status_code == 401
    assert c.delete("/api/users/ben/factor").status_code == 404
    acc.put("ann", {"*": "everything"}, WORD)
    acc.drop("kim")
    acc.put("kim", {"*": "look"}, WORD)                                           # somebody else of that name
    assert enter(app, d).status_code == 401


def test_the_way_back_takes_them_out(tmp_path):
    db = sqlite3.connect(tmp_path / "a.db")
    for step in access.STEPS:
        db.executescript(step)
    for step in reversed(access.BACK):
        db.executescript(step)
    assert not db.execute("select 1 from sqlite_master where name = 'passkeys'").fetchone()
