"""The company's own login (lcc.oidc) against a made-up one, and what somebody
could try with it. And the second factor for accounts with a password."""
import base64
import hashlib
import hmac
import json
import shutil
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from fastapi.testclient import TestClient

from lcc import access, factor, oidc
from lcc.server import Config, create_app

DEMO = Path(__file__).parent.parent / "examples" / "demo"
US = "https://testserver"
b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")                     # noqa: E731
num = lambda n: b64(n.to_bytes((n.bit_length() + 7) // 8))                           # noqa: E731
RSA = [rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2)]
EC = ec.generate_private_key(ec.SECP256R1())


class Office:
    """A login server. What it says can be bent for a test."""
    def __init__(self):
        self.claims, self.head, self.key, self.kid, self.alg = {}, {}, RSA[0], "one", "RS256"
        self.codes, self.asked, self.info, self.about, self.us = {}, [], None, {}, US
        self.keys = [self.jwk(RSA[0], "one")]
        office = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def say(self, what, status=200):
                raw = json.dumps(what).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                office.asked.append(self.path)
                if self.path.endswith("openid-configuration"):
                    self.say({"issuer": office.url, "authorization_endpoint": office.url + "/auth", "token_endpoint": office.url + "/token",
                              "jwks_uri": office.url + "/keys", "userinfo_endpoint": office.url + "/me"} | office.about)
                elif self.path.startswith("/auth?"):              # nobody has to type anything here
                    q = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
                    office.codes[code := f"code{len(office.asked)}"] = q
                    self.send_response(302)
                    self.send_header("Location", f"{q['redirect_uri']}?code={code}&state={q['state']}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif self.path == "/keys":
                    self.say({"keys": office.keys})
                elif self.path == "/me" and self.headers["Authorization"] == "Bearer theirs":
                    self.say(office.info)

            def do_POST(self):
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
                q = office.codes.pop(form.get("code"), None)
                ok = q and self.headers["Authorization"] == "Basic " + base64.b64encode(b"lcc:s%26cret").decode() \
                    and form["redirect_uri"] == q["redirect_uri"] == office.us + "/api/oidc/back" \
                    and b64(hashlib.sha256(form["code_verifier"].encode()).digest()) == q["code_challenge"]
                self.say({"id_token": office.token(q["nonce"]), "access_token": "theirs"} if ok else {"error": "invalid_grant"}, 200 if ok else 400)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @staticmethod
    def jwk(key, kid, **more):
        n = key.public_key().public_numbers()
        if isinstance(key, ec.EllipticCurvePrivateKey):
            return {"kty": "EC", "crv": "P-256", "kid": kid, "x": b64(n.x.to_bytes(32)), "y": b64(n.y.to_bytes(32))} | more
        return {"kty": "RSA", "kid": kid, "use": "sig", "n": num(n.n), "e": num(n.e)} | more

    def token(self, nonce):
        now = time.time()
        claims = {"iss": self.url, "aud": "lcc", "sub": "u-1", "iat": now, "exp": now + 300, "nonce": nonce, "preferred_username": "anna",
                  "groups": ["network-admins", "people"], "amr": ["pwd", "otp"]} | self.claims
        claims = {k: v for k, v in claims.items() if v is not None}
        said = f"{b64(json.dumps({'alg': self.alg, 'kid': self.kid} | self.head).encode())}.{b64(json.dumps(claims).encode())}"
        if self.alg == "none":
            return said + "."
        if self.alg == "HS256":                          # signed with what everybody can read
            pem = RSA[0].public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            return f"{said}.{b64(hmac.new(pem, said.encode(), hashlib.sha256).digest())}"
        if self.alg == "ES256":
            r, s = utils.decode_dss_signature(EC.sign(said.encode(), ec.ECDSA(hashes.SHA256())))
            return f"{said}.{b64(r.to_bytes(32) + s.to_bytes(32))}"
        return f"{said}.{b64(self.key.sign(said.encode(), padding.PKCS1v15(), hashes.SHA256()))}"


@pytest.fixture
def office():
    o = Office()
    yield o
    o.server.shutdown()


@pytest.fixture
def start(tmp_path, office, monkeypatch):
    monkeypatch.setitem(access.SCRYPT, "n", 2 ** 4)
    for n in ("a", "b"):
        shutil.copytree(DEMO, tmp_path / "sites" / n)

    def make(kw={}, **more):
        f = tmp_path / "oidc.yml"
        f.write_text(json.dumps({"issuer": office.url, "client_id": "lcc", "client_secret": "s&cret", "url": US,
                                 "rights": {"network-admins": {"*": "everything"}, "a-people": {"a": "everyday"}, "all-look": {"a": "look", "b": "look"}}} | more))
        return create_app(Config(tmp_path / "sites", data=tmp_path / "data", monitor_interval=0, oidc=f, **kw))
    return make


def browser(app):
    return TestClient(app, base_url=US, follow_redirects=False)


def sign_in(c, office, **ask):
    """All the way around. Answers with where the browser ends up."""
    r = c.get("/api/oidc/login")
    assert r.status_code == 303, r.text
    if not r.headers["location"].startswith(office.url + "/auth"):
        return r.headers["location"]
    q = {k: v[0] for k, v in parse_qs(urlsplit(r.headers["location"]).query).items()}
    assert q["code_challenge_method"] == "S256" and q["client_id"] == "lcc" and "openid" in q["scope"].split()
    code = f"code{len(office.asked)}"
    office.codes[code] = q
    r = c.get("/api/oidc/back", params={"code": code, "state": q["state"]} | ask)
    return r.headers["location"]


def come_in(c, office):
    assert sign_in(c, office) == US + "/next/#in"
    r = c.post("/api/oidc/in")
    assert r.status_code == 200, r.text
    c.headers["Authorization"] = f"Bearer {r.json()['token']}"
    return r.json()


def said(where):
    from urllib.parse import unquote
    assert "/next/#not-in/" in where, where
    return unquote(where.split("#not-in/")[1])


# --- coming in ---------------------------------------------------------------------

def test_somebody_from_the_company_comes_in(start, office):
    app = start()
    c = browser(app)
    assert c.get("/api/sites").status_code == 401                      # nobody made an account, and still nobody is let in
    assert c.get("/api/login/ways").json() == {"company": "Company login", "password": False, "passkey": False}
    got = come_in(c, office)
    assert 0 < got["until"] - time.time() <= 12 * 3600
    me = c.get("/api/me").json()
    assert me["name"] == "anna" and me["company"] and me["controller"] and len(c.get("/api/sites").json()) == 2
    assert c.post("/api/oidc/in").status_code == 401                   # each login once
    assert app.state.controller.accounts.record()[0]["what"] == "POST /api/oidc/in"


def test_what_they_may_follows_the_groups(start, office):
    app = start()
    c = browser(app)
    office.claims = {"groups": ["a-people", "all-look"]}
    come_in(c, office)
    assert c.get("/api/me").json()["rights"] == {"a": "everyday", "b": "look"}
    assert c.post("/api/sites/a/bootstrap", json={}).status_code == 403
    # Moved to other work: the next login takes it away, and the old session has no more either.
    office.claims = {"groups": ["all-look"]}
    other = browser(app)
    come_in(other, office)
    assert c.get("/api/me").json()["rights"] == {"a": "look", "b": "look"}
    office.claims = {"groups": ["people"]}
    assert "none of your groups" in said(sign_in(browser(app), office))
    office.claims = {"groups": None}
    office.info = {"sub": "somebody else", "groups": ["network-admins"]}
    assert "which groups" in said(sign_in(browser(app), office))
    office.info = {"sub": "u-1", "groups": ["network-admins"]}          # some tell it only when asked
    come_in(other, office)
    assert other.get("/api/me").json()["controller"]


@pytest.mark.parametrize("bend, words", [
    ({"claims": {"aud": "other"}}, "another program"),
    ({"claims": {"aud": ["lcc", "other"]}}, "another program"),
    ({"claims": {"azp": "other"}}, "another program"),
    ({"claims": {"iss": "https://evil.example"}}, "somebody else"),
    ({"claims": {"exp": 1}}, "too old"),
    ({"claims": {"exp": None}}, "too old"),
    ({"claims": {"iat": time.time() + 9999}}, "future"),
    ({"claims": {"nonce": "x"}}, "another login"),
    ({"claims": {"sub": None}}, "who you are"),
    ({"claims": {"preferred_username": "<b>x"}}, "cannot be a name"),
    ({"alg": "none"}, "not taken"),
    ({"alg": "HS256"}, "not taken"),
    ({"head": {"crit": ["x"]}}, "not taken"),
    ({"key": RSA[1]}, "signature"),
    ({"kid": "two"}, "nobody knows the key"),
    ({"about": {"issuer": "https://evil.example"}}, "calls itself"),
    ({"about": {"token_endpoint": "http://office.example/token"}}, "https://"),
    ({"about": {"jwks_uri": "file:///etc/passwd"}}, "https://"),
    ({"about": {"authorization_endpoint": "javascript:alert(1)"}}, "https://"),
])
def test_what_is_not_believed(start, office, bend, words):
    c = browser(start())
    for k, v in bend.items():
        setattr(office, k, v)
    assert words in said(sign_in(c, office))
    assert c.post("/api/oidc/in").status_code == 401 and c.get("/api/sites").status_code == 401


def test_a_new_key_and_another_kind_of_key(start, office):
    app = start()
    come_in(browser(app), office)
    app.state.controller.company._keys = (time.time() - 60, app.state.controller.company._keys[1])
    office.key, office.kid, office.keys = RSA[1], "two", [office.jwk(RSA[1], "two")]
    come_in(browser(app), office)
    app.state.controller.company._keys = (time.time() - 60, app.state.controller.company._keys[1])
    office.alg, office.kid, office.keys = "ES256", "three", [office.jwk(RSA[1], "three"), office.jwk(EC, "three")]
    come_in(browser(app), office)


def test_a_login_belongs_to_the_browser_that_began_it(start, office):
    """Otherwise somebody could sign another one in as themselves with a link."""
    app = start()
    mine, theirs = browser(app), browser(app)
    r = mine.get("/api/oidc/login")
    q = {k: v[0] for k, v in parse_qs(urlsplit(r.headers["location"]).query).items()}
    assert "HttpOnly" in r.headers["set-cookie"] and "Secure" in r.headers["set-cookie"] and "samesite=lax" in r.headers["set-cookie"].lower()
    office.codes["c"] = q
    assert "another browser" in said(theirs.get("/api/oidc/back", params={"code": "c", "state": q["state"]}).headers["location"])
    assert "another browser" in said(mine.get("/api/oidc/back", params={"code": "c", "state": "guessed"}).headers["location"])
    assert "c" in office.codes                                          # neither got as far as asking
    assert "access_denied" in said(sign_in(mine, office, error="access_denied"))


def test_a_second_factor_can_be_demanded(start, office):
    c = browser(start(second_factor=True))
    for amr in (["pwd"], None, "otp"):
        office.claims = {"amr": amr}
        assert "second factor" in said(sign_in(c, office))
    office.claims = {"amr": ["pwd", "mfa"]}
    come_in(c, office)
    c = browser(start(second_factor=True, acr=["gold"]))
    assert "second factor" in said(sign_in(c, office))
    office.claims = {"acr": "gold"}
    come_in(c, office)


def test_a_name_that_is_taken(start, office):
    app = start()
    acc = app.state.controller.accounts
    acc.put("anna", {"*": "everything"}, "annas-own-password")
    assert "another account" in said(sign_in(browser(app), office))
    acc.put("root", {"*": "everything"}, "root-has-everything")
    acc.drop("anna")
    come_in(c := browser(app), office)
    office.claims = {"sub": "u-2"}                                      # the name was given to somebody else there
    assert "another account" in said(sign_in(browser(app), office))
    office.claims = {"preferred_username": "anna.b@office.example"}     # the same person under a new one
    come_in(browser(app), office)
    assert [u["name"] for u in acc.users()] == ["anna.b@office.example", "root"] and c.get("/api/me").status_code == 401
    root = browser(app)
    root.headers["Authorization"] = "Bearer " + root.post("/api/login", json={"name": "root", "password": "root-has-everything"}).json()["token"]
    assert root.put("/api/users/anna.b@office.example", json={"rights": {"*": "look"}}).status_code == 422
    assert root.delete("/api/users/anna.b@office.example").status_code == 200


def test_who_left_the_company_is_nobody_after_a_while(start, office):
    app = start()
    acc, c = app.state.controller.accounts, browser(app)
    come_in(c, office)
    c.headers["Authorization"] = "Bearer " + c.post("/api/tokens", json={"label": "script"}).json()["token"]
    assert c.get("/api/me").status_code == 200
    acc._do("update users set seen = ?", int(time.time()) - access.STALE - 10)
    assert c.get("/api/me").status_code == 401 and acc.person("anna") is None


def test_the_company_does_not_answer(start, office):
    c = browser(start())
    office.server.shutdown(), office.server.server_close()
    assert "does not answer" in said(sign_in(c, office))


def test_settings_that_make_no_sense(tmp_path):
    good = {"issuer": "https://a.example", "client_id": "x", "url": "https://b.example", "rights": {"g": {"*": "look"}}}
    oidc.Settings.model_validate(good)
    for bad in ({"issuer": "http://a.example"}, {"url": "b.example"}, {"rights": {}}, {"rights": {"g": {"*": "boss"}}}, {"hours": 0}, {"client": "x"}):
        with pytest.raises(ValueError):
            oidc.Settings.model_validate(good | bad)


# --- the second factor ---------------------------------------------------------------

@pytest.fixture
def local(tmp_path, monkeypatch):
    monkeypatch.setitem(access.SCRYPT, "n", 2 ** 4)
    shutil.copytree(DEMO, tmp_path / "sites" / "a")

    def make(**kw):
        app = create_app(Config(tmp_path / "sites", data=tmp_path / "data", monitor_interval=0, **kw))
        app.state.controller.accounts.put("root", {"*": "everything"}, PW["root"])
        app.state.controller.accounts.put("eve", {"a": "everyday"}, PW["eve"])
        return app
    return make


PW = {"root": "root-has-everything", "eve": "eve-does-everyday-things"}


def enter(app, name="eve", **code):
    c = TestClient(app)
    r = c.post("/api/login", json={"name": name, "password": PW[name]} | code)
    if "token" in r.json():
        c.headers["Authorization"] = f"Bearer {r.json()['token']}"
    return c, r


def test_the_codes_are_those_of_the_standard():
    secret = base64.b32encode(b"12345678901234567890").decode()         # RFC 6238, the last six of its eight digits
    for at, code in ((59, "287082"), (1111111109, "081804"), (20000000000, "353130")):
        assert factor.code(secret, at // 30) == code and factor.fits(secret, code, 0, at) and factor.fits(secret, code, 0, at + 30)
        assert not factor.fits(secret, code, 0, at + 90) and not factor.fits(secret, code, at // 30, at)


def test_setting_one_up_and_using_it(local, monkeypatch):
    app = local()
    now = [time.time()]
    monkeypatch.setattr(factor.time, "time", lambda: now[0])
    c, _ = enter(app)
    assert c.post("/api/me/factor", json={"password": "not-hers-at-all"}).status_code == 401
    got = c.post("/api/me/factor", json={"password": PW["eve"]}).json()
    code = lambda: factor.code(got["secret"], int(now[0] // 30))        # noqa: E731
    assert "<svg" in got["qr"] and enter(app)[1].json().get("token")     # counts only once a code was given
    assert c.post("/api/me/factor/confirm", json={"code": "000000" if code() != "000000" else "111111"}).status_code == 422
    spare = c.post("/api/me/factor/confirm", json={"code": code()}).json()["spare"]
    assert len(set(spare)) == 10 and c.get("/api/me").json()["factor"]
    assert enter(app)[1].json() == {"code": True}
    assert enter(app, code=code())[1].status_code == 401                 # used a moment ago
    now[0] += 30
    assert enter(app, code=f"{code()[:3]} {code()[3:]}")[1].json()["token"]
    assert enter(app, code=spare[0].upper())[1].json()["token"] and enter(app, code=spare[0])[1].status_code == 401
    raw = app.state.controller.accounts._all("select factor from users where name = 'eve'")[0][0]
    assert not any(x in raw for x in spare)
    assert c.post("/api/me/factor", json={"password": PW["eve"]}).status_code == 422
    assert c.post("/api/me/factor/off", json={"password": PW["eve"], "code": spare[1]}).json() == {"ok": True}
    assert enter(app)[1].json()["token"]


def test_codes_cannot_be_tried_through(local):
    app = local()
    acc = app.state.controller.accounts
    secret = acc.factor_new("eve")
    acc.factor_on("eve", factor.code(secret, int(time.time() // 30)))
    for _ in range(5):
        assert enter(app, code="zzzzzz")[1].status_code == 401
    assert enter(app, code="zzzzzz")[1].status_code == 429
    root, _ = enter(app, "root")
    assert next(u for u in root.get("/api/users").json() if u["name"] == "eve")["factor"]
    assert root.delete("/api/users/eve/factor").status_code == 200 and root.delete("/api/users/eve/factor").status_code == 404


def test_everybody_needs_one(local):
    app = local(second_factor=True)
    c, _ = enter(app)
    assert c.get("/api/me").json()["factor_needed"] and c.get("/api/sites").status_code == 403 and c.get("/api/sites/a").status_code == 403
    assert c.post("/api/tokens", json={"label": "around it"}).status_code == 403
    secret = c.post("/api/me/factor", json={"password": PW["eve"]}).json()["secret"]
    assert c.post("/api/me/factor/confirm", json={"code": factor.code(secret, int(time.time() // 30))}).status_code == 200
    assert c.get("/api/sites").status_code == 200 and not c.get("/api/me").json()["factor_needed"]


def test_an_older_database_is_taken_along(tmp_path, monkeypatch):
    import sqlite3
    monkeypatch.setitem(access.SCRYPT, "n", 2 ** 4)
    db = sqlite3.connect(tmp_path / "accounts.db")
    db.executescript(access.SCHEMA + "pragma user_version = 1;")
    db.execute("insert into users values ('root', ?, ?, 1)", (access.pack(PW["root"]), '{"*": "everything"}'))
    db.commit(), db.close()
    acc = access.Accounts(tmp_path / "accounts.db")
    assert acc.login("root", PW["root"], "x")["token"] and acc.users()[0]["factor"] is False and (tmp_path / "accounts.db.v1").exists()
