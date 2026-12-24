"""For other programs: figures, whether the controller is well, the API
described, and alerts by mail."""

import datetime as dt
import re
import smtplib
import socketserver
import ssl
import threading
import time

import pytest
from fastapi.testclient import TestClient

from lcc import access
from lcc.alerts import Watch
from lcc.load import edit_site, load_site
from lcc.model import Mail
from lcc.server import Config, create_app
from test_access import come, ctl, quick  # noqa: F401
from test_features import root  # noqa: F401


# --- figures ------------------------------------------------------------------

@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    d = tmp_path_factory.mktemp("demo")
    with TestClient(create_app(Config(sites=d / "sites", data=d / "data", demo=True, monitor_interval=1))) as t:
        end = time.time() + 20
        while time.time() < end and "lcc_device_up" not in t.get("/api/metrics").text:
            time.sleep(0.3)
        yield t


LINE = re.compile(r'^[a-z_]+\{([a-z]+="(\\.|[^"\\])*"(,[a-z]+="(\\.|[^"\\])*")*)?\} -?[0-9.e+-]+$')


def test_prometheus_can_read_it(demo):
    r = demo.get("/api/metrics")
    assert r.headers["content-type"].startswith("text/plain; version=0.0.4")
    kind = None
    for x in r.text.splitlines():
        if x.startswith("# TYPE "):
            kind = x.split()[2]
        elif not x.startswith("#"):
            assert LINE.match(x) and x.split("{")[0] == kind, x
    names = {x.split("{")[0] for x in r.text.splitlines() if not x.startswith("#")}
    assert {"lcc_info", "lcc_device_up", "lcc_port_received_bytes_total", "lcc_internet_online", "lcc_clients", "lcc_wifi_clients", "lcc_site_seen_seconds"} <= names


def test_a_name_with_quotes_breaks_no_line():
    from lcc.figures import text
    assert text([("lcc_clients", {"network": 'a"b\\c\nd'}, 1)]).splitlines()[-1] == 'lcc_clients{network="a\\"b\\\\c\\nd"} 1'
    assert text([("lcc_clients", {}, None)]) == ""


def test_whether_it_is_well(demo):
    assert demo.get("/api/health").json() == {"ok": True, "wrong": []}
    m = demo.app.state.controller.monitor
    try:
        real, m._thread = m._thread, None
        r = demo.get("/api/health")
        assert r.status_code == 503 and r.json()["wrong"] == ["the devices are not looked at any more"]
    finally:
        m._thread = real


def test_who_may_read_them(come):   # noqa: F811
    nobody = come()
    assert nobody.get("/api/health").status_code in (200, 503) and nobody.get("/api/metrics").status_code == 401
    said, all_of_it = come("leo").get("/api/metrics"), come("root").get("/api/metrics")
    assert said.status_code == 200 and "lcc_info" in said.text and "lcc_backup_late" not in said.text and "lcc_backup_late" in all_of_it.text


def test_only_of_the_sites_somebody_may_see(come, ctl, monkeypatch):   # noqa: F811
    asked = []
    monkeypatch.setattr(ctl.monitor, "interval", 30)
    monkeypatch.setattr(ctl.monitor, "figures", lambda n: asked.append(n) or 1 / 0)
    assert come("leo").get("/api/metrics").status_code == 200 and asked == ["a"]


def test_the_api_is_described(demo):
    doc = demo.get("/api/openapi.json").json()
    there = {f"{m.upper()} {p}": x for p, ways in doc["paths"].items() for m, x in ways.items()}
    assert set(there) == set(access.ROUTES)
    assert all(x["x-lcc-right"] == access.ROUTES[k] and "Right: " in x["description"] for k, x in there.items())
    assert "security" not in there["GET /api/health"] and there["GET /api/metrics"]["security"]
    assert "example" not in str(doc["info"]) and doc["info"]["version"]


# --- by mail --------------------------------------------------------------------

class Office(socketserver.ThreadingTCPServer):
    """A mail server that keeps what it gets."""
    allow_reuse_address, daemon_threads = True, True

    def __init__(self, tls=None, offers=True):
        super().__init__(("127.0.0.1", 0), Talk)
        self.tls, self.offers, self.got, self.said = tls, offers, [], []
        threading.Thread(target=self.serve_forever, daemon=True).start()

    port = property(lambda self: self.server_address[1])


class Talk(socketserver.StreamRequestHandler):
    def handle(self):
        def say(x):
            self.wfile.write(x.encode() + b"\r\n")
        secure = False
        say("220 here")
        while line := self.rfile.readline().decode().strip():
            self.server.said.append(line.split()[0].upper())
            word = line.split()[0].upper()
            if word == "EHLO":
                say("250-here")
                if self.server.tls and self.server.offers and not secure:
                    say("250-STARTTLS")
                say("250 AUTH PLAIN")
            elif word == "STARTTLS":
                say("220 go")
                self.request = self.server.tls.wrap_socket(self.request, server_side=True)
                self.rfile, self.wfile, secure = self.request.makefile("rb"), self.request.makefile("wb", 0), True
            elif word == "AUTH":
                say("235 yes")
            elif word == "DATA":
                say("354 go")
                body = b""
                while (x := self.rfile.readline()) != b".\r\n":
                    body += x
                self.server.got.append(body.decode())
                say("250 kept")
            elif word == "QUIT":
                say("221 bye")
                return
            else:
                say("250 ok")


@pytest.fixture
def certificate(tmp_path, monkeypatch):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key, now = ec.generate_private_key(ec.SECP256R1()), dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(7)
            .not_valid_before(now - dt.timedelta(1)).not_valid_after(now + dt.timedelta(1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
            .add_extension(x509.BasicConstraints(True, None), True).sign(key, hashes.SHA256()))
    p = tmp_path / "mail.pem"
    p.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                  + cert.public_bytes(serialization.Encoding.PEM))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(p)
    return p, ctx


EVENTS = [{"kind": "new", "text": "a phone joined lan", "level": "info", "at": 0}, {"kind": "line", "text": "The internet is gone\r\nBcc: x@y", "level": "bad", "at": 60}]


def site_with(root, **mail):  # noqa: F811
    m = {"server": "localhost", "sender": "net@example.com", "to": ["it@example.com", "b@example.com"]} | mail
    return edit_site(root / "s", lambda d: (d.update(alerts={"mail": m}), d.setdefault("system", {}).update(zonename="UTC")))


def test_one_mail_for_what_comes_at_once(root):  # noqa: F811
    o = Office()
    Watch().tell(site_with(root, port=o.port, security="none"), EVENTS, 100)
    assert len(o.got) == 1
    m = o.got[0]
    assert "Subject: [demo] The internet is gone Bcc: x@y and 1 more" in m and "To: it@example.com, b@example.com" in m
    assert "\nBcc:" not in m and "1970-01-01 00:01  Internet: The internet is gone" in m


def test_with_a_password_only_encrypted(root, certificate, monkeypatch):  # noqa: F811
    pem, ctx = certificate
    o = Office(ctx)
    site = site_with(root, port=o.port, user="net", password="pw")
    w = Watch()
    w.tell(site, EVENTS, 100)                       # nobody vouches for it
    assert o.got == [] and "AUTH" not in o.said and len(w.waiting["demo", "mail"]) == 2
    monkeypatch.setenv("SSL_CERT_FILE", str(pem))
    w.tell(site, [], 130)
    assert len(o.got) == 1 and o.said.index("STARTTLS") < o.said.index("AUTH") and w.waiting["demo", "mail"] == []
    # One that says it cannot encrypt does not get the password either.
    plain = Office()
    with pytest.raises(smtplib.SMTPException):
        w.mail(Mail(server="localhost", port=plain.port, sender="a@b", to=["c@d"], user="x", password="y"), "s", "t")
    assert "AUTH" not in plain.said


def test_one_way_down_does_not_hold_the_other(root):  # noqa: F811
    site_with(root)
    site = edit_site(root / "s", lambda d: d["alerts"].update(webhook="http://x/y"))
    web, mail = [], []

    def broken(*a):
        raise OSError("gone")
    w = Watch(broken, lambda m, s, t: mail.append(s))
    w.tell(site, EVENTS, 100)
    assert len(mail) == 1 and len(w.waiting["demo", "webhook"]) == 2
    w.send = lambda url, m: web.append(m["message"])
    w.tell(site, [], 200)
    assert len(web) == 2 and len(mail) == 1


@pytest.mark.parametrize("bad", [{"to": []}, {"to": ["a@b, c@d"]}, {"to": ["a@b\nBcc: c@d"]}, {"sender": "x"}, {"user": "x"},
                                 {"user": "x", "password": "y", "security": "none"}, {"server": "a b"}])
def test_what_is_refused(root, bad):  # noqa: F811
    with pytest.raises(ValueError):
        site_with(root, **bad)
    assert load_site(root / "s").alerts.mail is None


def test_mails_and_messages_in_german(root):  # noqa: F811
    from lcc.alerts import as_mail, message
    site = site_with(root)
    events = [{"at": 1750000000, "kind": "line", "level": "bad", "text": "The internet is gone"},
              {"at": 1750000300, "kind": "line", "level": "good", "text": "The internet is back after 5 min"}]
    assert as_mail(site, events)[0] == "[demo] The internet is gone and 1 more"
    site = edit_site(root / "s", lambda d: d["alerts"].update(language="de"))
    subject, text = as_mail(site, events)
    assert subject == "[demo] Das Internet ist weg und 1 weitere"
    assert text.splitlines()[1] == "15.06.2025 15:11  Internet: Das Internet ist wieder da, nach 5 min"
    assert message(site, events[0])["message"] == "Das Internet ist weg" and message(site, events[0] | {"kind": "new", "text": "x"})["title"] == "Neues Gerät"
