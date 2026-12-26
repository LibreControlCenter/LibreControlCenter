"""What a site, a download, a device or somebody at the Wi-Fi may not do to a router
or to this controller, and that it stays that way."""
import asyncio
import copy
import io
import json
import re
import socket
import ssl
import subprocess
import threading
import time
import types
import typing
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace as N

import pytest
from pydantic import BaseModel, ValidationError
from ruamel.yaml import YAML

from lcc import access, attacks, credentials, doc as sitedoc, fetched, heard, model, month, monitor, paper, render, signed_in, state
from lcc.access import Accounts
from lcc.load import load_facts
from lcc.store import Store
from test_boundary import DEMO, site
from test_monitor import ap_snap, gw_snap

ROOT = Path(__file__).parents[1]


# --- a site ------------------------------------------------------------------------------

def models(of=model.Site, seen=None):
    seen = seen if seen is not None else {}
    if of in seen:
        return seen
    seen[of] = True

    def inside(t):
        for x in typing.get_args(t):
            yield from inside(x)
        if isinstance(t, type) and issubclass(t, BaseModel):
            yield t
    for f in of.model_fields.values():
        for m in inside(f.annotation):
            models(m, seen)
    return seen


def test_every_part_of_a_site_looks_for_line_breaks():
    """A model that is not Strict would take them without a word."""
    loose = [m.__name__ for m in models() if not issubclass(m, model.Strict)]
    assert not loose
    # The ones that may have several lines, and who has looked at where those end up.
    assert {m.__name__ for m in models() if m._several_lines} == {"Section"}
    assert {(m.__name__, f) for m in models() for f in m.model_fields if f in model.LINES} == {("Welcome", "text"), ("Client", "note"), ("Fine", "note"), ("OwnFile", "content")}


def strings(node, path=()):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from strings(v, (*path, k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from strings(v, (*path, i))
    elif isinstance(node, str):
        yield path


def put(node, path, value):
    for p in path[:-1]:
        node = node[p]
    node[path[-1]] = value


def raw():
    got = []
    site(lambda x: got.append(copy.deepcopy(x)))
    return got[0]


@pytest.mark.parametrize("bad", ["\noption x 'y'", "\r", "\x00", "\x1b[2J"])
def test_no_line_break_gets_in_anywhere(bad):
    """Every text of the example, one after the other."""
    whole, took = raw(), []
    for path in strings(whole):
        if path[-1] in model.LINES and bad.startswith("\n"):
            continue
        x = copy.deepcopy(whole)
        old = x
        for p in path:
            old = old[p]
        put(x, path, old + bad)
        try:
            model.Site.model_validate(x)
            took.append(path)
        except ValidationError:
            pass
    assert not took


@pytest.mark.parametrize("where, bad", [
    (("networks", 0, "dhcp", "leasetime"), "12h,x"), (("system", "ntp_servers"), ["a b"]), (("dns", "domain"), "a b"), (("dns", "servers"), ["1.1.1.1 x"]),
    (("integrations", "homeassistant", "topic_prefix"), "a/#"), (("integrations", "homeassistant", "topic_prefix"), "a b"), (("integrations", "homeassistant", "mqtt_tls"), "a\" b"),
    (("packages", "gateway", "install"), ["--allow-untrusted"]), (("packages", "gateway", "install"), ["a;reboot"]), (("access", "root_password_hash"), "x:0:0")])
def test_what_is_part_of_a_command_or_a_line_is_one_word(where, bad):
    x = raw()
    if where[-1] == "leasetime":
        x["networks"][0]["dhcp"] = dict(x["networks"][0].get("dhcp") or {})
    x.setdefault(where[0], {}) if isinstance(where[0], str) else None
    put(x, where, bad)
    with pytest.raises(ValidationError):
        model.Site.model_validate(x)


def test_everyday_reaches_only_what_it_is_for():
    """Every section and every list of a site that is not on the list goes too far, also one that is new."""
    for s in sitedoc.SECTIONS - access.EVERYDAY.keys():
        assert access.beyond([{"section": s, "op": "changed", "fields": [{"field": "x"}]}]) == [s]
    for c in sitedoc.COLLECTIONS.keys() - access.EVERYDAY.keys():
        for op in ("added", "removed", "changed", "reordered"):
            assert access.beyond([{"collection": c, "op": op, "fields": []}])
    assert access.beyond([{"secret": "x", "op": "changed"}])
    fields = set(model.Client.model_fields) - access.EVERYDAY["clients"]
    for f in fields:
        assert access.beyond([{"collection": "clients", "key": "a", "op": "changed", "fields": [{"field": f}]}]), f
    assert fields                                   # there are some


def test_the_broker_with_a_certificate():
    def tls(x):
        x["integrations"]["homeassistant"]["mqtt_tls"] = "broker.example"
        x["packages"]["gateway"]["install"] += ["mosquitto-client-nossl"]
    s = site(tls)
    files = {f.dest: f.content for f in render.render(s, "gw", load_facts(DEMO).get("gw"))}
    said = files["/etc/lcc/mqtt/mosquitto_pub"]
    assert "-h broker.example\n" in said and "--cafile /etc/ssl/certs/ca-certificates.crt\n" in said and "--insecure" not in said
    install, remove = render.packages(s, "gateway")
    assert {"mosquitto-client-ssl", "ca-bundle"} <= set(install) and "mosquitto-client-nossl" not in install and "mosquitto-client-nossl" in remove


# --- downloads ----------------------------------------------------------------------------

def test_https_does_not_end_without_encryption():
    ask = fetched.urllib.request.Request("https://lists.example/x")
    with pytest.raises(urllib.error.URLError, match="without encryption"):
        fetched._Closed().redirect_request(ask, io.BytesIO(), 302, "", {}, "http://lists.example/x")
    assert fetched._Closed().redirect_request(ask, io.BytesIO(), 302, "", {}, "https://other.example/x").full_url == "https://other.example/x"


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://x/y", "/etc/passwd", "FILE:///etc/passwd"])
def test_only_the_web_is_fetched(url):
    with pytest.raises(ValueError):
        fetched.opened(url, 1)


def test_nor_does_a_server_lead_to_a_file():
    class Away(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "file:///etc/passwd")
            self.end_headers()

        def log_message(self, *a):
            pass
    http = HTTPServer(("127.0.0.1", 0), Away)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    try:
        with pytest.raises(urllib.error.HTTPError):
            fetched.opened(f"http://127.0.0.1:{http.server_port}/", 5)
    finally:
        http.shutdown()


def test_what_the_images_are_made_of_is_fixed():
    for name in ("requirements.txt", "requirements-build.txt"):
        text = re.sub(r"\\\n\s*", " ", (ROOT / name).read_text())
        lines = [x for x in text.splitlines() if x.strip() and not x.startswith("#")]
        assert lines and all("==" in x and "--hash=sha256:" in x for x in lines), name
    pinned = re.findall(r"# (?:sha256|archive) [0-9a-f]{64}$|# commit [0-9a-f]{40}$", (ROOT / "requirements.yml").read_text(), re.M)
    assert len(pinned) == 3 and "sha256sum -c" in (ROOT / "tools/collection.sh").read_text()
    assert all(c.get("version", "").count(".") == 2 for c in YAML(typ="safe").load((ROOT / "requirements.yml").read_text())["collections"])
    for f in ("addon/Dockerfile", "deploy/Dockerfile"):
        text = (ROOT / f).read_text()
        assert "--require-hashes" in text and "tools/collection.sh" in text, f
        assert not [x for x in text.splitlines() if "pip install" in x and "--require-hashes" not in x and "--no-build-isolation" not in x], f


# --- the page -----------------------------------------------------------------------------

def test_a_paper_runs_nothing():
    for text in (paper.__loader__.get_source("lcc.paper"), month.__loader__.get_source("lcc.month")):
        assert "default-src 'none'; style-src 'unsafe-inline'" in text


def test_a_link_with_a_token_does_not_sign_somebody_out():
    """A link from somebody else would make whoever follows it work as them."""
    text = (ROOT / "src/lcc/web/next/store.js").read_text()
    assert "spare" in text and re.search(r"spare", text[text.index("401"):])


# --- a device in other hands, and whoever is near ------------------------------------------

def station(**x):
    return {"mac": "02:00:00:00:00:99", "signal": -50, "rx": 1, "tx": 1, **x}


def test_whoever_only_says_a_name_at_the_wifi_is_not_signed_in(monkeypatch):
    """Before the RADIUS server has said yes, hostapd has the name a device gave itself."""
    s = ap_snap(time.time())
    s["wifi"] = [{"iface": "phy0-ap0", "ssid": "Demo-Visitors", "band": "2g", "channel": 1, "stations": [
        station(user="ben", authorized=False), station(mac="02:00:00:00:00:98", user="ben", authorized=True)]}]
    got = heard.checked(s, False)
    assert [x["mac"] for x in got["wifi"][0]["stations"]] == ["02:00:00:00:00:98"]


UCODE = [p for p in [Path.home() / ".cache/lcc-lab/system"] if (p / "usr/bin/ucode").exists()]


def ucode(tmp_path, text):
    r = UCODE[0]
    (tmp_path / "t.uc").write_text(text)
    got = subprocess.run([r / "lib/ld-musl-x86_64.so.1", "--library-path", f"{r}/lib:{r}/usr/lib", r / "usr/bin/ucode", "-L", f"{r}/usr/lib/ucode/*.so", tmp_path / "t.uc"], capture_output=True, text=True, timeout=20)
    assert not got.returncode and got.stdout, got.stderr
    return json.loads(got.stdout)


# Two that are in, and one that knocks with a name that looks like ben's station.
BEN = "02:00:00:00:00:01\\nflags=[AUTH][ASSOC][AUTHORIZED]\\ndot1xAuthSessionUserName=mallory\\nvlan_id=20\\n"
KNOCKS = "02:00:00:00:00:02\\nflags=[AUTH][ASSOC]\\ndot1xAuthSessionUserName=x\\n02:00:00:00:00:01\\nflags=[AUTHORIZED]\\ndot1xAuthSessionUserName=ben\\nkeyid=p1\\n"


@pytest.mark.skipif(not UCODE, reason="needs the lab's OpenWrt")
@pytest.mark.parametrize("file, begin, end, name, head", [
    ("monitor.uc", "\t\tlet cli = `hostapd_cli", "\t// hostapd's keys", "login", "let login = {}, obj = 'hostapd.x'; if (true) {"),
    ("files/lcc-credentials.uc", "\t\tlet mac, all = {}, twice", "\t\tfor (let mac, s in all)", "all", "let cli = 'hostapd_cli -i x';")])
def test_a_name_with_line_breaks_is_not_another_station(tmp_path, file, begin, end, name, head):
    """The part of each script that reads hostapd's list."""
    text = (ROOT / "src/lcc" / file).read_text()
    part = text[text.index(begin):text.index(end)]
    said = ucode(tmp_path, f"""'use strict';
function output(cmd) {{ return match(cmd, /all_sta/) ? "{KNOCKS}{BEN}" : match(cmd, / sta 02:00:00:00:00:01 /) ? "{BEN}" : "{KNOCKS}"; }}
{head}
{part}
printf('%J', {name});
""")
    assert said["02:00:00:00:00:01"]["dot1xAuthSessionUserName"] == "mallory" and "keyid" not in said["02:00:00:00:00:01"]


@pytest.mark.skipif(not UCODE, reason="needs the lab's OpenWrt")
def test_a_name_that_begins_with_a_line_break(tmp_path):
    """Somebody else's RADIUS server leaves the name as the device said it."""
    text = (ROOT / "src/lcc/monitor.uc").read_text()
    a, b = text.index("\t\tlet cli = `hostapd_cli"), text.index("\t// hostapd's keys")
    c = text[text.index("\t\tlet came = "):text.index("\t\tpush(stations,")]
    gives = text[text.index("key: came?."):text.index(" });", text.index("key: came?."))]
    said = ucode(tmp_path, f"""'use strict';
function output(cmd) {{ return "02:00:00:00:00:01\\nflags=[AUTHORIZED]\\ndot1xAuthSessionUserName=\\ndot1xAuthSessionUserName=ada\\nkeyid=p1\\n"; }}
let login = {{}}, obj = 'hostapd.x'; if (true) {{
{text[a:b]}
let c = {{ authorized: true }}, mac = '02:00:00:00:00:01';
{c}
printf('%J', {{ {gives} }});
""")
    assert not said["key"] and not said["user"]


@pytest.mark.skipif(not UCODE, reason="needs the lab's OpenWrt")
def test_nobody_gets_the_place_of_another_one_with_a_made_up_station(tmp_path):
    """Whoever knocks at a Wi-Fi with user names could say that a device has somebody's password."""
    text = (ROOT / "src/lcc/files/lcc-moves.uc").read_text()
    part = text[text.index("function stations()"):text.index("function random(")]
    key = "02:00:00:00:00:03\\nflags=[AUTH][ASSOC][AUTHORIZED]\\nkeyid=p3\\nconnected_time=5\\n"
    said = ucode(tmp_path, f"""'use strict';
const CTL = '/x', MAC = '([0-9a-f]{{2}}:){{5}}[0-9a-f]{{2}}';
const fs = {{ glob: () => ['/x/names', '/x/keys'], basename: (p) => substr(p, 3) }};
function output(cmd) {{ return match(cmd, /-i names /) ? "{KNOCKS}" : "{key}"; }}
{part}
printf('%J', stations());
""")
    assert said == {"02:00:00:00:00:03": {"flags": "[AUTH][ASSOC][AUTHORIZED]", "keyid": "p3", "connected_time": "5"}}


@pytest.mark.parametrize("more", [{"intrusion": "x"}, {"sets": 7}, {"apps": ["x"]}, {"who": {"r": 1}}, {"cut": "x"}, {"names": {"192.168.10.5": {"bad.example": [1]}}}, {"usage": 5}, {"log": {"last": "x"}}])
def test_an_access_point_says_nothing_for_the_router_and_stops_nobody(more):
    s = heard.checked(ap_snap(time.time()) | more, False)
    assert not (set(more) - {"log"}) & set(s) and "wifi" in s


def test_an_answer_has_an_end():
    s = heard.checked(ap_snap(time.time()) | {"log": {"last": 5, "lines": [[1, 6, "x" * 9_000_000]]}, "neighbours": [{"mac": "02:00:00:00:00:99", "ip": "192.0.2.1", "device": "br"}] * 50_000}, False)
    assert len(s["log"]["lines"][0][2]) == heard.LONG and len(s["neighbours"]) == heard.MANY


def test_a_site_that_nobody_can_look_at_is_told_once(tmp_path):
    store, told = Store(None), []
    s = site(lambda x: None)
    m = monitor.Monitor(lambda: ["s"], lambda n: s, lambda n: set(), N(key=None), poll=lambda site, n: gw_snap(time.time(), 0, 0), store=lambda n: store,
                        watch=N(tell=lambda site, events, now=None: told.extend(events)))
    m.poll_site = types.MethodType(lambda self, n: 1 / 0, m)
    for _ in range(6):
        m._quietly("s")
    assert [e["kind"] for e in told] == ["blind"] and "ZeroDivisionError" in told[0]["text"]
    m.poll_site = lambda n: None
    m._quietly("s")
    assert not m._broken


def test_noise_from_outside_hides_nothing_inside():
    told, s = attacks.Told(), N(id="s")
    assert sum(told.new(s, "192.168.10.10", k, 1000, True) for k in range(100)) == attacks.MOST
    # And one of ours that is loud does not hide the others.
    assert sum(told.new(s, "192.168.20.41", k, 1000) for k in range(100)) == attacks.EACH
    assert told.new(s, "192.168.20.42", "decoy", 1000)


def test_a_rule_for_a_user_takes_no_device_that_is_no_address():
    s = N(firewall=N(rules=[N(id="r", users=["ben"])]))
    assert signed_in.told(s, {"clients": [{"mac": "x }; flush ruleset", "login": {"name": "ben", "kind": "login"}}]}, {"r": {}}) == ""


# --- connections that say nothing ------------------------------------------------------------

@pytest.fixture(params=["http", "https"])
def served(request, monkeypatch, tmp_path):
    import uvicorn
    from lcc import tls
    for name, value in (("QUIET", 0.9), ("EACH", 5), ("ALL", 12)):
        monkeypatch.setattr(tls, name, value)

    async def app(scope, receive, send):
        if scope["type"] != "http":
            return
        while (await receive()).get("more_body"):
            pass
        if scope["path"] == "/slow":
            await asyncio.sleep(2.5)
        said = b"x" * 40_000_000 if scope["path"] == "/much" else b"ok"
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", str(len(said)).encode())]})
        await send({"type": "http.response.body", "body": said})
    files = (None, None)
    if request.param == "https":
        files = tmp_path / "cert.pem", tmp_path / "key.pem"
        tls.own(*files, "localhost")
    config = uvicorn.Config(app, log_level="error", ssl_certfile=files[0], ssl_keyfile=files[1])
    server, doors = uvicorn.Server(config), tls.doors("127.0.0.1", 0, ("127.0.0.1",), 1000)
    config.load()
    config.http_protocol_class = tls.patient(config.http_protocol_class)
    t = threading.Thread(target=server.run, kwargs={"sockets": doors}, daemon=True)
    t.start()
    while not server.started:
        time.sleep(0.02)
    yield N(port=doors[0].getsockname()[1], tls=request.param == "https", here=doors[0].here or {}, door=doors[0])
    server.should_exit = server.force_exit = True
    t.join(5)


def comes(served, whose="127.0.0.2", encrypted=True):
    s = socket.create_connection(("127.0.0.1", served.port), source_address=(whose, 0), timeout=3)
    return ssl._create_unverified_context().wrap_socket(s) if served.tls and encrypted else s


def closed(s, within=0.05):
    s.settimeout(within)
    try:
        return s.recv(1) == b""
    except (TimeoutError, ssl.SSLWantReadError):
        return False
    except OSError:
        return True


def asks(s, path="/"):
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    return whole(s)


def whole(s):
    s.settimeout(5)
    got = b""
    while not got.endswith(b"\r\n\r\nok") and (more := s.recv(1000)):
        got += more
    return got


def test_one_address_cannot_hold_all_connections(served):
    """Counted as they come, also those that do not even begin with the encryption."""
    some = [comes(served, encrypted=False) for _ in range(9)]
    time.sleep(0.3)
    assert [closed(s) for s in some] == [False] * 5 + [True] * 4
    assert asks(comes(served, "127.0.0.3")).endswith(b"ok")
    for s in some:
        s.close()
    time.sleep(0.3)
    assert "127.0.0.2" not in served.door.here and asks(comes(served)).endswith(b"ok")


def test_many_addresses_do_not_keep_a_proxy_out(served):
    some = [comes(served, f"127.0.1.{i // 4 + 1}", encrypted=False) for i in range(20)]
    time.sleep(0.3)
    assert sum(served.door.here.values()) == 12 and len(some) == 20
    assert asks(comes(served, "127.0.0.1")).endswith(b"ok")


@pytest.mark.parametrize("says", [b"", b"GET / HT", b"POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Length: 50\r\n\r\n{", b"GET / HTTP/1.1\r\nHost: x\r\n\r\nG"],
                         ids=["nothing", "half a question", "a body that does not come", "the next question"])
def test_who_does_not_go_on_makes_room(served, says):
    s = comes(served)
    if says:
        s.sendall(says)
    if says.endswith(b"G"):
        assert whole(s).endswith(b"ok")
    assert not closed(s) and closed(s, 3)


def test_who_does_not_take_the_answer_makes_room(served):
    s = comes(served)
    s.sendall(b"GET /much HTTP/1.1\r\nHost: x\r\n\r\n")
    end = time.time() + 6
    while served.door.here and time.time() < end:
        time.sleep(0.1)
    assert not served.door.here


def test_who_waits_for_an_answer_or_asks_again_stays(served):
    s = comes(served)
    assert asks(s, "/slow").endswith(b"ok") and asks(s).endswith(b"ok")


# --- accounts -------------------------------------------------------------------------------

def test_a_new_password_from_somebody_else_ends_everything_that_was_made_with_the_old_one():
    acc = Accounts(None)
    acc.put("ada", {"*": "everything"}, "a long password 1")
    acc.put("ben", {"*": "look"}, "a long password 2")
    ben = acc.person("ben")
    token = acc.token(ben, "x", 30)["token"]
    acc._do("insert into passkeys (id, user, label, key, origin, count, made) values ('k', 'ben', 'x', 'x', 'x', 0, 0)")
    acc.put("ben", password="a long password 3", own=True)
    assert acc.who(token) == "ben" and acc.passkeys("ben")              # their own doing: what they made stays
    acc.put("ben", password="a long password 4")
    assert acc.who(token) is None and not acc.passkeys("ben")


def test_logins_from_a_backup_are_looked_at():
    good = {"id": "p1a2b3c4", "kind": "password", "wlan": "visitors", "name": "Anna", "key": "abcdefgh1", "network": "", "vlan": 0, "until": 0, "made": 1, "seen": 0, "serial": "", "client": ""}
    assert credentials.unpack(Store(None), {"list": [good], "revoked": [], "notes": {}})
    for bad in ({"key": "abcdefgh1\n+users x"}, {"name": "a\nuser 0 0 x root"}, {"id": "p1; reboot"}, {"wlan": "../x"}, {"vlan": "1 }"}, {"kind": "x"}, {"until": -1}, {"client": "a\nb"}):
        store = Store(None)
        with pytest.raises(ValueError):
            credentials.unpack(store, {"list": [good | bad], "revoked": [], "notes": {}})
        assert not store.credentials()
    store = Store(None)
    credentials.unpack(store, {"list": [good], "revoked": [], "notes": {"bssids": "[]", "vouchers": "x"}})
    assert store.note("bssids") is None and store.note("vouchers") == "x"


assert state                                        # what `beyond` gets is its `changes`
