"""The rules for a key from snort.org: fetched here, picked here, and handed to the router. None of these rules is a real one."""
import gzip
import io
import json
import re
import subprocess
import tarfile
import time
import urllib.error
from types import SimpleNamespace

import pytest

from lcc import attacks, findings, health, signatures
from lcc.load import load_site
from lcc.logs import Logs
from lcc.store import Store
from test_features import files, root  # noqa: F401

KEY = "0123456789abcdef0123456789abcdef01234567"
BIG, SMALL = "policy max-detect-ips drop,policy security-ips drop", "policy balanced-ips drop,policy security-ips drop"


def rule(sid, policy=BIG, more="", head="tcp $EXTERNAL_NET any -> $HOME_NET any", msg="SERVER-OTHER made up", rev=1):
    return f'alert {head} ( msg:"{msg}"; flow:to_server,established; content:"x\\; reference:y"; {more}metadata:{policy}; reference:url,example.com/{sid}; sid:{sid}; rev:{rev}; )'


RULES = {"3.0.0.0/a": [rule(1), rule(2, SMALL), rule(3, "policy max-detect-ips drop"), "# " + rule(4), rule(5, rev=1),
                       rule(6, more="flowbits:isset,door&window; "), rule(7, "policy max-detect-ips alert", "flowbits:set,door; "),
                       rule(8, "policy max-detect-ips alert", "flowbits:set,window; flowbits:isset,key; "), rule(9, "policy max-detect-ips alert", "flowbits:set,key; flowbits:noalert; "),
                       rule(10, "policy balanced-ips alert"), rule(11, more="gid:7; "), rule(12, more="gid:3; ")],
         "3.6.2.0/a": [rule(5, rev=2), rule(20)], "3.20.0.0/a": [rule(5, rev=3), rule(21)]}


def pack(rules=RULES, more=5000, first=()):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        def put(name, text):
            i = tarfile.TarInfo(name)
            i.size = len(text)
            t.addfile(i, io.BytesIO(text))
        for name in first:
            put(name, b"x" * 100)
        for name, r in (rules | {"3.0.0.0/filling": [rule(n, "policy max-detect-ips drop") for n in range(10_000, 10_000 + more)]}).items():
            put(f"lightspd/rules/{name}.rules", ("# a comment\n" + "\n".join(r) + "\n").encode())
        put("lightspd/modules/big.so", b"\0" * 500_000)
    return out.getvalue()


def sids(rules):
    return {int(signatures.SID.search(r)[1]) for r in rules}


def test_what_is_picked():
    got = signatures.read(io.BytesIO(pack(first=["lightspd/builtins/3.0.0.0/b.rules", "lightspd/modules/early.so"])))
    picked = signatures.pick(got, (3, 13, 3, 0))
    assert sids(picked) == {1, 2, 5, 6, 7, 8, 9, 10, 11, 20}
    by = {int(signatures.SID.search(r)[1]): r for r in picked}
    # The newest that this Snort knows, and nothing it does not.
    assert "rev:2;" in by[5] and "rev:1;" in {int(signatures.SID.search(r)[1]): r for r in signatures.pick(got, (3, 1, 84, 0))}[5]
    # What another one waits for is there, along the whole way, and says nothing itself.
    assert all(by[n].count("flowbits:noalert;") == 1 and "policy security-ips alert" in by[n] and "balanced" not in by[n] for n in (7, 8, 9)) and "noalert" not in by[6]
    assert "metadata:policy security-ips alert,policy balanced-ips drop;" in by[2] and "policy balanced-ips alert" in by[10]
    assert all('content:"x\\; reference:y";' in r and "example.com" not in r and r.count("metadata:") == 1 and r.endswith("; )") for r in picked)


@pytest.mark.parametrize("bad, why", [(pack(more=10), "only"), (b"no archive", "BadGzipFile"), (pack()[:20_000], "EOFError")])
def test_what_is_no_pack(bad, why, monkeypatch):
    monkeypatch.setattr(signatures, "opened", lambda *a: io.BytesIO(bad))
    with pytest.raises(RuntimeError, match=why) as e:
        signatures.fetch(KEY)
    assert KEY not in str(e.value) and e.value.__cause__ is None


def test_a_pack_without_an_end(monkeypatch):
    monkeypatch.setattr(signatures, "MOST", 100_000)
    with pytest.raises(ValueError, match="bigger"):
        signatures.read(io.BytesIO(pack()))


def test_a_key_that_is_not_taken(monkeypatch):
    def no(url, seconds):
        assert url.endswith(KEY)
        raise urllib.error.HTTPError(url, 422, "Unprocessable", {}, None)
    monkeypatch.setattr(signatures, "opened", no)
    with pytest.raises(RuntimeError) as e:
        signatures.fetch(KEY)
    assert str(e.value) == "snort.org does not take the key"


def test_once_a_day_and_kept(tmp_path):
    asked, now = [], time.time()

    def get(key):
        asked.append(key)
        if len(asked) == 2:
            raise RuntimeError("snort.org answers 503")
        return signatures.read(io.BytesIO(pack()))
    s = signatures.Signatures(tmp_path, get)
    assert s.of(KEY, (3, 13, 3, 0)) is None
    for t in (0, 60, 7200):
        s.renew(KEY, now + t)
    at, digest, packed = s.of(KEY, (3, 13, 3, 0))
    assert len(asked) == 1 and at == int(now) and sids(gzip.decompress(packed).decode().splitlines()) >= {1, 2, 20}
    # After a restart they are still there, and the same.
    again = signatures.Signatures(tmp_path, get)
    assert again.of(KEY, (3, 13, 3, 0))[:2] == (at, digest) and again.of(KEY, (3, 1, 84, 0))[1] != digest
    # One day it does not work: the old ones stay, it is said why, and tried again an hour later.
    s.renew(KEY, now + 90_000)
    assert s.packs.why == {KEY: "snort.org answers 503"} and s.of(KEY, (3, 13, 3, 0))[0] == at
    s.renew(KEY, now + 90_060)
    assert len(asked) == 2
    s.renew(KEY, now + 94_000)
    assert len(asked) == 3 and not s.packs.why and s.of(KEY, (3, 13, 3, 0))[0] == int(now + 94_000)
    f, = tmp_path.iterdir()
    assert KEY not in f.name and f.stat().st_mode & 0o077 == 0 and KEY not in gzip.decompress(f.read_bytes()).decode()


def ours(**more):
    def change(d):
        d["intrusion"] = {"mode": "watch", "key": KEY} | more
    return change


def test_the_key_stays_here(root):
    f = files(root, change=ours())
    assert "\nOWN=1\n" in f["/etc/lcc/intrusion"].content and not [x for x in f.values() if KEY in x.content]
    assert "\nOWN=\n" in files(root, change=ours(key=None))["/etc/lcc/intrusion"].content


def test_to_the_router(root, tmp_path, monkeypatch):
    files(root, change=ours())
    site, sent = load_site(root / "s"), []
    s = signatures.Signatures(tmp_path, lambda key: signatures.read(io.BytesIO(pack())))
    ctl = SimpleNamespace(closed=None, sim=None, signatures=s, cfg=SimpleNamespace(ssh=None))
    monkeypatch.setattr(signatures.transport, "remote", lambda site, name, ssh, cmd, given, seconds: sent.append((name, cmd, given)) or (0, "", ""))

    def poll(**i):
        signatures.settle(ctl, "s", site, {site.gateway.name: {"intrusion": {"own": "", "version": "3.13.3.0"} | i}}, time.time())
        end = time.time() + 20
        while s.busy and time.time() < end:
            time.sleep(.01)
    poll()
    name, cmd, given = sent[0]
    at, digest, packed = s.of(KEY, (3, 13, 3, 0))
    assert (name, cmd, given) == (site.gateway.name, f"/etc/lcc/intrusion.sh take {digest} {at}", packed) and KEY not in cmd
    poll(own=digest)                                          # it has them
    poll(own=None)                                            # and this one does not know of any key yet
    poll(version=None)
    ctl.closed = "another controller"
    poll()
    assert len(sent) == 1
    ctl.closed = None
    poll(own="another")
    assert len(sent) == 2
    monkeypatch.setattr(signatures.transport, "remote", lambda *a: (1, "", "they did not arrive whole\n"))
    poll()
    assert s.said(site) == "they did not arrive whole"


def test_nothing_new_is_not_old(root, tmp_path):
    """snort.org had nothing new for eight days, and on the third day it said that nobody looks for new attacks."""
    files(root, change=ours())
    site, day, start = load_site(root / "s"), 86400, int(time.time())
    works = [True]

    def get(key):
        if not works[0]:
            raise RuntimeError("snort.org answers 503")
        return signatures.read(io.BytesIO(pack()))
    s = signatures.Signatures(tmp_path, get)
    s.renew(KEY, start)
    at, digest, _ = s.of(KEY, (3, 13, 3, 0))

    def rules(now, **more):
        s.renew(KEY, now)
        s.of(KEY, (3, 13, 3, 0))
        i = {"runs": True, "rules": 9000, "set": "security", "version": "3.13.3.0", "own": digest, "since": at} | more
        s.state(site, i)
        return {d["id"]: d["why"] for d in health.detectors(site, {"system": {"uptime": 9 * day}, "intrusion": i}, now) if d["ok"] is False}.get("rules")
    # Asked every day, and always the same ones: the router got them on the first day only.
    assert [rules(start + n * day) for n in range(9)] == [None] * 9
    # The router has others than the controller, or uses the free ones: then it goes by what the router says.
    assert rules(start + 8 * day, own="another") == rules(start + 8 * day, set="free") == "its rules are 8 days old"
    # Nothing can be fetched any more: that is told.
    works[0] = False
    assert rules(start + 10 * day) is None and rules(start + 11 * day) == "its rules are 3 days old"


def script(root, tmp_path, do, given=b"", **more):
    """The router's own script, with this folder for its files, and as much memory as is said."""
    f = files(root, change=ours(**more))
    (tmp_path / "conf").write_text(re.sub(r"LEAST=\d+", "LEAST=2", f["/etc/lcc/intrusion"].content))
    text = f["/etc/lcc/intrusion.sh"].content.replace(". /etc/lcc/intrusion", f". {tmp_path}/conf").replace("AT=/var/run/lcc-intrusion", f"AT={tmp_path}")
    if "take" not in do:
        text = text.partition('case "$1" in')[0] + f"cd {tmp_path}; there() {{ echo $MEMORY; }}\n" + do
        do = ""
    return subprocess.run(["sh", "-c", text, "sh", *do.split()], input=given, capture_output=True)


def test_what_the_router_takes(root, tmp_path):
    packed = gzip.compress(b"x\n")
    import hashlib
    digest = hashlib.sha256(packed).hexdigest()
    assert script(root, tmp_path, f"take {digest} 1700000000", packed).returncode == 0
    assert [(tmp_path / x).read_text().strip() for x in ("own", "own.at")] == [digest, "1700000000"] and (tmp_path / "own.gz").read_bytes() == packed
    r = script(root, tmp_path, f"take {digest} 1800000000", packed[:-3])
    assert r.returncode == 1 and b"whole" in r.stderr and (tmp_path / "own.at").read_text().strip() == "1700000000" and not (tmp_path / "own.new").exists()
    assert script(root, tmp_path, f"take {digest} 1800000000", packed, key=None).returncode == 1


def test_as_many_as_there_is_memory_for(root, tmp_path):
    free = io.BytesIO()
    with tarfile.open(fileobj=free, mode="w:gz") as t:
        i = tarfile.TarInfo("snort3-community-rules/snort3-community.rules")
        i.size = len(text := (rule(1, SMALL) + "\n").encode())
        t.addfile(i, io.BytesIO(text))
    mine = signatures.pick(signatures.read(io.BytesIO(pack())), (3, 13, 3, 0))

    def choose(memory, *lines):
        got = script(root, tmp_path, f"MEMORY={memory}\n" + "\n".join(lines) + "\nchoose; cat less 2>/dev/null").stdout.decode().split("\n")
        return [x.split()[0] for x in got if x]
    assert choose(900_000) == []                             # nothing is here yet
    (tmp_path / "all.tgz").write_bytes(free.getvalue())
    assert choose(900_000) == ["free"]
    (tmp_path / "own.gz").write_bytes(gzip.compress(("\n".join(mine) + "\n").encode()))
    (tmp_path / "own").write_text("a" * 64 + "\n")
    assert choose(900_000) == ["security"]
    small = sum("policy balanced-ips" in x for x in mine)
    need = 81920 + 204800 + 9 * small
    assert small == 2 and choose(need) == ["balanced", "memory"] and choose(need - 1) == ["free", "memory"]
    (tmp_path / "bad").write_text("a" * 16 + " security\n")
    assert choose(900_000) == ["balanced", "start"]
    (tmp_path / "own").write_text("b" * 64 + "\n")           # new ones get their chance
    assert choose(900_000) == ["security"]
    out = script(root, tmp_path, "unpack own | pick balanced").stdout.decode().splitlines()
    assert sids(out) == {2, 10} and 'msg:"Sure: SERVER-OTHER' in out[0] and 'msg:"SERVER-OTHER' in out[1]


def test_between_the_networks(root):
    conf = files(root, change=ours(between=True))["/etc/lcc/intrusion"].content
    assert re.search(r"""^BETWEEN='\{ "br-lan\.10", "br-lan\.20".* \}'$""", conf, re.M)
    assert "\nBETWEEN=''\n" in files(root, change=ours())["/etc/lcc/intrusion"].content
    with pytest.raises(Exception, match="only `watch`"):
        files(root, change=ours(mode="block", between=True))


ANSWER = """alert tcp $EXTERNAL_NET any -> $HOME_NET any ( msg:"MALWARE-CNC made up answer"; flow:to_client,established; metadata:policy balanced-ips drop,policy security-ips drop; sid:70; )
alert tcp $EXTERNAL_NET any -> $HOME_NET any ( msg:"MALWARE-CNC made up call"; flow:to_server,established; metadata:policy balanced-ips drop,policy security-ips drop; sid:71; )
alert tcp $EXTERNAL_NET any -> $HOME_NET any ( msg:"BROWSER-OTHER made up"; flow:to_client,established; metadata:policy security-ips drop; sid:72; )
"""


def test_whose_fault_it_is(root, tmp_path):
    r = script(root, tmp_path, "pick", ANSWER.encode()).stdout.decode().splitlines()
    said = [re.search(r'msg:"(.*?)"', x)[1] for x in r]
    assert said == ["Sure: Answer: MALWARE-CNC made up answer", "Sure: MALWARE-CNC made up call", "BROWSER-OTHER made up"]
    site, store = load_site(root / "s"), Store(None)
    pc, nas = ({"mac": f"02:c1:00:00:00:0{n}", "ip": ip, "hostname": name} for n, ip, name in ((5, "192.168.20.41", "pc"), (6, "192.168.10.50", "nas")))
    line = lambda sid, m, a, b: (now, 6, f'snort[1]: [1:{sid}:1] "{m}" [Priority: 1] {{TCP}} {a}:80 -> {b}:5000')    # noqa: E731
    now, far = time.time(), "203.0.113.9"
    got = Logs().take(site, store, "gw", {"lines": [
        line(70, said[0], far, pc["ip"]), line(70, said[0], nas["ip"], pc["ip"]), line(71, said[1], nas["ip"], pc["ip"]), line(72, said[2], nas["ip"], pc["ip"])]}, [pc, nas], 1e6, now)
    assert [e["text"] for e in got if e["kind"] == "attack"] == [
        "Malware traffic at pc: made up answer", "Malware traffic at nas: made up call", "nas sends something suspicious to pc: made up"]
    # Neither an answer nor anything between two of ours is sure.
    assert {(f["who"], f["subject"], f["role"], f["severity"]) for f in store.findings("1 = 1")} == {
        ("pc", "70", "suspect", "likely"), ("nas", "71", "suspect", "likely"), ("nas", "72", "suspect", "likely")}
    assert attacks.finding(f"snort[7]: {line(76, said[1], far, pc['ip'])[2][10:].replace('[1:', '[7:')}")["sid"] == 76
    assert findings.TECHNIQUE["malware"]


@pytest.mark.parametrize("i, bad", [({"set": "security"}, {}), ({"set": "balanced", "less": "memory"}, {"all rules": "the router has not enough memory for them"}),
                                    ({"set": "free"}, {"own rules": "they are not here yet"}), ({"set": "free", "less": "start"}, {"own rules": "Snort does not start with them"}),
                                    ({"set": "free", "refused": "snort.org does not take the key"}, {"own rules": "snort.org does not take the key"}), ({"set": "free", "own": None}, {})])
def test_what_is_said_about_them(root, i, bad):
    files(root, change=ours())
    now = time.time()
    snap = {"system": {"uptime": 9999}, "intrusion": {"runs": True, "since": now, "own": "a", "why": None} | i}
    assert {d["id"]: d["why"] for d in health.detectors(load_site(root / "s"), snap, now) if d["ok"] is False} == bad
    assert json.dumps(bad)
