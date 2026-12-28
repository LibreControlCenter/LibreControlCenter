"""The line answers and names are not found: the router mends it, and it is told."""
import subprocess
from pathlib import Path

from lcc import health
from lcc.words import german
from test_features import files, root  # noqa: F401
from test_health import DAY, FEEDS, Looks, gateway, site  # noqa: F401

FILES = Path(health.__file__).parent / "files"


def script(tmp_path, looks, ports="port 5401\nport 5402\n", probe="probe 192.0.2.1\n", cured=0):
    """What lcc-asks does in these looks: "+" names are found, "-" not, "." the line is gone.
    `cured`: the start again that helps, 0 for none."""
    (tmp_path / "asks").write_text("# x\n" + probe + ports)
    head, loop, _ = (FILES / "lcc-asks").read_text().partition("while :;")
    assert loop
    stubs = f"""
logger() {{ shift 4; echo "$*" >> {tmp_path}/log; }}
nslookup() {{ case "$is" in +) echo "org nameserver = a.example";; *) echo ";; connection timed out"; return 1;; esac; }}
ping() {{ [ "$is" != . ]; }}
pidof() {{ echo 11 12; }}
sleep() {{ :; }}
kill() {{ echo kill >> {tmp_path}/did; k=$((${{k:-0}} + 1)); [ $k != {cured} ] || cure=1; }}
netstat() {{ :; }}
"""
    for f in ("log", "did"):
        (tmp_path / f).write_text("")
    run = "\n".join(f'is="{x}"; [ -z "$cure" ] || is=+; look; cat "$STATE"' for x in looks)
    out = subprocess.run(["sh", "-c", stubs + head + run], check=True, capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "C": f"{tmp_path}/asks", "STATE": f"{tmp_path}/state"}).stdout
    return out.splitlines(), (tmp_path / "did").read_text().count("kill"), (tmp_path / "log").read_text()


def test_the_router_starts_it_again(tmp_path):
    states, kills, log = script(tmp_path, "+---" + "--", cured=1)
    assert kills == 1 and states[0] == '{"ok": true, "mended": 0}' and states[3] == '{"ok": false, "mended": 0}' and states[-1] == '{"ok": true, "mended": 1}'
    assert "the helper at port 5401 does not answer" in log and log.index("does not answer") < log.index("found again")


def test_not_while_the_line_is_gone_and_not_for_one_miss(tmp_path):
    states, kills, _ = script(tmp_path, "+" + "." * 30 + "+--+--+")
    assert kills == 0 and states[5] == '{"ok": null, "mended": 0}' and states[-1] == '{"ok": true, "mended": 0}'
    assert script(tmp_path, "+--.--.--")[1] == 0


def test_less_and_less_often_when_it_does_not_help(tmp_path):
    assert script(tmp_path, "-" * 21)[1] == 3                              # after 3, 9 and 21 looks
    assert script(tmp_path, "-" * 180)[1] <= 7


def test_without_encrypted_dns_it_is_only_told(tmp_path):
    states, kills, _ = script(tmp_path, "+---", ports="")
    assert kills == 0 and states[-1] == '{"ok": false, "mended": 0}'


def test_every_router_has_it(root):          # noqa: F811
    f = files(root, change=lambda d: d.setdefault("dns", {}).update(https=["https://dns.quad9.net/dns-query"]))
    assert f["/etc/lcc/asks"].content.splitlines()[1:] == ["probe 9.9.9.9", "probe 1.1.1.1", "port 5401"] and "file /etc/lcc/asks.sh" in f["/etc/lcc/own"].content
    assert "port" not in files(root, change=lambda d: d.setdefault("dns", {}).update(https=[]))["/etc/lcc/asks"].content


class Line(Looks):
    def __call__(self, ok, mended=0, online=True, times=3):
        before = len(self.sent)
        for _ in range(times):
            g = gateway(self.now, uptime=self.now - 1_700_000_000) | {"asks": {"ok": ok, "mended": mended}, "internet": {"online": online, "ms": 9}}
            super().__call__(g | {"interfaces": {"wan": {"up": True, "device": "eth1"}}})
        return self.sent[before:]


def test_what_is_told(site):          # noqa: F811
    look = Line(site)
    assert look(True) == [] and look(None, online=True) == []
    assert look(False, times=20) == ["The internet is there, but no names are found, so hardly anything works"]
    got = look(True, mended=1)
    assert len(got) == 1 and got[0].startswith("Names on the internet are found again after 1") and got[0].endswith(". The router started encrypted DNS again")
    assert look(True, mended=1, times=10) == []
    short = look(True, mended=2)
    assert short == ["For a moment no names on the internet were found. The router started encrypted DNS again, and it works"]
    assert look(True, mended=0) == [] and len(look(True, mended=1)) == 1                    # the router started, and counts from the beginning
    assert not [t for t in [*got, *short] if german(t) == t]


def test_all_lists_missing_is_one_message(site):          # noqa: F811
    look = Looks(site)
    g = gateway(look.now)
    g["blocklists"] |= {"active": ["allowlist.v4"], "ages": {}}
    assert look(g, times=60) == ["None of the 3 blocklists works: they are not there"]
    assert look(gateway(look.now), times=3) == ["All 3 blocklists work again"]
    g["blocklists"] |= {"active": ["feodo.v4"], "ages": {"feodo.v4": 60}}
    assert look(g, times=60) == ["2 blocklists do not work (hagezi, country): they are not there"]
    assert german("2 blocklists do not work (hagezi, country): they are not there") == "2 Sperrlisten funktionieren nicht (hagezi, country): sie sind nicht da"
    assert look(gateway(look.now), times=3) == ["2 blocklists work again (hagezi, country)"]
    old = gateway(look.now)
    old["blocklists"]["ages"]["feodo.v4"] = 4 * DAY
    assert look(old, times=60) == ["The blocklist feodo does not work: it is 4 days old"]


def test_missing_lists_do_not_wait_an_hour(tmp_path):
    for d in ("init.d", "backup", "run"):
        (tmp_path / d).mkdir()
    for name in ("banip", "adblock-fast"):
        (tmp_path / "init.d" / name).write_text(f'#!/bin/sh\n[ "$1" = enabled ] || echo "$minute {name}" >> {tmp_path}/did\n')
        (tmp_path / "init.d" / name).chmod(0o755)
    text = (FILES / "lcc-lists").read_text().replace("/etc/init.d", f"{tmp_path}/init.d").replace("/tmp/banIP-backup", f"{tmp_path}/backup").replace("/var/run/adblock-fast", f"{tmp_path}/run")
    head, loop, _ = text.partition("while sleep")
    assert loop

    def did(minutes, offline=0):
        (tmp_path / "did").write_text("")
        stubs = f'logger() {{ :; }}; uci() {{ echo "{" ".join(FEEDS)}"; }}; nslookup() {{ [ $minute -gt {offline} ]; }}\n'
        run = f"busy() {{ return 1; }}; export minute; while [ $minute -lt {minutes} ]; do minute=$((minute + 1)); missing; done"
        subprocess.run(["sh", "-c", stubs + head + run], check=True)
        return [int(x.split()[0]) for x in (tmp_path / "did").read_text().splitlines() if "banip" in x]
    assert did(20) == [1, 3, 7, 12, 17]
    assert did(30, offline=25)[0] == 26                                                    # as soon as the line is there
    (tmp_path / "backup/banIP.feodo.v4.gz").write_text("")
    assert len(did(1440)) <= 11 and did(3) == [1, 3]                                        # one that is gone for good
    (tmp_path / "backup/banIP.hagezi.v4.gz").write_text("")
    assert did(100) == []
