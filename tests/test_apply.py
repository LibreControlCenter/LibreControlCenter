"""An apply on the router's own system, in a folder (tests/box): it goes in
whole or not at all, wherever the power is cut."""

import pytest
from box import box as boxes

from lcc.bundle import pack
from lcc.render import File

pytestmark = pytest.mark.skipif(not boxes.ready(), reason="needs bwrap and the router's system: python -m tests.box.box")

NEVER_MIND = ("etc/lcc-apply/", "etc/init.d/lcc-apply", "etc/rc.d/S01lcc-apply", "usr/sbin/lcc-apply")

# What the real one does to the disk, without its services.
RELOAD = """#!/bin/sh
echo "option changed" >> /etc/config/luci
mkdir -p /etc/lcc/uci.was; echo '{}' > /etc/lcc/uci.was/luci
ln -s ../init.d/sysctl /etc/rc.d/S77lab
rm -f /etc/rc.d/S96led /etc/lab-old /opt/old
cp /etc/lcc/own /etc/lcc/own.was
"""
FILES = [
    File("/etc/config/network", "config interface 'lan'\n", ["network"]),
    File("/etc/lab/deep/new", "new\n", []),
    File("/etc/lab/tool", "#!/bin/sh\n", [], "0755"),
    File("/opt/lab/with space", "outside of /etc\n", ["service:lab"], "0600"),
    File("/etc/lcc/own", "file /etc/lab/tool\n", ["own"]),
]
ORDER = ["own", "network", "service:lab"]
DRIVE = """
d=/tmp/in; /bin/busybox mkdir -p $d && /bin/busybox tar xz -C $d || exit 9
id=$(/bin/busybox sed -n s/^id=//p $d/info)
sh $d/lcc-apply start $d || exit 3
while :; do
	s=$(sh /tmp/lcc-apply/new/lcc-apply status)
	case "$s" in *"
good"*) break ;; *"ended "*) echo "$s"; exit 1 ;;
	*"disk back $id"*) echo "$s"; n=0; while [ ! -e /box/shim/rebooted ] && [ $n -lt 50 ]; do n=$((n + 1)); /box/shim/sleep 0.1; done; exit 1 ;; esac
	/box/shim/sleep 1
done
%s
"""
CONFIRM = "sh /tmp/lcc-apply/new/lcc-apply confirm $id"
NEVER = "while ! grep -q 1 /box/shim/rebooted 2>/dev/null; do /box/shim/sleep 1; done; sh /tmp/lcc-apply/new/lcc-apply status; exit 1"


def package(**k):
    more = {"lcc-reload": RELOAD} | k.pop("more", {})
    return pack(k.pop("ident", "one"), k.pop("files", FILES), **({"order": ORDER, "install": ["nano", "wpad-basic-mbedtls", "zlib"], "remove": ["wpad-mbedtls"],
                                                 "seeds": ["/etc/lab/seed"], "root_hash": "$5$x$y", "more": more} | k))


SMALL = dict(install=[], remove=[])


def new_box():
    b = boxes.Box()
    b.write("etc/lcc/own.was", "file /etc/lab-old\nfile /opt/old\n")
    b.write("etc/lab-old", "goes\n")
    b.write("opt/old", "goes\n")
    return b


@pytest.fixture
def box():
    b = new_box()
    yield b
    b.close()


def state(b):
    return {k: v for k, v in boxes.look(b.upper).items() if not k.startswith(NEVER_MIND)}


def differs(a, b):
    return sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))


def text(r):
    return (r.stdout + r.stderr).decode(errors="replace")


def boot(b):
    """The device starts, as often as it wants to."""
    for _ in range(4):
        r = b.sh("[ ! -e /etc/rc.d/S01lcc-apply ] || /etc/rc.d/S01lcc-apply boot")
        if not b.rebooted:
            return r
        b.power_on()
    raise AssertionError("it restarts for ever")


def test_it_goes_in_whole_and_stays(box):
    was = state(box)
    r = box.sh(DRIVE % CONFIRM, given=package())
    assert r.returncode == 0 and "kept" in text(r), text(r) + (box.tmp / "lcc-apply/log").read_text()
    now = state(box)
    mode = lambda f: box.path(f).stat().st_mode & 0o777       # noqa: E731
    assert box.read("etc/config/network") == FILES[0].content
    assert mode("opt/lab/with space") == 0o600 and mode("etc/lab/tool") == 0o755 and mode("etc/shadow") == 0o600
    assert (box.upper / "etc/lab").stat().st_mode & 0o777 == 0o755
    assert box.path("usr/bin/nano") and box.read("etc/lab/seed") == "" and "root:$5$x$y:" in box.read("etc/shadow")
    world = box.read("etc/apk/world").split()
    assert "wpad-basic-mbedtls" in world and "nano" in world and not any(w.startswith(("wpad-mbedtls", "nano>", "!")) for w in world)
    gone = {k for k in was if k not in now}
    gone -= {"usr/sbin/lcc-deadman", "usr/sbin/lcc-reload"}          # of earlier versions
    assert {"etc/rc.d/S96led", "opt/old", "etc/lab-old"} <= gone and all("lab" in k or "opt" in k or "led" in k or "radius" in k or "wpad" in k for k in gone), gone
    assert sorted(p.name for p in (box.upper / "etc/lcc-apply").iterdir()) == ["kept", "run", "told"]
    box.power_on()
    boot(box)
    assert state(box) == now
    r = box.sh(DRIVE % CONFIRM, given=package(more={"lcc-reload": "#!/bin/sh\nexit 1\n"}))
    assert "ended nothing" in text(r), text(r)


@pytest.mark.parametrize("which", ["files", "packages"])
def test_nobody_confirms(box, which):
    was = state(box)
    r = box.sh(DRIVE % NEVER, given=package(seconds=8, **(SMALL if which == "files" else {})))
    assert "disk back one" in text(r) and "controller" in text(r), text(r)
    assert differs(was, state(box)) == []
    r = box.sh("sh /tmp/lcc-apply/new/lcc-apply confirm one")
    assert r.returncode and "too late" in text(r)


@pytest.mark.parametrize("why,k", [
    ("reload", dict(more={"lcc-reload": RELOAD + "exit 1\n"})),
    ("slow", dict(seconds=2, more={"lcc-reload": RELOAD + "/bin/sleep 30\n"})),
    ("check", dict(more={"lcc-check": "[ $1 = before ] || { echo 'No names any more' > $2/why; exit 1; }\n"})),
])
def test_what_does_not_work_goes_back(box, why, k):
    was = state(box)
    r = box.sh(DRIVE % CONFIRM, given=package(**k))
    assert r.returncode == 1 and "disk back one" in text(r), text(r)
    assert {"reload": "Restarting the services failed", "slow": "longer than 2 seconds", "check": "No names any more"}[why] in text(r)
    assert box.rebooted and differs(was, state(box)) == []


@pytest.mark.parametrize("what", ["storage", "server", "packages"])
def test_refused_before_anything_is_written(box, what):
    was = boxes.look(box.upper)
    k = {}
    if what == "storage":
        (box.shim / "df").write_text("#!/bin/sh\necho 'x 100 80 700 80% /'\n")
        (box.shim / "df").chmod(0o755)
    elif what == "server":
        (box.shim / "apk").write_text((box.shim / "apk").read_text().replace("[ -d /packages ]", "false"))
    else:
        k = dict(install=["nano", "no-such-package"])
    r = box.sh(DRIVE % CONFIRM, given=package(**k))
    assert "ended refused" in text(r) and "Nothing was changed" in text(r), text(r)
    assert not box.rebooted and differs(was, boxes.look(box.upper)) == []


def test_one_that_counts_as_the_old_one_takes_its_place(box):
    """As on a router out of the box: dnsmasq-full is a dnsmasq too."""
    def swap(new, old):
        r = box.sh(DRIVE % CONFIRM, given=package(ident=new, install=[new], remove=[old]))
        assert r.returncode == 0, text(r)
        world, have = box.read("etc/apk/world").split(), text(box.sh("apk info 2>/dev/null")).split()
        assert new in world and old not in world and new in have and old not in have
    swap("dnsmasq", "dnsmasq-full")
    swap("dnsmasq-full", "dnsmasq")


def test_what_the_check_needs_goes_in_before_it_looks(box):
    look = "[ $1 = after ] || command -v nano > $2/saw\n"
    r = box.sh(DRIVE % CONFIRM, given=package(**SMALL, wish=["nano"], more={"lcc-check": look}))
    assert r.returncode == 0, text(r)
    assert "nano" in (box.tmp / "lcc-apply/saw").read_text() and "nano" in box.read("etc/apk/world").split()


def test_either_ip_does_for_the_check(box):
    """Routers have ip-tiny or ip-full, and never both."""
    def go(ident, **k):
        r = box.sh(DRIVE % CONFIRM, given=package(ident=ident, wish=[p for p in ["ip-tiny"] if p not in k["remove"]], **k))
        assert r.returncode == 0 and "Going on without" not in (box.tmp / "lcc-apply/log").read_text(), text(r)
        return {p for p in text(box.sh("apk info 2>/dev/null")).split() if p in ("ip-tiny", "ip-full")}
    assert go("full", install=["ip-full"], remove=["ip-tiny"]) == {"ip-full"}
    assert go("stays", install=[], remove=[], files=[File("/etc/lab/n", "1\n", ["network"])]) == {"ip-full"}
    assert go("tiny", install=[], remove=["ip-full"]) == {"ip-tiny"}
    assert go("again", install=[], remove=[], files=[File("/etc/lab/n", "2\n", ["network"])]) == {"ip-tiny"}


def test_it_goes_without_what_the_check_needs(box):
    r = box.sh(DRIVE % CONFIRM, given=package(**SMALL, wish=["no-such-package"], more={"lcc-check": "echo x >> $2/saw\n"}))
    assert r.returncode == 0 and "without no-such-package" in (box.tmp / "lcc-apply/log").read_text(), text(r)
    assert (box.tmp / "lcc-apply/saw").read_text() == "x\nx\n" and "no-such-package" not in box.read("etc/apk/world")


def test_the_next_look_goes_by_the_state_that_stayed(box):
    look = "[ $1 = after ] || cat /etc/lcc-apply/checks > $2/saw 2>/dev/null\n"

    def go(checks, n, end=CONFIRM, **k):
        r = box.sh(DRIVE % end, given=package(**SMALL, ident=f"n{n}", files=[File("/etc/lab/n", f"{n}\n", ["network"])], more={"lcc-check": look, "checks": checks}, **k))
        if box.rebooted:
            box.power_on()
        return r, box.read("etc/lcc-apply/checks") if box.path("etc/lcc-apply/checks") else None
    assert go("one\n", 1)[1] == "one\n"
    r, left = go("two\n", 2, NEVER, seconds=3, confirm=1)
    assert "disk back" in text(r) and left == "one\n", text(r)
    assert go("three\n", 3)[1] == "three\n"
    assert (box.tmp / "lcc-apply/saw").read_text() == "one\n"


def test_somebody_sent_away_does_not_come_back(box):
    box.write("etc/lcc/credentials", "guest\n")
    box.sh(DRIVE % ("echo nobody > /etc/lcc/credentials\n" + NEVER), given=package(seconds=6, **SMALL))
    assert box.read("etc/lcc/credentials") == "nobody\n"


def test_called_off_in_the_middle(box):
    was = state(box)
    slow = RELOAD + "echo yes > /tmp/begun; exec /bin/busybox sleep 35\n"
    r = box.sh("""d=/tmp/in; /bin/busybox mkdir $d; /bin/busybox tar xz -C $d; sh $d/lcc-apply start $d
        while [ ! -e /tmp/begun ]; do /box/shim/sleep 1; done
        sh /tmp/lcc-apply/new/lcc-apply back two; sh /tmp/lcc-apply/new/lcc-apply back one; ps w | grep "[s]leep 35"; echo end""", given=package(more={"lcc-reload": slow}, **SMALL))
    assert text(r).splitlines()[1:] == ["too late", "back", "end"], text(r)
    assert box.rebooted and differs(was, state(box)) == []


def test_one_at_a_time(box):
    r = box.sh(DRIVE % ("cp -r /tmp/lcc-apply/new /tmp/two; sh /tmp/two/lcc-apply start /tmp/two; " + CONFIRM), given=package(**SMALL))
    assert "busy" in text(r) and "kept" in text(r), text(r)


def test_plan_changes_nothing(box):
    was = boxes.look(box.upper)
    r = box.sh("d=/tmp/in; /bin/busybox mkdir $d; /bin/busybox tar xz -C $d; sh $d/lcc-apply plan $d", given=package())
    lines = text(r).splitlines()
    assert [x for x in lines if x.startswith("write ")] == [f"write {f.dest}" for f in FILES], text(r)
    assert [x for x in lines if x.startswith("reload ")] == [f"reload {x}" for x in ORDER]
    assert "install nano" in lines and "install zlib" not in lines and "remove wpad-mbedtls" in lines
    assert differs(was, boxes.look(box.upper)) == []


# --- the power is cut --------------------------------------------------------------------

PARTS = 8


def whole(make, cmd, **k):
    """All the steps of it, and how it is afterwards."""
    b = make()
    try:
        r = b.sh(cmd, count=True, **k)
        assert len(b.log()) > 10, text(r)
        return b.log(), state(b)
    finally:
        b.close()


def cuts(make, cmd, part, was, after, steps, first=1, **k):
    """The power is cut at each step of this part: what is there then has to
    be the old state or, once it said so, the new one."""
    for n in range(first + part, len(steps) + 1, PARTS):
        b = make()
        try:
            b.sh(cmd, cut=n, **k)
            for how in ("all", "nothing", "some"):
                c = b.twin()
                try:
                    c.lose(how, seed=n)
                    boot(c)
                    kept = c.path("etc/lcc-apply/kept")
                    assert differs(after if kept else was, state(c)) == [], f"cut at {n} {steps[n - 1]!r}, {how} kept, says {'kept' if kept else 'not kept'}"
                    assert not c.path("etc/lcc-apply/open") and not c.path("etc/lcc-apply/undo")
                finally:
                    c.close()
        finally:
            b.close()


def before():
    b = new_box()
    try:
        return state(b)
    finally:
        b.close()


@pytest.mark.parametrize("part", range(PARTS))
@pytest.mark.parametrize("which", ["files", "packages"])
def test_the_power_is_cut_at_any_step(which, part):
    given = package(**(SMALL if which == "files" else {}))
    steps, after = whole(new_box, DRIVE % CONFIRM, given=given)
    cuts(new_box, DRIVE % CONFIRM, part, before(), after, steps, given=given)


@pytest.mark.parametrize("part", range(PARTS))
def test_the_power_is_cut_while_going_back(part):
    given, was = package(more={"lcc-reload": RELOAD + "exit 1\n"}, **SMALL), before()
    steps, after = whole(new_box, DRIVE % CONFIRM, given=given)
    assert differs(was, after) == []
    first = next(n for n, s in enumerate(steps, 1) if s.startswith("mv /etc/lcc-apply/open /etc/lcc-apply/undo"))
    cuts(new_box, DRIVE % CONFIRM, part, was, None, steps, first, given=given)


@pytest.mark.parametrize("part", range(PARTS))
def test_the_power_is_cut_again_while_starting(part):
    """Cut off right after a new package was in, and then once more."""
    given, was = package(), before()
    steps, _ = whole(new_box, DRIVE % CONFIRM, given=given)
    n = next(n for n, s in enumerate(steps, 1) if s.startswith("cp -p /etc/shadow"))
    half = new_box()
    half.sh(DRIVE % CONFIRM, cut=n, given=given)
    half.power_on()
    try:
        assert len(differs(was, state(half))) > 5
        start = "/etc/rc.d/S01lcc-apply boot"
        steps, after = whole(half.twin, start)
        assert differs(was, after) == []
        cuts(half.twin, start, part, was, None, steps)
    finally:
        half.close()
