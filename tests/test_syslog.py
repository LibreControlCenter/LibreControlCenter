"""The controller's own record on its way to a log server."""

import re
import socket
import threading
from pathlib import Path

import pytest

from lcc.access import Accounts
from lcc.load import load_site
from lcc.model import LogServer
from lcc.store import Store
from lcc.syslog import Onward, line

DEMO = Path(__file__).parent.parent / "examples" / "demo"


class Listener:
    """A log server that keeps what it gets."""
    def __init__(self):
        self.s = socket.create_server(("127.0.0.1", 0))
        self.port, self.got = self.s.getsockname()[1], []
        self.t = threading.Thread(target=self.run, daemon=True)
        self.t.start()

    def run(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            with c:
                data = b""
                while x := c.recv(65536):
                    data += x
                self.got += data.decode().splitlines()

    def wait(self, n):
        for _ in range(100):
            if len(self.got) >= n:
                break
            threading.Event().wait(.02)
        return self.got


def to(port, proto="tcp"):
    site = load_site(DEMO)
    return site.model_copy(update={"system": site.system.model_copy(update={"log_server": LogServer(host="127.0.0.1", port=port, proto=proto)})})


@pytest.fixture
def acc(tmp_path):
    return Accounts(tmp_path / "accounts.db")


def test_it_goes_there_once_in_order_and_from_now_on(acc):
    out, store, there = Onward(), Store(), Listener()
    store.event("line", "from before", "bad", at=10)
    assert out.pass_on("home", to(there.port), store, acc) == 0
    store.event("box", "gw does not answer", "bad", "gw", at=1000)
    acc.note("kim", "192.0.2.7", "home", "Edit wlans", {"key": 'a "quoted" ] one'}, 200)
    acc.note("kim", "192.0.2.7", "elsewhere", "Edit wlans", {}, 200)
    acc.note("eve", "192.0.2.8", None, "Sign-in", {}, 401)
    assert out.pass_on("home", to(there.port), store, acc) == 3 and out.pass_on("home", to(there.port), store, acc) == 0
    got = there.wait(3)
    assert len(got) == 3 and "gw does not answer" in got[0] and "kim: Edit wlans" in got[1] and "eve: Sign-in" in got[2]
    assert got[0].startswith("<132>1 1970-01-01T00:16:40Z home lcc - box [") and r'\"quoted\\\" \] one' in got[1]


def test_what_did_not_arrive_is_sent_again(acc):
    out, store, there = Onward(), Store(), Listener()
    out.pass_on("home", to(there.port), store, acc)
    store.event("line", "gone", "bad")
    with socket.create_server(("127.0.0.1", 0)) as s:
        nobody = s.getsockname()[1]
    with pytest.raises(OSError):
        out.pass_on("home", to(nobody), store, acc)
    assert out.pass_on("home", to(there.port), store, acc) == 1 and "gone" in there.wait(1)[0]


def test_without_a_server_nothing_goes_and_later_only_what_is_new(acc):
    out, store, there = Onward(), Store(), Listener()
    out.pass_on("home", to(there.port), store, acc)
    store.event("line", "while there was none")
    assert out.pass_on("home", load_site(DEMO), store, acc) == 0
    assert out.pass_on("home", to(there.port), store, acc) == 0
    store.event("line", "since then")
    assert out.pass_on("home", to(there.port), store, acc) == 1 and "since then" in there.wait(1)[0]


def test_over_udp(acc):
    out, store = Onward(), Store()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        s.settimeout(3)
        site = to(s.getsockname()[1], "udp")
        out.pass_on("home", site, store, acc)
        store.event("new", "phone joined lan")
        out.pass_on("home", site, store, acc)
        assert s.recv(9000).endswith(b"phone joined lan")


def test_a_message_stays_one_line():
    got = line(0, 6, "a b", "new", "one\ntwo", {"name": "x\ny", "odd key!": 1})
    assert b"\n" not in got and re.match(rb'<134>1 \S+ a_b lcc - new \[lcc@32473 name="x y" odd_key_="1"\] one two$', got)
