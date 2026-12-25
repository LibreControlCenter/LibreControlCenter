"""The report of a month, the same thing at several sites, and findings at the log server. Everything here is made up."""
import time

import pytest

from lcc import findings as fi, month
from lcc.access import Accounts
from lcc.load import edit_site, load_site
from lcc.store import Store
from lcc.syslog import Onward
from test_features import files, root  # noqa: F401
from test_syslog import Listener, to

CAM = {"mac": "02:c1:00:00:00:05", "ip": "192.168.20.41", "name": "camera <b>yard</b>"}
NOW = time.mktime((2026, 12, 20, 12, 0, 0, 0, 0, -1))
DAY = 86400


def test_which_month():
    a, b = month.bounds("2026-12")
    assert time.localtime(a)[:5] == (2026, 12, 1, 0, 0) and time.localtime(b)[:5] == (2027, 1, 1, 0, 0)
    assert month.bounds("2026-11")[1] == a
    for bad in ("2026-13", "2026", "../2026-12", ""):
        with pytest.raises(ValueError):
            month.bounds(bad)


def test_on_paper(root):          # noqa: F811
    site, store = load_site(root / "s"), Store()
    fi.book(site, store, [fi.calls(CAM, CAM["ip"], "9.9.9.77", 8443, 600, True, NOW - DAY)])
    fi.book(site, store, [fi.name(CAM, CAM["ip"], "bad.example", "www.bad.example", False, NOW - 40 * DAY)])
    fi.book(site, store, [fi.upload(CAM["mac"], "camera", 9, 1, NOW - DAY) | {"test": 1}])
    store.event("blind", "Nobody looks for known attacks: Snort does not run", "bad", at=NOW - 2 * DAY)
    store.event("applied", "camera is isolated for 24 h", "info", CAM["mac"], NOW - DAY)
    text = month.paper(site, store, "2026-12", NOW)
    assert "9.9.9.77, port 8443, every 10 minutes" in text and "1 in all: 0 sure, 1 likely" in text and "bad.example" not in text
    assert "camera &lt;b&gt;yard&lt;/b&gt;" in text and "<b>yard" not in text and "T1071" in text
    assert "Snort does not run" in text and "is isolated for 24 h" in text and "not over yet" in text
    assert "Nothing." in month.paper(site, store, "2026-10", NOW) and "deleted already" in month.paper(site, store, "2026-01", NOW)
    # Fine here is said, and still counted.
    [f] = [f for f in store.findings() if f["kind"] == "calls"]
    edit_site(root / "s", lambda d: d.__setitem__("detection", {"fine": [{"kind": "calls", "what": f["subject"]}]}))
    assert "meant to be so" in month.paper(load_site(root / "s"), store, "2026-12", NOW)


def test_every_kind_has_a_name():
    from typing import get_args

    from lcc.model import Fine
    assert set(month.KIND) == set(get_args(Fine.model_fields["kind"].annotation)) and set(fi.TECHNIQUE) <= set(month.KIND)


def test_the_same_at_two_sites(root):          # noqa: F811
    site, two, stores = load_site(root / "s"), "9.9.9.77", {n: Store() for n in ("a", "b", "c")}
    for n in ("a", "b"):
        fi.book(site, stores[n], [fi.calls(CAM, CAM["ip"], two, 443, 600, n == "b", NOW), fi.scan({"mac": CAM["mac"], "src": CAM["ip"], "who": "x", "dst": "192.168.10.1"}, "ports", 20, NOW)])
    fi.book(site, stores["c"], [fi.calls(CAM, CAM["ip"], "9.9.9.78", 443, 600, True, NOW)])
    [o] = month.everywhere({n: s.findings() for n, s in stores.items()})
    assert (o["kind"], o["subject"], o["severity"], set(o["sites"])) == ("calls", two, "likely", {"a", "b"}) and o["sites"]["a"][0]["who"] == CAM["name"]
    done = stores["a"].findings("kind = 'calls'")[0] | {"state": "done"}
    assert month.everywhere({"a": [done], "b": stores["b"].findings()}) == []


def test_a_log_server_gets_them(tmp_path, root):          # noqa: F811
    out, store, there, acc = Onward(), Store(), Listener(), Accounts(tmp_path / "accounts.db")
    site = to(there.port)
    fi.book(site, store, [fi.name(CAM, CAM["ip"], "old.example", "old.example", False, NOW)])
    assert out.pass_on("home", site, store, acc) == 0                          # from before a server was named
    hit = fi.name(CAM, CAM["ip"], "bad.example", "www.bad.example", False, NOW)
    fi.book(site, store, [hit])
    assert out.pass_on("home", site, store, acc) == 1
    fi.book(site, store, [hit])
    assert out.pass_on("home", site, store, acc) == 0                          # the same once more is nothing new
    [f] = store.findings("subject = 'bad.example'")
    store.put_finding(f | {"state": "done"})
    assert out.pass_on("home", site, store, acc) == 1
    new, done = there.wait(2)
    assert " finding [lcc@32473 " in new and all(x in new for x in ('state="open"', 'severity="likely"', 'kind="name"', 'detector="names"', 'technique="T1071.004"', f'device="{CAM["mac"]}"',
                                                                   'subject="bad.example"', 'other="www.bad.example"', 'count="1"'))
    assert new.startswith("<132>1 ") and 'state="done"' in done and 'count="2"' in done and done.startswith("<134>1 ")
