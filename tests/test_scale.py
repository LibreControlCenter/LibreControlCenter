"""Many sites in one controller: none of them holds up another."""
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lcc.load import load_site
from lcc.server import Config, create_app

DEMO = Path(__file__).parent.parent / "examples" / "demo"
SITES = 60


@pytest.fixture
def many(tmp_path):
    for n in range(SITES):
        d = tmp_path / "sites" / f"s{n:02}"
        d.mkdir(parents=True)
        for f in ("site.yml", "secrets.yml"):
            shutil.copy(DEMO / f, d)
    git = lambda *a: subprocess.run(["git", "-C", str(tmp_path / "sites"), "-c", "user.name=t", "-c", "user.email=t@t", *a], check=True, capture_output=True)  # noqa: E731
    git("init", "-q")
    git("add", ".")
    git("commit", "-qm", "x")
    return tmp_path


def test_a_dead_site_holds_up_no_other(many):
    seen, dead = {}, {"s01", "s02", "s03"}

    def poll(site, name):
        if here[id(site)] in dead:
            time.sleep(4)
            raise RuntimeError("no answer in time")
        seen.setdefault(here[id(site)], []).append(time.monotonic())
        time.sleep(0.1)
        return {"time": time.time(), "netdevs": {}, "wifi": [], "interfaces": {}, "fdb": {}, "leases": [], "neighbours": [], "system": {}, "internet": {"online": True, "ms": 9}}
    app = create_app(Config(many / "sites", monitor_interval=5, data=many / "data"))
    ctl, here = app.state.controller, {}
    load = ctl.monitor.load

    def known(name):
        site = load(name)
        here[id(site)] = name
        return site
    ctl.monitor.load, ctl.monitor._poll, ctl.monitor.daily = known, poll, None
    with TestClient(app) as c:
        start = time.monotonic()
        while len(seen) < SITES - len(dead) and time.monotonic() - start < 30:
            time.sleep(0.1)
        assert len(seen) == SITES - len(dead)
        t = time.monotonic()
        assert len(c.get("/api/sites").json()) == SITES and time.monotonic() - t < 3
        while min(len(v) for v in seen.values()) < 6 and time.monotonic() - start < 60:       # three devices each, twice
            time.sleep(0.2)
        assert min(len(v) for v in seen.values()) >= 4


def test_a_site_is_read_again_when_it_changed(many):
    d = many / "sites" / "s00"
    time.sleep(0.2)
    first = load_site(d)
    assert load_site(d) is first
    text = (d / "site.yml").read_text()
    for name in ("one", "two", "six"):                 # as fast as it goes, and of the same length
        (d / "site.yml").write_text(text.replace("name: demo", f"name: {name}", 1))
        assert load_site(d).name == name
    (d / "secrets.yml").write_text((d / "secrets.yml").read_text().replace("demo-main-key", "other-main-key"))
    assert load_site(d).wifi.wlans[0].key == "other-main-key"
