"""A page before the internet, and the vouchers for it."""
import json
import subprocess
import time

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

import lcc.actions
from lcc import credentials, vouchers
from lcc.load import load_site
from lcc.server import Config, create_app
from test_features import files, root  # noqa: F401


def welcome(net="visitors", **x):
    def change(d):
        n = next(n for n in d["networks"] if n["name"] == net)
        n.pop("new_devices", None), n.pop("welcome", None)
        if x:
            n["welcome"] = {k: v for k, v in x.items() if v is not None}
    return change


def guests(root):
    return next(n for n in load_site(root / "s").networks if n.name == "visitors")


def test_only_what_it_needs_and_only_there(root):
    f = files(root, change=welcome(title="Café $(reboot)", text="`x`", hours=2))
    sh, v = f["/etc/lcc/cut.sh"].content, guests(root).vlan
    assert "reboot" not in sh and "`" not in sh and subprocess.run(["sh", "-n"], input=sh, text=True).returncode == 0
    assert f"add set inet lcc in_{v} " in sh and sh.count("redirect to :2080") == 1 and f'"br-lan.{v}" ether saddr != @in_{v}' in sh
    assert json.loads(f["/etc/lcc/welcome.json"].content)[str(v)]["title"] == "Café $(reboot)"
    assert "option name 'Allow-Welcome-visitors'" in f["/etc/config/firewall"].content
    assert "file /etc/lcc/welcome.uc" in f["/etc/lcc/own"].content
    f = files(root, change=welcome())
    assert "greet" in f["/etc/lcc/cut.sh"].content and "redirect" not in f["/etc/lcc/cut.sh"].content      # only the line that takes it away
    assert not [x for x in f if "welcome" in x] and "2080" not in f["/etc/config/firewall"].content


def test_where_it_cannot_be(root):
    with pytest.raises((ValidationError, ValueError), match="cannot pass"):
        files(root, change=welcome(load_site(root / "s").management_network, hours=1))
    with pytest.raises((ValidationError, ValueError), match="either wait"):
        files(root, change=lambda d: next(n for n in d["networks"] if n["name"] == "visitors").update(new_devices="wait", welcome={"hours": 1}))


@pytest.fixture
def there(root, monkeypatch):
    files(root, change=welcome(vouchers=True))
    sent = []

    def shell(site, dev, cmd, seconds, ssh, given=None, **kw):
        sent.append(given)
        return "done\n"
    monkeypatch.setattr(lcc.actions, "shell", shell)
    app = create_app(Config(root, monitor_interval=0))
    with TestClient(app) as c:
        yield c, app.state.controller, sent


def test_made_used_over_and_taken_back(there, root):
    c, ctl, sent = there
    site = load_site(root / "s")
    assert c.post("/api/sites/s/vouchers", json={"network": site.management_network}).status_code == 422
    r = c.post("/api/sites/s/vouchers", json={"network": "visitors", "count": 3, "minutes": 60, "note": "Room 4"}).json()
    codes = [v["code"] for v in r["made"]]
    assert r["failed"] is None and len(set(codes)) == 3 and all(set(x) <= set(vouchers.LETTERS) and len(x) == 8 for x in codes)
    assert sent[-1].splitlines() == [f"{x} {guests(root).vlan} 60 1 0" for x in codes]
    now = time.time()

    def poll(used="", list_=None, at=now):
        text = vouchers.listing(site, vouchers.all_of(ctl.store("s")))
        vouchers.settle(ctl, "s", site, {site.gateway.name: {"vouchers": {"list": list_ or credentials.digest(text), "used": used}}}, at)
        return {v["code"]: v for v in c.get("/api/sites/s/vouchers").json()}
    n = len(sent)
    got = poll(f"{codes[0]} {int(now) - 60} 02:66:00:00:00:21\n")[codes[0]]
    assert got["macs"] == [{"mac": "02:66:00:00:00:21", "name": None}] and not got["over"] and len(sent) == n
    # A gateway that was replaced has another list, or none.
    poll(list_="none")
    assert len(sent) == n + 1 and len(sent[-1].splitlines()) == 3
    # Another name for the network changes nothing for whoever has one.
    from lcc.model import Site
    raw = site.model_copy(update={"networks": [x.model_copy(update={"name": "callers"}) if x.name == "visitors" else x for x in site.networks]})
    assert isinstance(raw, Site) and vouchers.listing(raw, vouchers.all_of(ctl.store("s"))) == sent[-1]
    ident = next(v["id"] for v in c.get("/api/sites/s/vouchers").json() if v["code"] == codes[1])
    assert "Room 4" in c.delete(f"/api/sites/s/vouchers/{ident}").json()["words"] and codes[1] not in sent[-1]
    assert c.delete(f"/api/sites/s/vouchers/{ident}").status_code == 404
    # A week after it was over it is gone, with who used it.
    assert codes[0] in poll(at=now + 6 * 86400) and codes[0] not in poll(at=now + 8 * 86400)
    assert codes[2] in {v["code"] for v in c.get("/api/sites/s/vouchers").json()}
    assert "vouchers" in credentials.pack(ctl.store("s"))["notes"]
