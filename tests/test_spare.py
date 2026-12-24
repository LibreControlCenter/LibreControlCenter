"""An access point that takes over for the router."""

import json
import re
import shutil
from pathlib import Path

import pytest

import lcc
from lcc import monitor
from lcc.load import edit_site, load_site
from lcc.render import SERVICES, packages_of, render

DEMO = Path(__file__).parent.parent / "examples" / "demo"
FACTS = json.loads((Path(lcc.__file__).parent / "demo_site/facts/gw.json").read_text())
FILES = Path(lcc.__file__).parent / "files"


@pytest.fixture
def site(tmp_path):
    shutil.copytree(DEMO, tmp_path / "demo")
    # As the page does it: the router's line, over a port of its own.
    return edit_site(tmp_path / "demo", lambda d: d["devices"][1].update(stands_in=dict(d["devices"][0]["wan"]) | {"port": "wan"}))


def files(site, device):
    return {f.dest: f.content for f in render(site, device, FACTS if device == "gw" else None)}


def test_it_has_all_of_the_router_with_it(site):
    ap, gw = files(site, "ap-hall"), files(site, "gw")
    at = "/etc/lcc/spare/files"
    for f in ("/etc/config/firewall", "/etc/config/dhcp", "/etc/lcc/cut.sh"):
        # All but what is there for the access points, of which none is left, and the name of the one it stands in for.
        own = r"config \w+ '(radius_lan|node_ap_hall|the_router)'\n.*?\n\n"
        assert re.sub(own, "", ap[at + f], flags=re.S) == re.sub(own, "", gw[f], flags=re.S), f
    assert "option name 'demo-gw'\n\toption ip '192.168.10.1'" in ap[at + "/etc/config/dhcp"]
    net = ap[f"{at}/etc/config/network"]
    main = net[net.index("config interface 'lan'"):].split("\nconfig ")[0]
    assert re.findall(r"ipaddr '(.*)'", main) == ["192.168.10.1/24", "192.168.10.2/24", "169.254.253.2/30"]
    assert "option device 'wan'" in net[net.index("config interface 'wan'"):]
    # Until then it is an access point, and both can be told apart by the address nobody else has.
    assert "proto 'none'" in ap["/etc/config/network"] and "169.254.253.2/30" in ap["/etc/config/network"] and "192.168.10.1/24" not in ap["/etc/config/network"]
    assert "169.254.253.1/30" in gw["/etc/config/network"]
    assert not any(k.startswith("/etc/lcc/spare") for k in gw)
    # Only the router says at the modem that it is there, and not the one that stands in for it.
    assert "169.254.253.5/30" in gw["/etc/config/network"] and "169.254.253.5/30" not in net and ap["/etc/lcc/spare/line"] == "wan\n"


def test_what_runs_on_it_and_when(site):
    ap = files(site, "ap-hall")
    assert "service dnsmasq off" in ap["/etc/lcc/own"] and "service dnsmasq on" in ap["/etc/lcc/spare/files/etc/lcc/own"]
    assert {"dhcp", "firewall", "cut"} <= set(ap["/etc/lcc/spare/take"].split()) and "cut" not in ap["/etc/lcc/spare/back"].split()
    # What takes over must not clear itself away when it does.
    for f in ("/etc/lcc/stand.sh", "/etc/init.d/lcc-stand", "/etc/lcc/spare/reload"):
        assert f"file {f}\n" in ap["/etc/lcc/spare/files/etc/lcc/own"]
    install, remove = packages_of(site, "ap-hall")
    assert "iputils-arping" in install and any(p.startswith("dnsmasq") for p in install) and not set(install) & set(remove)
    assert "iputils-arping" in packages_of(site, "gw")[0]


def test_what_cannot_be(site, tmp_path):
    for change, words in ((lambda d: d["devices"][0].update(stands_in={"port": "lan4"}), "only an access point"),
                          (lambda d: d["devices"][1].update(stands_in={"port": "lan"}), "a port of its own")):
        with pytest.raises(ValueError, match=words):
            edit_site(tmp_path / "demo", change)


def test_the_controller_follows(site):
    snap = lambda **k: monitor.DeviceState(snap={"time": 1.0} | k)   # noqa: E731
    gone = snap()
    gone.error = "no route"
    assert monitor.as_it_is(site, {"gw": gone, "ap-hall": snap(standing=None)}).gateway.name == "gw"
    now = monitor.as_it_is(site, {"gw": gone, "ap-hall": snap(standing=1)})
    assert now.gateway.name == "ap-hall" and now.stood.name == "gw" and [d.name for d in now.devices] == ["ap-hall", "gw"]
    assert not site.stood and site.gateway.name == "gw"
    seen = monitor.view(now, {"gw": gone, "ap-hall": snap(standing=1)}, [], 10)
    assert seen["standing"] == "ap-hall" and not seen["devices"]["gw"]["reachable"]


def test_every_service_of_ours_survives_new_firmware():
    """Its link has the number its script asks for."""
    for f in FILES.glob("lcc-*.init"):
        if f.name == "lcc-apply.init":
            continue
        n = re.search(r"^START=(\d+)", f.read_text(), re.M).group(1)
        assert SERVICES.get(f"/etc/init.d/{f.stem}") == f"/etc/rc.d/S{n}{f.stem}", f.name
