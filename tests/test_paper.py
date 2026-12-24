"""The network on paper: what is in it, and what must not be."""
import re

from fastapi.testclient import TestClient

from lcc.load import edit_site, load_secrets, load_site
from lcc.paper import paper
from test_credentials import S, house  # noqa: F401
from test_features import root  # noqa: F401


def text(html):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


def test_what_is_in_it(house, root):  # noqa: F811
    got = TestClient(house).get(f"{S}/paper").json()
    t = text(got["html"])
    assert re.fullmatch(r"s-network-\d{4}-\d\d-\d\d\.html", got["name"])
    for x in ("192.168.10.1", "ssh root@192.168.10.2", "192.168.10.100 to 192.168.10.249", "Demo-Visitors", "02:00:00:00:00:10",
              "printer (lan) TCP 631 allowed", "thermostat (things) Internet", "Force-DNS-visitors", "things (tagged 20)"):
        assert x in t, x


def test_no_password_and_no_key(house, root):  # noqa: F811
    d = root / "s"
    edit_site(d, lambda s: s["wifi"]["wlans"].append(
        {"id": "plain", "ssid": "Plain", "network": "lan", "bands": ["2g"], "encryption": "sae", "key": "in-plain-text-1"}))
    html = TestClient(house).get(f"{S}/paper").json()["html"]
    site = load_site(d, None)
    for secret in [*load_secrets(d / "secrets.yml", None).values(), "in-plain-text-1", *(k.split()[1] for k in site.access.ssh_keys)]:
        assert str(secret) not in html
    assert "Plain" in html and "None of this was on the devices yet" in html


def test_names_are_text(house, root):  # noqa: F811
    d = root / "s"
    edit_site(d, lambda s: s["clients"][0].update(title="<b>N&S</b>", note="under <the> stairs"))
    site = load_site(d, None)
    html = paper(site, {}, waiting=1, commit=None, now=0)
    assert "&lt;b&gt;N&amp;S&lt;/b&gt;" in html and "under &lt;the&gt; stairs" in html
    assert "1 change in here was not on the devices yet" in html


def test_a_rule_that_is_off_is_not_in_it(house, root):  # noqa: F811
    d = root / "s"
    edit_site(d, lambda s: s["firewall"]["rules"][4].update(enabled=0))
    assert "Allow-visitors-Printer" not in TestClient(house).get(f"{S}/paper").json()["html"]
