"""Names that follow the address of the internet line."""
import pytest

from lcc import ddns
from lcc.load import edit_site, load_site, write_secrets
from lcc.monitor import _names
from lcc.render import packages
from test_features import files, root  # noqa: F401


def of(root, *entries, **more):
    def change(d):
        d["ddns"] = [dict(e) for e in entries]
        for k, v in more.items():
            d[k] = v
    return files(root, change=change).get("/etc/config/ddns")


def section(f, name):
    got = f.content.split(f"config service '{name}'")[1].split("config ")[0]
    return dict(line.split(None, 2)[1:] for line in got.strip().splitlines() if line.strip())


HOME = {"name": "home.example.com", "service": "dyndns.org", "username": "me", "password": "word"}


def test_nothing_without_names(root):
    assert of(root) is None and not any(p.startswith("ddns") for p in packages(load_site(root / "s"), "gateway")[0])


def test_a_name(root):
    f = of(root, HOME)
    s = section(f, "home_example_com")
    assert f.secret and f.reload == ["service:ddns"]
    assert s["service_name"] == "'dyndns.org'" and s["lookup_host"] == s["domain"] == "'home.example.com'" and s["password"] == "'word'"
    assert s["ip_source"] == "'network'" and s["ip_network"] == "'wan'" and s["use_https"] == "'1'" and "dns_server" not in s
    assert {"ddns-scripts", "ddns-scripts-services"} <= set(packages(load_site(root / "s"), "gateway")[0])


@pytest.mark.parametrize("service, domain, user", [
    ("cloudflare.com-v4", "home@example.com", "Bearer"), ("hetzner.cloud", "example.com", "home"),
    ("dnsimple.com-v2", "example.com", None), ("Scaleway DNS", "home.example.com", "example.com"), ("netcup.com", "home.example.com", None)])
def test_each_provider_is_told_in_its_way(root, service, domain, user):
    s = section(of(root, {"name": "home.example.com", "service": service, "zone": "example.com", "password": "x"}), "home_example_com")
    assert s["domain"] == f"'{domain}'" and s.get("username") == (f"'{user}'" if user else None)
    assert f"ddns-scripts-{ddns.OWN[service][0]}" in packages(load_site(root / "s"), "gateway")[0]


def test_the_domain_itself(root):
    assert ddns.said("cloudflare.com-v4", "example.com", "example.com") == {"domain": "@example.com"}
    assert ddns.said("hetzner.cloud", "example.com", "example.com") == {"domain": "example.com", "username": "@"}


def test_another_provider_ipv6_and_from_outside(root):
    f = of(root, {"name": "my-home.example.com", "url": "https://dns.example.net/up?h=[DOMAIN]&a=[IP]", "ipv6": True, "outside": True},
           dns={"names": [{"name": "example.com", "address": "192.168.1.5"}]})
    four, six = section(f, "my__home_example_com"), section(f, "my__home_example_com_v6")
    assert four["ip_source"] == "'web'" and "ip_network" not in four and six["ip_network"] == six["interface"] == "'wan6'" and six["use_ipv6"] == "'1'"
    assert four["dns_server"] == "'9.9.9.9'"               # in the house the name leads somewhere else
    assert "ddns-scripts-services" not in packages(load_site(root / "s"), "gateway")[0]


@pytest.mark.parametrize("entry, why", [
    ({"name": "home.example.com"}, "needs a provider"),
    (HOME | {"url": "https://x.example/?[IP]"}, "needs a provider"),
    ({"name": "home.example.com", "service": "cloudflare.com-v4", "password": "x"}, "has to know the domain"),
    ({"name": "home.example.com", "service": "cloudflare.com-v4", "zone": "example.org"}, "is not in example.org"),
    (HOME | {"service": "nobody.example"}, "Input should be"),
    (HOME | {"line": "wan2"}, "no second line"),
    (HOME | {"name": "home"}, "match pattern"),
    ({"name": "home.example.com", "url": "https://x.example/"}, r"needs \[IP\]"),
    ({"name": "home.example.com", "url": "https://x.example/?[IP]'; reboot"}, "match pattern"),
])
def test_what_is_refused(root, entry, why):
    with pytest.raises(ValueError, match=why):
        of(root, entry)


def test_the_password_is_a_secret(root):
    write_secrets(root / "s", lambda s: s.update(ddns_home="hush"))
    from ruamel.yaml.comments import TaggedScalar
    site = edit_site(root / "s", lambda d: d.update(ddns=[HOME | {"password": TaggedScalar("ddns_home", style=None, tag="!secret")}]))
    assert site.ddns[0].password == "hush" and "hush" not in (root / "s/site.yml").read_text()


def test_what_the_page_is_told(root):
    of(root, HOME | {"ipv6": True}, HOME | {"name": "new.example.com"})
    got = _names(load_site(root / "s"), {"ddns": {"home_example_com": {"ip": "192.0.2.1", "ago": 60, "error": None},
                                                  "home_example_com_v6": {"ip": None, "ago": None, "error": "uclient-fetch Error: '4'"}}})
    assert got == {"home.example.com": {"ip": "192.0.2.1", "ago": 60, "error": "the provider does not answer, or refuses it"}}
