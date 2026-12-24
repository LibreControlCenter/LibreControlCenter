"""The report for whoever helps: that it helps, and that nothing private is in it."""
import json
import re

import pytest
from fastapi.testclient import TestClient

from lcc.load import load_secrets
from lcc.report import Hidden, _schema, report
from lcc.server import Job
from test_credentials import S, house  # noqa: F401
from test_features import root  # noqa: F401


def words(x):
    """Every text in there, the names of the settings too."""
    if isinstance(x, dict):
        return {str(k) for k in x} | set().union(*map(words, x.values()))
    return set().union(*map(words, x)) if isinstance(x, list) else {x} if isinstance(x, str) else set()


def hidden(x):
    h = Hidden()
    return h.settings(x, [_schema()])


def test_of_a_whole_site_only_our_own_words_are_left(house, root):  # noqa: F811
    d = root / "s"
    raw, got = (d / "site.yml").read_text(), TestClient(house).get(f"{S}/report").json()
    assert re.fullmatch(r"lcc-report-\d{4}-\d\d-\d\d\.json", got["name"])
    t = got["text"]
    r = json.loads(t)
    for private in (*load_secrets(d / "secrets.yml", None).values(), *(n for n in load_secrets(d / "secrets.yml", None) if n not in json.dumps(_schema())), "Demo", "192.168", "02:00:00", "printer", "thermostat",
                    "visitors", "Berlin", "ssh-ed25519"):
        assert str(private) not in t, private
    assert "printer" in raw and "192.168" in raw                     # or the test says nothing
    s = r["settings"]
    assert [n["vlan"] for n in s["networks"]] == [10, 20, 30] and s["wifi"]["wlans"][0]["bands"] == ["2g", "5g"]
    assert s["wifi"]["wlans"][3]["network"] == s["networks"][2]["name"]        # what belongs together can still be seen
    assert s["firewall"]["rules"][0]["target"] == "ACCEPT" and s["networks"][0]["address"].startswith("private-ipv4-24-")


@pytest.mark.parametrize("where", [
    {"wifi": {"wlans": [{"id": "x", "key": 1234567890}]}},                             # a password of digits is a number in YAML
    {"wifi": {"wlans": [{"id": "x", "key": "1234567890"}]}},
    {"devices": [{"name": "gw", "extra": {"network": [{"type": "interface", "options": {"pincode": 1234567890}}]}}]},
    {"devices": [{"name": "gw", "extra": {"network": [{"type": "interface", "options": {"1234567890": 1}}]}}]},
    {"devices": [{"name": "gw", "files": [{"path": "/etc/x", "content": "token 1234567890"}]}]},
    {"firewall": {"rules": [{"id": "a", "name": 1234567890, "dest_port": 1234567890}]}},
    {"nobody_knows_this": {"1234567890": [1234567890, {"a": "1234567890"}]}},
    {"alerts": {"webhook": "https://1234567890.example/x"}}])
def test_what_nobody_thought_of_is_hidden(where):
    assert "1234567890" not in json.dumps(hidden(where))


def test_a_password_in_the_site_itself_and_a_site_that_is_broken(house, root):  # noqa: F811
    f = root / "s" / "site.yml"
    f.write_text(f.read_text().replace("  wlans:\n", "  wlans:\n    - {id: plain, ssid: Plain, network: nowhere, bands: [2g, 9g], key: in-plain-text-1}\n", 1))
    r = report(house.state.controller, "s")
    assert not words(r) & {"in-plain-text-1", "Plain", "nowhere", "9g"} and r["settings"]["wifi"]["wlans"][0]["bands"][0] == "2g"


def test_sentences_are_ours_or_not_there(house, root):  # noqa: F811
    c = house.state.controller
    c.jobs["1"] = Job("1", "s", "push", "anna", ["gw"], "failed", error="no site 'cabin'")
    c.jobs["2"] = Job("2", "s", "push", "anna", ["gw"], "failed", error="wpa_passphrase=hunter2hunter2 in line 4")
    c.jobs["3"] = Job("3", "elsewhere", "push", "anna", ["gw"], "failed", error="no site 'cabin'")
    c.store("s").event("new", "annas-phone joined lan", "info", "02:00:00:00:00:99")
    r = report(c, "s")
    said = {j["error"] for j in r["jobs"]}
    assert len(said) == 2 and any(re.fullmatch(r"no site <text-\d+>", x) for x in said) and any("not a sentence of this program" in x for x in said)
    assert re.fullmatch(r"<text-\d+> joined <\S+>", r["events"][0]["text"])
    for private in ("anna", "cabin", "hunter2", "02:00"):
        assert private not in json.dumps(r)


def test_it_is_for_whoever_may_do_everything():
    from lcc.access import ROUTES
    assert ROUTES["GET /api/sites/{site}/report"] == "everything"
