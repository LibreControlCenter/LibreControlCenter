"""Somebody who may do everything on one site gets nowhere else with it: not to
the controller, and not to another site."""
import json
import os
import shutil
from pathlib import Path

import pytest
from pydantic import ValidationError

from lcc import actions, config, credentials, model, state, transport, uci
from lcc.alerts import Watch
from lcc.load import _resolve, _yaml, load_facts, load_secrets, load_site
from lcc.model import Connect, Site
from lcc.render import render

DEMO = Path(__file__).parent.parent / "examples" / "demo"


def site(change):
    x = _resolve(_yaml().load((DEMO / "site.yml").read_text()), load_secrets(DEMO / "secrets.yml", None))
    change(x)
    return Site.model_validate(x)


@pytest.mark.parametrize("name", ["../../other/facts/gw", "a/b", "..", "-oProxyCommand=x", "a b", "a\nb", ""])
def test_a_device_is_called_what_a_file_can_be(name):
    with pytest.raises(ValidationError):
        site(lambda x: x["devices"][-1].update(name=name))


@pytest.mark.parametrize("host", ["-oProxyCommand=x", "a;reboot", "$(id)", "a b", "{{ x }}", "a\nb", "a'b", ""])
def test_a_host_is_a_host(host):
    with pytest.raises(ValidationError):
        Connect(host=host)


@pytest.mark.parametrize("host", ["192.168.1.1", "fe80::1%eth0", "gw.example.com", "2001:db8::1", "my_router"])
def test_and_what_is_one_is_taken(host):
    assert Connect(host=host).host == host


def test_ansible_runs_nothing_that_stands_in_a_site(tmp_path):
    """Its templates can start a program here, on the controller."""
    trap = lambda n: f"x{{{{ lookup('pipe', 'touch {tmp_path / n}') }}}}"      # noqa: E731
    book = tmp_path / "it.yml"
    book.write_text("- hosts: all\n  gather_facts: false\n  connection: local\n  tasks:\n"
                    "    - copy: {content: \"{{ keys | join('\\n') }}{{ deep.a[0] }}{{ num + 1 }}{{ yes_ }}\", dest: \"" + str(tmp_path / "out") + "\"}\n")
    hv = {"keys": [trap("one")], "deep": {"a": [trap("two")]}, "num": 1, "yes_": True, "ansible_python_interpreter": __import__("sys").executable}
    was, transport.PLAYBOOKS = transport.PLAYBOOKS, tmp_path
    try:
        (tmp_path / "ansible.cfg").write_text("")
        rc, log = transport._single("gateway", "gw", hv, "it.yml")
    finally:
        transport.PLAYBOOKS = was
    assert rc == 0, log
    assert (tmp_path / "out").read_text() == trap("one") + trap("two") + "2True" and not (tmp_path / "one").exists() and not (tmp_path / "two").exists()
    assert json.loads(transport.as_it_is({"a": [1, None, True]})) == {"a": [1, None, True]}
    assert os.environ.get("HOME")


def test_two_sites_with_the_same_name_do_not_get_each_others_alerts(tmp_path):
    for n in ("one", "two"):
        shutil.copytree(DEMO, tmp_path / n)
        with (tmp_path / n / "site.yml").open("a") as f:
            f.write(f"alerts: {{webhook: 'https://{n}.example.com/'}}\n")
    one, two = load_site(tmp_path / "one"), load_site(tmp_path / "two")
    assert one.name == two.name and (one.id, two.id) == ("one", "two") and one.model_copy().id == "one"
    got = []

    def send(url, body):
        if "one" in url:
            raise OSError("down")
        got.append((url, body["message"]))
    w = Watch()
    w.send = send
    w.tell(one, [{"kind": "line", "text": "of one", "level": "bad", "at": 0, "who": None}])
    w.tell(two, [{"kind": "line", "text": "of two", "level": "bad", "at": 0, "who": None}])
    assert got == [("https://two.example.com/", "of two")]


NASTY = ("x'; touch /tmp/OWNED; '", "x\ndhcp-script=/tmp/OWNED\n", "x\rOWNED", "x$(OWNED)", "x`OWNED`", 'x"OWNED"', "x,OWNED", "OWNED\n", "../../OWNED")


def everything_on(s):
    facts = load_facts(DEMO)
    return {(d.name, f.dest): f.content for d in s.devices for f in render(s, d.name, facts.get(d.name))}


def probe(x, **more):
    x["clients"].append({"name": "probe", "mac": "02:00:00:00:00:99", "network": "lan", "host": 99} | more)


@pytest.mark.parametrize("text", NASTY)
def test_everyday_rights_write_no_lines_on_a_device(text):
    """The name goes into the settings of the router's DNS. All else somebody
    with everyday rights may type stays on the controller, or is quoted."""
    with pytest.raises(ValidationError):
        site(lambda x: probe(x, name=text))
    plain = everything_on(site(probe))
    for change in (lambda x: probe(x, title=text), lambda x: probe(x, note=text),
                   lambda x: (probe(x), x.update(groups=[{"name": text, "members": ["probe"]}])),
                   lambda x: (probe(x), x.update(banned=[{"mac": "02:00:00:00:00:98", "name": text}]))):
        try:
            got = everything_on(site(change))
        except ValidationError:
            continue
        assert not [k for k, v in got.items() if "OWNED" in v and not k[1].endswith(".json")]
        assert got.keys() >= plain.keys()


def test_hours_are_hours():
    """Everyday rights change them, and a script on the device reads them."""
    hours = lambda **w: site(lambda x: x["wifi"]["wlans"][0].update(hours=[{"start": "08:00", "stop": "22:00"} | w]))      # noqa: E731
    assert hours(days=["mon"]).wifi.wlans[0].hours
    for text in (*NASTY, "08:00\n", "24:61", "8"):
        for wrong in ({"start": text}, {"stop": text}, {"days": [text]}):
            with pytest.raises(ValidationError):
                hours(**wrong)


def test_nothing_after_the_end():
    with pytest.raises(ValidationError):
        site(lambda x: probe(x, mac="02:00:00:00:00:99\n"))
    for pattern in (model.NAME, model.MAC, model.HOSTNAME, credentials.USER, credentials.PASSWORD, actions.HOST, config.CONFIG, uci._NAME):
        assert "\\Z" in pattern.pattern


def test_a_port_is_called_what_the_kernel_allows():
    """They stand in the script that shuts somebody out, between quotes."""
    def named(text, where):
        def change(x):
            gw = next(d for d in x["devices"] if d["role"] == "gateway")
            if where == "wan":
                gw["wan"]["port"] = text
            else:
                gw["ports"][text] = "lan"
        return site(change)
    for where in ("wan", "ports"):
        for text in (*NASTY, "eth1'", "a" * 16, "", "eth 1"):
            with pytest.raises(ValidationError):
                named(text, where)
        for text in ("eth9", "lan-9", "sfp_9", "br-x.7", "lan9@eth0"):
            assert named(text, where)


def test_no_more_networks_than_the_checks_have_room_for():
    def many(count):
        def change(x):
            have = x["networks"]
            have += [{"name": f"more{i}", "vlan": 1000 + i, "address": f"10.200.{i}.1/24"} for i in range(count - len(have))]
        return site(change)
    assert len(many(100).networks) == 100
    with pytest.raises(ValidationError, match="at most 100"):
        many(101)


def test_a_commit_is_no_option(tmp_path):
    shutil.copytree(DEMO.resolve(), tmp_path / "demo")
    git = lambda *a: state.git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", *a)      # noqa: E731
    git("init", "-q"), git("add", "."), git("commit", "-qm", "x")
    (tmp_path / "out:demo").mkdir()
    assert state.file_at(tmp_path / "demo", f"--output={tmp_path}/out", "site.yml") is None
    assert not list((tmp_path / "out:demo").iterdir()) and state.file_at(tmp_path / "demo", "HEAD", "site.yml")
