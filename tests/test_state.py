"""What is applied, what is pending, and going back."""

import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lcc import state
from lcc.load import load_secrets
from lcc.server import Config, create_app

DEMO = Path(__file__).parent.parent / "examples" / "demo"


def git(d, *args):
    return subprocess.run(["git", "-C", str(d), *args], capture_output=True, text=True,
                          check=True).stdout


@pytest.fixture
def site(tmp_path):
    root = tmp_path / "sites"
    shutil.copytree(DEMO, root / "demo")
    git(root, "init", "-q")
    git(root, "-c", "user.name=t", "-c", "user.email=t@t", "add", ".")
    git(root, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "start")
    return root


@pytest.fixture
def api(site):
    return TestClient(create_app(Config(site)))


def applied_now(site):
    d = site / "demo"
    state.record(d, ["gw", "ap-hall"], state.head(d))


def test_one_field_of_a_wlan_keeps_the_rest(api):
    wlan = next(w for w in api.get("/api/sites/demo/wlans").json() if w["id"] == "visitors")
    r = api.put("/api/sites/demo/wlans/visitors", json=wlan | {"hidden": True})
    assert r.status_code == 200
    after = next(w for w in api.get("/api/sites/demo/wlans").json() if w["id"] == "visitors")
    assert after == wlan | {"hidden": True}


def test_never_applied(api):
    p = api.get("/api/sites/demo/pending").json()
    assert p["never_applied"] is True and p["changes"] == []


def test_pending_lists_objects(api, site):
    applied_now(site)
    assert api.get("/api/sites/demo/pending").json()["changes"] == []
    api.put("/api/sites/demo/clients/tablet", json={"mac": "02:00:00:00:00:99", "network": "lan", "host": 77})
    wlan = next(w for w in api.get("/api/sites/demo/wlans").json() if w["id"] == "main")
    api.put("/api/sites/demo/wlans/main", json=wlan | {"encryption": "sae"})
    api.put(f"/api/sites/demo/secrets/{wlan['key']['$secret']}", json={"value": "another-one-1"})
    rules = [r["id"] for r in api.get("/api/sites/demo/rules").json()]
    api.post(f"/api/sites/demo/rules/{rules[-1]}/move", json={"before": rules[0]})
    p = api.get("/api/sites/demo/pending").json()
    got = {(c.get("collection") or c.get("section") or c.get("secret"), c.get("key"), c["op"])
           for c in p["changes"]}
    assert got == {("clients", "tablet", "added"), ("wlans", "main", "changed"),
                   ("rules", None, "reordered"), (wlan["key"]["$secret"], None, "changed")}
    w = next(c for c in p["changes"] if c.get("key") == "main")
    assert w["fields"] == [{"field": "encryption", "old": None, "new": "sae"}]   # was the default
    assert "another-one-1" not in str(p)
    assert len(p["commits"]) == 4


def test_discard_one_then_all(api, site):
    d = site / "demo"
    api.put("/api/sites/demo/clients/tablet", json={"mac": "02:00:00:00:00:99", "network": "lan", "host": 77})
    api.put("/api/sites/demo/clients/phone", json={"mac": "02:00:00:00:00:98", "network": "lan", "host": 78})
    applied_now(site)
    before_site = (d / "site.yml").read_text()
    before_secrets = load_secrets(d / "secrets.yml")
    assert api.delete("/api/sites/demo/clients/tablet").status_code == 200
    api.put("/api/sites/demo/clients/laptop", json={"mac": "02:00:00:00:00:97", "network": "lan", "host": 79})
    api.put("/api/sites/demo/secrets/wifi_main", json={"value": "changed-key-1"})
    r = api.post("/api/sites/demo/discard", json={"objects": [{"collection": "clients", "key": "tablet"}]})
    assert r.status_code == 200
    names = [c["name"] for c in api.get("/api/sites/demo/clients").json()]
    assert names == ["nas", "printer", "thermostat", "tablet", "phone", "laptop"]   # back in its place
    assert git(site, "log", "-1", "--format=%s").strip() == "Discard client tablet"
    api.post("/api/sites/demo/discard", json={"objects": [{"secret": "wifi_main"}]})
    assert load_secrets(d / "secrets.yml") == before_secrets
    api.post("/api/sites/demo/discard", json={})
    assert (d / "site.yml").read_text() == before_site
    assert api.get("/api/sites/demo/pending").json()["changes"] == []


def test_discard_needs_an_applied_state(api):
    assert api.post("/api/sites/demo/discard", json={}).status_code == 422


def test_status_and_schema(api, site):
    applied_now(site)
    st = api.get("/api/sites/demo/status").json()
    assert {d["name"]: d["current"] for d in st["devices"]} == {"gw": True, "ap-hall": True}
    sc = api.get("/api/schema").json()
    assert "sae-mixed" in sc["encryption"] and "dest_port" in sc["rule_keys"]


def test_the_same_settings_are_read_once(site, api, monkeypatch):
    applied_now(site)
    d = site / "demo"
    f = d / "site.yml"
    f.write_text(f.read_text() + "\n# somebody was here\n")
    git(site, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "a word")
    read = []
    load = state._rt
    monkeypatch.setattr(state, "_rt", lambda: read.append(1) or load())
    for _ in range(2):
        for path in ("", "/pending", "/status", "/secrets"):
            assert api.get(f"/api/sites/demo{path}").status_code == 200
    assert len(read) <= 2                                   # as it is, and as it was applied
    # What one has got and changed is not what the next one gets.
    state.plain_now(d)["networks"].clear()
    assert state.plain_now(d)["networks"]
    # A change is seen at once, whoever made it and however.
    f.write_text(f.read_text().replace("hidden: true", "hidden: false", 1) + "title: Another\n")
    assert api.get("/api/sites/demo").json()["title"] == "Another"
    assert {"section": "title"}.items() <= next(c for c in api.get("/api/sites/demo/pending").json()["changes"] if c.get("section") == "title").items()


def test_what_was_opened_with_one_password_stays_closed_to_another(tmp_path):
    from ansible.parsing.vault import AnsibleVaultError, VaultLib, VaultSecret
    (tmp_path / "right").write_text("right")
    (tmp_path / "wrong").write_text("wrong")
    f = tmp_path / "secrets.yml"
    f.write_bytes(VaultLib([("default", VaultSecret(b"right"))]).encrypt(b"key: one"))
    assert load_secrets(f, tmp_path / "right") == {"key": "one"}
    with pytest.raises(AnsibleVaultError):
        load_secrets(f, tmp_path / "wrong")
    f.write_bytes(VaultLib([("default", VaultSecret(b"right"))]).encrypt(b"key: two"))
    assert load_secrets(f, tmp_path / "right") == {"key": "two"}
