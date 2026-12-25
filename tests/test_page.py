"""The page's own logic, run under node, and whether the page reaches
everything the engine can do."""

import inspect
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from pydantic import BaseModel

from lcc import doc, model
from lcc.load import _rt

HERE = Path(__file__).parent
NEXT = HERE.parent / "src/lcc/web/next"
DEMO = HERE.parent / "examples/demo/site.yml"


@pytest.mark.skipif(not shutil.which("node"), reason="no node")
@pytest.mark.parametrize("name", ["net", "say"])
def test_logic(name):
    site = json.dumps(doc.to_json(_rt().load(DEMO.read_text())))
    r = subprocess.run(["node", str(HERE / f"{name}.test.mjs")], input=site, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr


# Settings nobody has to find on the page, each with the reason.
ELSEWHERE = {
    "Vpn.private_key": "made by the controller, never shown",
    "VpnPeer.public_key": "comes with adding a phone",
    "VpnPeer.preshared_key": "comes with adding a phone",
    "Exit.private_key": "comes with the provider's file",
    "Links.private_key": "made by the controller, never shown",
    "Counter.topic": "named after its rule",
    "Intrusion.key": "not on the page yet: comes with the one for findings (ROADMAP.md, Threat detection, 7)",
    "Intrusion.between": "not on the page yet, the same",
    "Detection.names": "not on the page yet, the same",
    "Detection.lists": "not on the page yet, the same",
    "Detection.isolate": "not on the page yet, the same",
    "Detection.hours": "not on the page yet, the same",
    "Detection.never": "not on the page yet, the same",
    "Detection.decoys": "not on the page yet, the same",
    "Detection.fine": "not on the page yet: comes with the one for findings (ROADMAP.md, Threat detection, 7)",
}


def test_every_setting_has_a_control():
    """A new field in the model without a place on the page fails here."""
    code = "\n".join(p.read_text() for p in NEXT.glob("*.js"))
    missing = [f"{n}.{f}" for n, c in inspect.getmembers(model, inspect.isclass)
               if issubclass(c, BaseModel) and c.__module__ == "lcc.model"
               for f in c.model_fields
               if f"{n}.{f}" not in ELSEWHERE and not re.search(rf"\b{f}\b", code)]
    assert not missing
