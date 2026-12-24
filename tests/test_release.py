"""What a release says about itself has to be true."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

import lcc

ROOT = Path(__file__).parent.parent
pytestmark = pytest.mark.skipif(not (ROOT / "addon/config.yaml").exists(), reason="only in the repository")


def test_there_is_one_version():
    assert f'version: "{lcc.__version__}"' in (ROOT / "addon/config.yaml").read_text()
    log = re.findall(r"^## (\S+) \((not released|\d{4}-\d\d-\d\d)\)$", (ROOT / "CHANGELOG.md").read_text(), re.M)
    assert log[0][0] == lcc.__version__
    nums = [tuple(map(int, v.split("."))) for v, _ in log]
    assert nums == sorted(nums, reverse=True) and all(d != "not released" for _, d in log[1:])


def test_the_list_of_parts_is_whole():
    raw = subprocess.run([sys.executable, str(ROOT / "tools/sbom.py"), "1.2.3"], capture_output=True, text=True, check=True).stdout
    bom = json.loads(raw)
    names = {c["name"] for c in bom["components"]}
    wanted = {line.split("==")[0] for line in (ROOT / "requirements.txt").read_text().splitlines() if "==" in line}
    assert wanted and wanted <= names and len({c["bom-ref"] for c in bom["components"]}) == len(bom["components"])
    # Whatever others made is in it: nothing is added to the page without a word here.
    listed = {f["name"] for c in bom["components"] for f in c.get("components", [])}
    there = {str(p.relative_to(ROOT)) for d in ("vendor", "next/fonts") for p in (ROOT / "src/lcc/web" / d).iterdir() if p.suffix in (".js", ".woff2")}
    assert listed == there


def test_the_files_of_others_are_the_ones_they_published():
    """Their hashes, taken from the npm packages of these versions."""
    import hashlib
    for f, h in (("preact", "2ce1b7b810fc14cda3f4242e636311b5a5e6d5a6cb1f3274fe948fe3bba3d32e"), ("hooks", "0e62f95470546ddf657f9cf5f84aaf9de01bb869ee742c2095429cd2b4c9ea0f"),
                 ("htm", "ab33dd3f38059b9be4d5f5350128eefb2356639c4e0bbe9d9e8b3ba75847e9e4")):
        assert hashlib.sha256((ROOT / f"src/lcc/web/vendor/{f}.module.js").read_bytes()).hexdigest() == h, f


def test_what_the_image_has_is_understood():
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        from sbom import parts
    finally:
        sys.path.pop(0)
    got = parts("git-2.49.1-r0 x86_64 {git} (GPL-2.0-only) [installed]\nca-certificates-bundle-20250911-r0 x86_64 {ca-certificates} (MPL-2.0 AND MIT) [installed]\nWARNING: x\n")
    assert [(c["name"], c["version"]) for c in got if c["purl"].startswith("pkg:apk")] == [("git", "2.49.1-r0"), ("ca-certificates-bundle", "20250911-r0")]


def test_a_fault_that_became_known_is_said_once(monkeypatch):
    """The same one under two numbers, one taken back, and one that does not concern us."""
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    from sbom import parts
    from watch import look
    asked, faults = [], {
        "GHSA-1": {"aliases": ["CVE-2030-1"], "summary": "h11 reads too much", "affected": [{"package": {"name": "h11"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0.17.0"}]}]}]},
        "PYSEC-1": {"aliases": ["CVE-2030-1"], "details": "the same", "affected": []},
        "GHSA-2": {"withdrawn": "2030-01-01T00:00:00Z"},
        "ALPINE-CVE-2030-3": {"upstream": ["CVE-2030-3"], "affected": []}}

    def ask(path, body=None):
        if body is None:
            return faults[path.removeprefix("vulns/")]
        asked.extend(body["queries"])
        named = {"h11": ["GHSA-1", "PYSEC-1", "GHSA-2"], "openssl": ["ALPINE-CVE-2030-3"]}
        return {"results": [{"vulns": [{"id": i} for i in named[q["package"]["name"]]]} if q["package"]["name"] in named else {} for q in body["queries"]]}
    got = parts("libssl3-3.5.0-r0 x86_64 {openssl} (Apache-2.0) [installed]\nlibcrypto3-3.5.0-r0 x86_64 {openssl} (Apache-2.0) [installed]\n", "3.22")
    found, n = look(got, ask, {})
    assert [(f["name"], f["fault"], f["fixed"]) for f in found] == [("h11", "CVE-2030-1", ["0.17.0"]), ("libssl3", "CVE-2030-3", [])] and n == len(asked)
    assert {"package": {"name": "openssl", "ecosystem": "Alpine:v3.22"}, "version": "3.5.0-r0"} in asked and {"PyPI", "npm"} <= {q["package"]["ecosystem"] for q in asked}
    assert [f["fault"] for f in look(got, ask, {"CVE-2030-3": "a reason"})[0]] == ["CVE-2030-1"]


def test_both_images_are_built_on_the_same_alpine():
    """The list of parts and the watch for faults go by one release."""
    import re
    of = lambda f: set(re.findall(r"alpine(\d+\.\d+)", (ROOT / f).read_text()))      # noqa: E731
    assert of("addon/build.yaml") == of("addon/Dockerfile") == of("deploy/Dockerfile") and len(of("addon/build.yaml")) == 1
