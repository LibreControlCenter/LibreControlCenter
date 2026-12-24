#!/usr/bin/env python3
"""Everything that is in a release, as CycloneDX: the Python packages in the
versions it was tested with, what the page brings along, and what is installed
into the image. For whoever has to know whether a fault elsewhere concerns them.

    tools/sbom.py VERSION [--apk FILE] > sbom.json

FILE is what `apk list -I` says in the image.
"""
import argparse
import hashlib
import json
import re
import sys
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).parent.parent
WEB = ROOT / "src/lcc/web"
# Files that others made, as they are: where they come from can be compared.
VENDORED = (("preact", "10.26.4", "MIT", ("vendor/preact.module.js", "vendor/hooks.module.js")),
            ("htm", "3.1.1", "Apache-2.0", ("vendor/htm.module.js",)),
            ("@fontsource-variable/atkinson-hyperlegible-next", "5.3.1", "OFL-1.1", ("next/fonts/atkinson.woff2",)),
            ("@fontsource-variable/atkinson-hyperlegible-mono", "5.3.1", "OFL-1.1", ("next/fonts/mono.woff2",)))


def licence(name: str) -> str | None:
    """What the installed package says, if it is installed here."""
    try:
        m = metadata.metadata(name)
    except metadata.PackageNotFoundError:
        return None
    said = m.get("License-Expression") or next((c.split(" :: ")[-1] for c in m.get_all("Classifier") or [] if c.startswith("License :: ")), None) or m.get("License")
    return said.splitlines()[0][:80] if said else None


def alpine_of() -> str:
    """The release of Alpine that the image is built on."""
    return re.search(r"alpine(\d+\.\d+)", (ROOT / "addon/build.yaml").read_text())[1]


def part(name: str, version: str, purl: str, lic: str | None, **more) -> dict:
    return {"type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl} | ({"licenses": [{"license": {"name": lic}}]} if lic else {}) | more


def parts(apk: str = "", alpine: str = "") -> list[dict]:
    """`alpine` is the release the image is built on, like 3.22."""
    out = []
    for line in (ROOT / "requirements.txt").read_text().splitlines():
        if m := re.match(r"([A-Za-z0-9._-]+)==([^ ;]+)", line):
            out.append(part(m[1], m[2], f"pkg:pypi/{m[1].lower().replace('_', '-')}@{m[2]}", licence(m[1])))
    for name, version in re.findall(r'- name: (\S+)\n\s+version: "([^"]+)"', (ROOT / "requirements.yml").read_text()):
        out.append(part(name, version, f"pkg:generic/ansible-galaxy/{name}@{version}", "GPL-3.0-or-later"))
    for name, version, lic, files in VENDORED:
        out.append(part(name, version, f"pkg:npm/{name.replace('@', '%40')}@{version}", lic,
                        components=[{"type": "file", "name": f"src/lcc/web/{f}", "hashes": [{"alg": "SHA-256", "content": hashlib.sha256((WEB / f).read_bytes()).hexdigest()}]}
                                    for f in files]))
    alpine = alpine or alpine_of()
    for name, version, origin, lic in re.findall(r"^(\S+)-(\d\S*-r\d+) \S+ \{([^}]*)\} \((.+)\) \[installed\]", apk, re.M):
        out.append(part(name, version, f"pkg:apk/alpine/{name}@{version}?distro=alpine-{alpine}", lic,
                        properties=[{"name": "alpine:origin", "value": origin}, {"name": "alpine:release", "value": alpine}]))
    return out


def main() -> None:
    a = argparse.ArgumentParser()
    a.add_argument("version")
    a.add_argument("--apk", type=Path)
    a = a.parse_args()
    json.dump({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
               "metadata": {"component": {"type": "application", "bom-ref": "lcc", "name": "LibreControlCenter", "version": a.version,
                                          "licenses": [{"license": {"id": "AGPL-3.0-or-later"}}]}},
               "components": parts(a.apk.read_text() if a.apk else "")}, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
