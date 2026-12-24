#!/usr/bin/env python3
"""Whether a fault that became known elsewhere is in something we ship: asks the
public list at osv.dev about every program in a release, by name and version.

    tools/watch.py                    # what this commit is tested and built with
    tools/watch.py --apk FILE         # and the image's own packages (`apk list -I`)
    tools/watch.py --sbom sbom.json   # what is in a release that is out

Says each fault with the version that has it no more, and ends with 1 if there
is one. What does not concern us stands in tools/watch-known, with the reason.
"""
import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from sbom import parts  # noqa: E402

API = "https://api.osv.dev/v1/"
KNOWN = Path(__file__).parent / "watch-known"


def ask(path: str, body: dict | None = None) -> dict:
    r = urllib.request.Request(API + path, None if body is None else json.dumps(body).encode(), {"content-type": "application/json", "user-agent": "librecontrolcenter-watch"})
    with urllib.request.urlopen(r, timeout=60) as f:
        return json.load(f)


def query(p: dict) -> dict | None:
    """What osv.dev calls it. Alpine's faults are listed by the package it was built from."""
    kind, name = re.match(r"pkg:([a-z]+)/([^@?]+)", p["purl"]).groups()
    if kind == "pypi":
        return {"package": {"name": name, "ecosystem": "PyPI"}, "version": p["version"]}
    if kind == "npm":
        return {"package": {"name": name.replace("%40", "@"), "ecosystem": "npm"}, "version": p["version"]}
    if kind == "apk":
        more = {x["name"]: x["value"] for x in p.get("properties", [])}
        if more.get("alpine:release"):
            return {"package": {"name": more.get("alpine:origin") or p["name"], "ecosystem": f"Alpine:v{more['alpine:release']}"}, "version": p["version"]}
    return None


def known() -> dict[str, str]:
    lines = [x.split(None, 1) for x in KNOWN.read_text().splitlines() if x.strip() and not x.startswith("#")]
    if any(len(x) < 2 for x in lines):
        raise SystemExit(f"{KNOWN}: each line needs a number and a reason")
    return dict(lines)


def fixed(fault: dict, name: str) -> list[str]:
    return sorted({e["fixed"] for a in fault.get("affected", []) if a["package"]["name"].lower() == name.lower()
                   for r in a.get("ranges", []) if r["type"] != "GIT" for e in r["events"] if "fixed" in e})


def look(components: list[dict], ask=ask, skip: dict[str, str] | None = None) -> tuple[list[dict], int]:
    """The faults, and how many programs could be asked about."""
    asked = [(p, q) for p in components if (q := query(p))]
    seen, out, skip = set(), {}, known() if skip is None else skip
    for i in range(0, len(asked), 500):
        some = asked[i:i + 500]
        for (p, q), r in zip(some, ask("querybatch", {"queries": [q for _, q in some]})["results"], strict=True):
            for v in (r or {}).get("vulns") or []:
                key = (q["package"]["name"], v["id"])
                if key in seen:
                    continue
                seen.add(key)
                fault = ask(f"vulns/{v['id']}")
                names = sorted({v["id"], *fault.get("aliases", []), *fault.get("upstream", [])})
                if fault.get("withdrawn") or any(n in skip for n in names):
                    continue
                cve = next((n for n in names if n.startswith("CVE-")), v["id"])       # one fault, whoever lists it
                was = out.setdefault((q["package"]["name"], cve), {"name": p["name"], "version": p["version"], "fault": cve, "says": "", "fixed": []})
                was["says"] = was["says"] or (fault.get("summary") or fault.get("details") or "").strip().split("\n")[0][:160]
                was["fixed"] = sorted({*was["fixed"], *fixed(fault, q["package"]["name"])})
    return sorted(out.values(), key=lambda x: (x["name"], x["fault"])), len(asked)


def main() -> int:
    a = argparse.ArgumentParser()
    a.add_argument("--apk", type=Path)
    a.add_argument("--alpine", default="", help="like 3.22, for --apk")
    a.add_argument("--sbom", type=Path)
    a = a.parse_args()
    found, n = look(json.loads(a.sbom.read_text())["components"] if a.sbom else parts(a.apk.read_text() if a.apk else "", a.alpine))
    if not n:
        raise SystemExit("nothing could be asked about")
    for f in found:
        print(f"- {f['name']} {f['version']}: {f['fault']} {f['says']}" + (f" (gone in {', '.join(f['fixed'])})" if f["fixed"] else " (no fixed version yet)"))
    print(f"{n} programs, {len(found)} known faults" if found else f"{n} programs, no known fault")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())
