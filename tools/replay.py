"""The detectors over a log from the past: what would they have said?

    PYTHONPATH=src python tools/replay.py <site folder> <rows.json> ...

The files are what the controller gives out: "rows" of /api/sites/<site>/log/firewall
and of /api/sites/<site>/log/devices, in any order. Nothing is written anywhere and nobody
is told. The firewall's log has the same thing within an hour as one row with a
count, and only its first line comes here: a device that tried the same door
over and over is seen once.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from itertools import groupby
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from lcc.load import load_site  # noqa: E402
from lcc.logs import Logs  # noqa: E402
from lcc.store import Store  # noqa: E402

PID = {"dropbear", "snort"}                # whose lines had a number behind the name, which the log leaves out


def lines(rows: list[dict]) -> list[tuple[int, str, int, str]]:
    """(at, device, level, line) as the device wrote it."""
    return [(r["at"], r["device"], 4, r["line"]) if "line" in r else
            (r["at"], r["device"], r["level"], f"{r['source']}{'[1]' * (r['source'] in PID)}: {r['text']}" if r["source"] else r["text"]) for r in rows]


def main() -> None:
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("site", type=Path)
    a.add_argument("rows", type=Path, nargs="+")
    a = a.parse_args()
    rows = [r for f in a.rows for r in (lambda x: x["rows"] if isinstance(x, dict) else x)(json.loads(f.read_text()))]
    site, store, logs = load_site(a.site), Store(None), Logs()
    # Whose address it was, as far as the firewall's log says so. The rest is known by its address.
    clients = list({r["mac"]: {"mac": r["mac"], "ip": r["src"], "hostname": r["who"]} for r in rows if r.get("mac") and r.get("who")}.values())
    told = []
    for (step, device), some in groupby(sorted(lines(rows), key=lambda x: (x[0] // 30, x[1], x[0])), key=lambda x: (x[0] // 30, x[1])):
        told += logs.take(site, store, device, {"lines": [(at, level, text) for at, _, level, text in some]}, clients, 1e9, step * 30 + 30)
    print(f"{len(rows)} rows, {len(told)} messages")
    for (kind, text), n in Counter((e["kind"], e["text"]) for e in told).most_common():
        print(f"  {n:4} x {kind}: {text}")
    print("Findings")
    for f in store.findings():
        print(f"  {f['severity']:6} {f['kind']:8} {f['subject'][:40]:40} {f['who'][:30]:30} {f['n']:5} x  {json.dumps(f['evidence'])[:120]}")


if __name__ == "__main__":
    main()
