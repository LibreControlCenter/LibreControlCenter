"""Everything one apply brings to a device, in one package.

`files/lcc-apply` on the device takes it from there: it decides what differs,
puts it in place, looks whether the network still works, and keeps it or goes
back. The package holds secrets: it goes over SSH's input, never into an
argument, and lies in memory only.
"""

from __future__ import annotations

import io
import tarfile
from importlib import resources

from .render import NS, File

SCRIPTS = (f"{NS}-apply", f"{NS}-apply.init", f"{NS}-reload")


def script(name: str) -> str:
    return resources.files("lcc").joinpath("files", name).read_text()


def _lines(items) -> str:
    return "".join(f"{x}\n" for x in items)


def pack(ident: str, files: list[File], *, order: list[str], install: list[str] = (), remove: list[str] = (), seeds: list[str] = (),
         wish: list[str] = (), checks: str | None = None, root_hash: str | None = None, seconds: int = 300, confirm: int = 300, now: float | None = None, hold: bool = False, more: dict[str, str] | None = None) -> bytes:
    """A .tar.gz. `wish` are packages that are taken along if they can be had,
    `checks` is what lcc-check looks at, and `more` whatever the scripts read
    beside the rest. `hold`: it waits for a word before it changes anything."""
    for f in files:
        if not f.dest.startswith("/") or any(c in f.dest for c in "\n\t") or "/../" in f.dest:
            raise ValueError(f"{f.dest!r} cannot be the name of a file on a device")
    parts = {"info": f"id={ident}\nseconds={seconds}\nconfirm={confirm}\n" + (f"now={now:.0f}\n" if now else "") + ("hold=1\n" if hold else ""),
             "list": _lines(f"{','.join(f.reload)}\t{f.dest}" for f in files),
             "order": _lines(order), "install": _lines(install), "remove": _lines(remove), "seeds": _lines(seeds), "wish": _lines(wish),
             "root": f"{root_hash or ''}\n"} | {n: script(n) for n in SCRIPTS}
    if checks:
        parts |= {"checks": checks, f"{NS}-check": script(f"{NS}-check"), f"{NS}-joins.uc": script(f"{NS}-joins.uc")}
    parts |= more or {}
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
        def add(name: str, content: str, mode: int) -> None:
            raw = content.encode()
            t = tarfile.TarInfo(name)
            t.size, t.mode = len(raw), mode
            tar.addfile(t, io.BytesIO(raw))
        for name, content in parts.items():
            add(name, content, 0o600)
        for f in files:
            add(f"files{f.dest}", f.content, int(f.mode, 8))
    return out.getvalue()
