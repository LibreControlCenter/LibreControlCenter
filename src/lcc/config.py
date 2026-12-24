"""The configuration as it stands in the files: what runs on a device, what
the site would write there, and the lines in which the two differ. Reading
only, and every password in it is dots.
"""

from __future__ import annotations

import difflib
import re
import secrets
import time
from typing import Any

from fastapi import FastAPI

from . import actions
from .inside import is_secret
from .load import load_secrets, load_site, whole
from .render import render

DOTS = "••••••••"
# option key 'value', where the value may go over several lines.
OPTION = re.compile(r"""^([ \t]*(?:option|list)[ \t]+(\S+)[ \t]+)('(?:[^']|'\\'')*'|"[^"]*"|\S+)""", re.M)
CONFIG = re.compile(r"^/etc/config/[A-Za-z0-9_-]+\Z")
MOST = 400_000                             # of one file


def uci_text(text: str) -> str:
    return OPTION.sub(lambda m: f"{m[1]}'{DOTS}'" if is_secret(m[2], m[3].strip("'\"")) else m[0], text)


def known(values: dict[str, Any]) -> list[str]:
    """Every secret of the site, in each way a file may spell it. The long
    ones first, so that none is left over in part."""
    out: set[str] = set()
    for v in values.values():
        for one in v if isinstance(v, list) else [v]:
            one = str(one)
            if len(one) >= 4:
                out |= {one, one.replace("'", "'\\''"), one.replace("\\", "\\\\").replace("'", "\\'"), one.replace("\\", "\\\\").replace('"', '\\"')}
    return sorted(out, key=len, reverse=True)


def mask(path: str, text: str, hidden: list[str]) -> str:
    if path.startswith("/etc/config/"):
        text = uci_text(text)
    for v in hidden:
        text = text.replace(v, DOTS)
    return text


def strangers(running: str, after: str | None) -> str:
    """A file with secrets that is not one of uci's: a line that is on the
    device alone may hold a password the site no longer knows."""
    ours = set((after or "").splitlines())
    return "".join(f"{x if x in ours or not x.strip() else DOTS}\n" for x in running.splitlines())


def difference(old: str, new: str, hidden: list[str], path: str) -> list[list[str]]:
    """Lines as [" " | "-" | "+" | "@", text]. Compared as they are, shown
    without passwords: one that changed is still seen as changed."""
    a, b = old.splitlines(), new.splitlines()
    a_, b_ = mask(path, old, hidden).splitlines(), mask(path, new, hidden).splitlines()
    if len(a) != len(a_) or len(b) != len(b_):         # a password over several lines
        a, b = a_, b_
    out: list[list[str]] = []
    for i, group in enumerate(difflib.SequenceMatcher(None, a, b, autojunk=False).get_grouped_opcodes(3)):
        if i or group[0][1]:
            out.append(["@", str(group[0][3] + 1)])
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                out += [[" ", x] for x in b_[j1:j2]]
            else:
                out += [["-", x] for x in a_[i1:i2]] + [["+", x] for x in b_[j1:j2]]
    return out


def read_command(paths: list[str], mark: str) -> str:
    """Paths come from the site's own files, whose names the model checked."""
    quoted = " ".join("'" + p.replace("'", "'\\''") + "'" for p in paths)
    return f"for f in /etc/config/* {quoted}; do [ -f \"$f\" ] || continue; printf '%s %s\\n' {mark} \"$f\"; head -c {MOST} \"$f\"; echo; done"


def parse(text: str, mark: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in text.split(mark + " ")[1:]:
        path, _, body = part.partition("\n")
        out.setdefault(path, body[:-1] if body.endswith("\n") else body)      # the one `echo` added
    return out


def compare(files: list, running: dict[str, str] | None, hidden: list[str]) -> list[dict]:
    """`running` None: the device was not reached."""
    ours = {f.dest: f for f in files}
    paths = [p for p in {**dict.fromkeys(sorted(p for p in {*ours, *(running or {})} if CONFIG.match(p))), **dict.fromkeys(ours)}
             if CONFIG.match(p) or p in ours]
    out = []
    for p in paths:
        f, now = ours.get(p), (running or {}).get(p)
        after = f.content if f else None
        one: dict[str, Any] = {"path": p, "ours": f is not None, "reload": f.reload if f else []}
        if after is not None:
            one["after"] = mask(p, after, hidden)
        if running is not None:
            one["state"] = "other" if f is None else "new" if now is None else "same" if now == after else "changed"
            if now is not None and one["state"] != "same":
                if f is not None and f.secret and not CONFIG.match(p):
                    now = strangers(now, after)
                one["running"] = mask(p, now, hidden)
            if one["state"] == "changed":
                one["diff"] = difference(now, after, hidden, p)
            elif one["state"] == "new":
                one["diff"] = [["+", x] for x in one["after"].splitlines()]
        out.append(one)
    return out


def add(app: FastAPI, ctl: Any) -> None:
    def hidden_in(d) -> list[str]:
        return known(load_secrets(d / "secrets.yml", ctl.cfg.vault_password_file))

    @app.get("/api/sites/{site}/devices/{device}/config")
    def config(site: str, device: str) -> dict:
        d = ctl.site_dir(site)
        s = load_site(d, ctl.cfg.vault_password_file)
        if device not in {x.name for x in s.devices}:
            raise KeyError(f"no device {device!r}")
        files, error = render(s, device, ctl.facts_of(s, d, device)), None
        if ctl.sim:
            running = ctl.sim.texts(site, device)
        else:
            mark = "=" + secrets.token_hex(12)
            try:
                running = parse(actions.shell(s, device, read_command([f.dest for f in files if not CONFIG.match(f.dest)], mark), 40, ctl.cfg.ssh, most=8_000_000), mark)
            except RuntimeError as e:
                running, error = None, str(e)
        # `same` files come once: what runs is what the site says.
        return {"device": device, "at": int(time.time()), "error": error, "files": compare(files, running, hidden_in(d))}

    @app.get("/api/sites/{site}/source")
    def source(site: str) -> dict:
        d = ctl.site_dir(site)
        return {"path": "site.yml", "text": mask("site.yml", whole(d / "site.yml"), hidden_in(d))}
