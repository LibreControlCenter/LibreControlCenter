"""What has reached the devices, and what has changed since.

After a successful apply the commit it rendered from is recorded per device
as the git ref `refs/lcc/applied/<site>/<device>`. Pending changes are the
difference between the oldest of those commits and the current site, object
by object: collection items by their key, sections as a whole, secrets by
name only (a value is never shown, only that it changed).
"""

from __future__ import annotations

import hashlib
import subprocess
import threading
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

from . import doc as sitedoc
from .load import _rt, opened, whole

REF = "refs/lcc/applied"               # …/<site>/<device>: what it runs
DONE = "refs/lcc/applies"              # …/<site>/<time>: every apply, to go back to


def git(d: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(d), *args], capture_output=True, text=True)


def in_repo(d: Path) -> bool:
    return git(d, "rev-parse", "--is-inside-work-tree").returncode == 0


def _ref(d: Path, device: str) -> str:
    return f"{REF}/{Path(d).resolve().name}/{device}"


def head(d: Path) -> str | None:
    r = git(d, "rev-parse", "HEAD")
    return r.stdout.strip() if r.returncode == 0 else None


def record(d: Path, devices: list[str], commit: str) -> list[str]:
    """Mark `commit` as applied on these devices. Returns the refs written."""
    refs = []
    for dev in devices:
        if git(d, "update-ref", _ref(d, dev), commit).returncode == 0:
            refs.append(_ref(d, dev))
    done = f"{DONE}/{Path(d).resolve().name}/{int(time.time())}"
    if refs and git(d, "update-ref", done, commit).returncode == 0:
        refs.append(done)
    return refs


def applies(d: Path) -> dict[str, int]:
    """commit → when it last went onto the devices."""
    r = git(d, "for-each-ref", "--format=%(objectname) %(refname:lstrip=-1)", f"{DONE}/{Path(d).resolve().name}")
    out: dict[str, int] = {}
    for line in r.stdout.splitlines():
        sha, at = line.split()
        out[sha] = max(out.get(sha, 0), int(at))
    return out


def applied(d: Path, devices: list[str]) -> dict[str, dict | None]:
    out = {}
    for dev in devices:
        r = git(d, "log", "-1", "--format=%H%x1f%aI%x1f%an", _ref(d, dev), "--")
        if r.returncode != 0 or not r.stdout.strip():
            out[dev] = None
            continue
        sha, date, author = r.stdout.strip().split("\x1f")
        out[dev] = {"commit": sha, "date": date}
    return out


def runs(d: Path) -> dict[str, str]:
    """device → the commit that is said to be on it."""
    r = git(d, "for-each-ref", "--format=%(refname:lstrip=-1) %(objectname)", f"{REF}/{Path(d).resolve().name}/")
    return dict(line.split() for line in r.stdout.splitlines())


def base(d: Path, devices: list[str], sure: dict[str, str] | None = None) -> str | None:
    """The oldest applied commit; None if a device has never been applied.
    `sure`: per device the commit it has, instead of what the repository says."""
    shas = [a["commit"] for a in applied(d, devices).values() if a] if devices and sure is None else [sure[x] for x in devices if x in sure] if sure else []
    if not devices or len(shas) < len(devices):
        return None
    r = git(d, "merge-base", "--octopus", *shas)
    return r.stdout.strip() or None if r.returncode == 0 else None


def _rel(d: Path) -> str:
    top = Path(git(d, "rev-parse", "--show-toplevel").stdout.strip())
    return str(Path(d).resolve().relative_to(top.resolve()))


def file_at(d: Path, rev: str, name: str) -> bytes | None:
    r = subprocess.run(["git", "-C", str(d), "show", "--end-of-options", f"{rev}:{_rel(d)}/{name}"], capture_output=True)
    return r.stdout if r.returncode == 0 else None


def doc_at(d: Path, rev: str) -> Any:
    raw = file_at(d, rev, "site.yml")
    return _rt().load(raw.decode()) if raw is not None else None


_one = threading.Lock()


@lru_cache(maxsize=32)
def _plain(text: str) -> dict:
    return sitedoc.to_json(_rt().load(text) or {})


def plain(text: str) -> dict:
    """site.yml to look at, not to change. Reading it with everything that is
    needed to write it again takes half a second on a small computer, and one
    page wants it eight times."""
    with _one:
        return sitedoc.to_json(_plain(text))


def plain_now(d: Path) -> dict:
    return plain(whole(Path(d) / "site.yml"))


def plain_at(d: Path, rev: str) -> dict | None:
    raw = file_at(d, rev, "site.yml")
    return plain(raw.decode()) if raw is not None else None


def _secret_values(raw: bytes | None, vault_password_file: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    if raw.startswith(b"$ANSIBLE_VAULT"):
        raw = opened(raw, vault_password_file)
    return YAML(typ="safe", pure=True).load(raw) or {}


def secrets_at(d: Path, rev: str, vault_password_file: str | None = None) -> dict[str, Any]:
    return _secret_values(file_at(d, rev, "secrets.yml"), vault_password_file)


def _secret_digests(raw: bytes | None, vault_password_file: str | None) -> dict[str, str]:
    return {k: hashlib.sha256(str(v).encode()).hexdigest()
            for k, v in _secret_values(raw, vault_password_file).items()}


def _fields(old: Any, new: Any, path: str = "") -> list[dict]:
    """Field-level differences; lists and secrets are compared whole."""
    if isinstance(old, dict) and isinstance(new, dict) and "$secret" not in old and "$secret" not in new:
        out = []
        for k in list(old) + [k for k in new if k not in old]:
            out += _fields(old.get(k), new.get(k), f"{path}.{k}" if path else k)
        return out
    return [] if old == new else [{"field": path, "old": old, "new": new}]


def changes(old_doc: Any, new_doc: Any, old_secrets: dict, new_secrets: dict) -> list[dict]:
    old, new = sitedoc.to_json(old_doc or {}), sitedoc.to_json(new_doc)
    out = []
    for name, (path, key) in sitedoc.COLLECTIONS.items():
        def items(d):
            node = d
            for p in path:
                node = (node or {}).get(p) or ({} if p != path[-1] else [])
            return {i[key]: i for i in node}
        a, b = items(old), items(new)
        for k in list(a) + [k for k in b if k not in a]:
            if k not in b:
                out.append({"collection": name, "key": k, "op": "removed"})
            elif k not in a:
                out.append({"collection": name, "key": k, "op": "added", "fields": _fields({}, b[k])})
            elif a[k] != b[k]:
                out.append({"collection": name, "key": k, "op": "changed", "fields": _fields(a[k], b[k])})
        # order matters for rules and redirects
        same = [k for k in a if k in b]
        if [k for k in b if k in a] != same:
            out.append({"collection": name, "op": "reordered",
                        "old": same, "new": [k for k in b if k in a]})
    collection_roots = {p[0] for p, _ in sitedoc.COLLECTIONS.values()}
    for section in sorted(sitedoc.SECTIONS | collection_roots):
        a, b = old.get(section), new.get(section)
        if section in collection_roots and isinstance(a, dict) and isinstance(b, dict):
            # wifi/firewall: what is not a collection is a section of its own
            colls = {p[1] for p, _ in sitedoc.COLLECTIONS.values() if p[0] == section and len(p) > 1}
            a = {k: v for k, v in a.items() if k not in colls}
            b = {k: v for k, v in b.items() if k not in colls}
        elif section in collection_roots:
            continue
        if a != b:
            out.append({"section": section, "op": "changed", "fields": _fields(a or {}, b or {})})
    for name in sorted(set(old_secrets) | set(new_secrets)):
        if old_secrets.get(name) != new_secrets.get(name):
            op = "added" if name not in old_secrets else "removed" if name not in new_secrets else "changed"
            out.append({"secret": name, "op": op})
    return out


def same_as_now(d: Path, rev: str, vault_password_file: str | None = None) -> bool:
    """Whether the site at `rev` is what the site is now. A commit that only
    reverts others (discard) leaves the devices current."""
    now = Path(d) / "secrets.yml"
    return not changes(plain_at(d, rev), plain_now(d),
                       _secret_digests(file_at(d, rev, "secrets.yml"), vault_password_file),
                       _secret_digests(now.read_bytes() if now.exists() else None, vault_password_file))


def pending(d: Path, devices: list[str], vault_password_file: str | None = None, sure: dict[str, str] | None = None) -> dict:
    """What would go out on the next apply, compared with what the devices have."""
    b = base(d, devices, sure) if in_repo(d) else None
    new_doc = plain_now(d)
    new_secrets = _secret_digests((Path(d) / "secrets.yml").read_bytes()
                                  if (Path(d) / "secrets.yml").exists() else None, vault_password_file)
    out: dict[str, Any] = {"base": b, "devices": applied(d, devices) if in_repo(d) else {},
                           "never_applied": b is None, "changes": [], "commits": []}
    if b is None:
        return out
    out["changes"] = changes(plain_at(d, b), new_doc,
                             _secret_digests(file_at(d, b, "secrets.yml"), vault_password_file),
                             new_secrets)
    r = git(d, "log", "--format=%H%x1f%an%x1f%aI%x1f%s", f"{b}..HEAD", "--", ".")
    for line in r.stdout.splitlines():
        sha, author, date, subject = line.split("\x1f", 3)
        out["commits"].append({"commit": sha, "author": author, "date": date, "subject": subject})
    return out


def touched(d: Path, since: str | None) -> list[str]:
    """Every commit since then that has a part in how the site is now, a merge
    as well that says something else than one of the two it joins."""
    span = f"{since}..HEAD" if since else "HEAD"
    out = git(d, "rev-list", "--full-history", span, "--", ".").stdout.split()
    here = f":{_rel(d)}"
    for m in git(d, "rev-list", "--merges", span).stdout.split():
        sides = {git(d, "rev-parse", "--verify", "-q", f"{x}{here}").stdout for x in (m, *git(d, "rev-parse", f"{m}^@").stdout.split())}
        if m not in out and len(sides) > 1:
            out.append(m)
    return out
