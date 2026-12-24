"""The version of a database. Each file says which one it has; `prepare` takes
it forward one step at a time, after putting a copy beside it. A new step goes
to the end of the list, and none that was released is ever changed.

For each step after the first there is one that takes it away again, for
`lcc older`. A step that only adds a table is harmless to an older version of the program.
A file from a newer version is refused rather than half understood.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path


def prepare(db: sqlite3.Connection, path: Path | None, steps: list[str]) -> None:
    have = db.execute("pragma user_version").fetchone()[0]
    if have > len(steps):
        raise RuntimeError(f"{path.name if path else 'The database'} was written by a newer version of LibreControlCenter, "
                           f"which has to be installed again to read it. {_copies(path)}".strip())
    if have and have < len(steps) and path:
        copy = sqlite3.connect(str(path) + f".v{have}")
        try:
            db.backup(copy)
        finally:
            copy.close()
        Path(str(path) + f".v{have}").chmod(0o600)
    for n in range(have, len(steps)):
        try:
            db.executescript(f"begin;\n{steps[n]}\npragma user_version = {n + 1};\ncommit;")
        except sqlite3.Error:
            if db.in_transaction:
                db.rollback()
            raise


def back(path: Path, to: int, steps: list[str], way: list[str]) -> Path:
    """The file as version `to` of it was; `way` has what undoes each step after
    the first. All of it or nothing. Returns the copy of how it was before."""
    db = sqlite3.connect(path, isolation_level=None, timeout=5)
    try:
        have = db.execute("pragma user_version").fetchone()[0]
        if not 1 <= to <= have <= len(steps):
            raise RuntimeError(f"{path.name} has version {have}, there is no way to {to}")
        kept = Path(str(path) + f".v{have}")
        copy = sqlite3.connect(kept)
        try:
            db.backup(copy)
        finally:
            copy.close()
        kept.chmod(0o600)
        undo = "\n".join(way[n - 2] for n in range(have, to, -1))
        try:
            db.executescript(f"begin exclusive;\n{undo}\npragma user_version = {to};\ncommit;")
        except sqlite3.Error:
            if db.in_transaction:
                db.rollback()
            raise
    finally:
        db.close()
    return kept


def _copies(path: Path | None) -> str:
    old = sorted(p.name for p in path.parent.glob(path.name + ".v*")) if path else []
    return f"Copies from before the update: {', '.join(old)}." if old else ""
