"""Two changes of a site that were made side by side, joined.

Git compares lines, and two clients added at the end of the list are a
contradiction to it. Here it goes object by object and field by field, the
way the site is meant: only the same field changed to two different values
does not fit together.
"""

from __future__ import annotations

from typing import Any

from . import doc as sitedoc, state

GONE = object()


class Contradiction(BlockingIOError):
    """The same thing was changed on both sides, differently."""
    def __init__(self, what: str, field: str = "") -> None:
        super().__init__(f"{what} was changed elsewhere in the meantime{f' ({field})' if field else ''}. Have a look at it, then change it again.")
        self.what, self.field = what, field


def value(base: Any, ours: Any, theirs: Any, what: str, field: str = "") -> Any:
    """What both sides together make of `base`. Lists are taken as a whole."""
    if ours == theirs or theirs == base:
        return ours
    if ours == base:
        return theirs
    if not all(isinstance(x, dict) and "$secret" not in x for x in (base, ours, theirs)):
        raise Contradiction(what, field)
    out = {}
    for k in [*theirs, *(k for k in ours if k not in theirs)]:
        v = value(base.get(k, GONE), ours.get(k, GONE), theirs.get(k, GONE), what, f"{field}.{k}" if field else k)
        if v is not GONE:
            out[k] = v
    return out


def _what(o: dict) -> str:
    if "section" in o:
        return o["section"]
    return f"{o['collection']}: {o['key']}" if "key" in o else f"The order of {o['collection']}"


def _place(o: dict) -> tuple:
    return ("section", o["section"]) if "section" in o else (o["collection"], o.get("key"))


def _find(site: dict, coll: str, key: str) -> Any:
    return next((i for i in sitedoc.items(site, coll) if i[sitedoc.COLLECTIONS[coll][1]] == key), GONE)


def onto(theirs: Any, base: Any, ours: Any) -> None:
    """Make in `theirs` (the round-trip document) what was changed from `base`
    to `ours`. Raises Contradiction, and then `theirs` is of no use any more."""
    old, mine, now = (sitedoc.to_json(x or {}) for x in (base, ours, theirs))
    elsewhere = {_place(o) for o in state.changes(old, now, {}, {})}
    todo = state.changes(old, mine, {}, {})
    for o in todo:
        if _place(o) not in elsewhere:
            continue
        what = _what(o)
        if "section" in o:
            s = o["section"]
            inside = {p[1] for p, _ in sitedoc.COLLECTIONS.values() if p[0] == s and len(p) > 1}
            a, b, c = ({k: v for k, v in x.items() if k not in inside} if isinstance(x, dict) else x for x in (d.get(s, GONE) for d in (old, mine, now)))
            v = value(a, b, c, what)
            if v is GONE:
                mine.pop(s, None)
            elif inside:
                mine[s] = v | {k: x for k, x in (mine.get(s) or {}).items() if k in inside}
            else:
                mine[s] = v
        elif "key" in o:
            v = value(*(_find(d, o["collection"], o["key"]) for d in (old, mine, now)), what)
            if v is not GONE:
                sitedoc.put(mine, o["collection"], o["key"], v)
        elif o["new"] != next(x["new"] for x in state.changes(old, now, {}, {}) if _place(x) == _place(o)):
            raise Contradiction(what)
    # What is gone on both sides needs nothing done.
    sitedoc.restore(theirs, mine, [o for o in todo if not (o.get("op") == "removed" and _find(now, o["collection"], o["key"]) is GONE)])


def secrets(base: dict, ours: dict, theirs: dict) -> dict:
    """By name. What a value is never shows, not even in the error."""
    out = {}
    for k in {**theirs, **ours}:
        v = value(base.get(k, GONE), ours.get(k, GONE), theirs.get(k, GONE), f"The password {k!r}")
        if v is not GONE:
            out[k] = v
    return out
