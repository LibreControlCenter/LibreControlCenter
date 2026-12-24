"""One site's settings on others.

A site can follow another one in some of its parts: a Wi-Fi, a rule, the block
lists. `follows` in its site.yml says whom and in what, and nothing more: the
values themselves are copied over when somebody brings them, so every site
stays whole, can be applied and restored without the other, and shows in its
history what came when.

What is followed belongs to the site that is followed. Whatever was changed
there here is written over, and the page says so before. A single setting of a part can
stay as it is here (`own`), and a site that wants more than that stops following in
that part. What a part says about one place
only (its clients, networks, access points) stays with each site.
"""

from __future__ import annotations

import copy
import sys
import threading
import time
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, Request
from pydantic import ValidationError

from . import doc as sitedoc, state
from .access import Person, sites_of
from .load import YOUNG, _resolve, _rt, _signs, _yaml, dump_site, load_secrets, whole
from .model import FOLLOWED, Site
from .rollouts import digest

# Of these sections, what stays the site's own.
OWN = {"dns": {"domain", "names", "special"}, "alerts": {"watch"}, "history": {"names"}, "wifi": {"radios", "wlans", "also_ours", "mesh"}}
OWN_ITEM = {"wlans": {"devices"}, "rules": set()}


class Cannot(ValueError):
    """This site cannot take it. The others can."""


def plain(e: Exception) -> str:
    """Why a site is not valid, without what is in it: that may be a password."""
    if isinstance(e, ValidationError):
        return "; ".join(f"{'.'.join(map(str, x['loc']))}: {x['msg']}".removeprefix(": ").replace("Value error, ", "")
                         for x in e.errors(include_url=False, include_context=False, include_input=False)[:4])
    return str(e.args[0]) if e.args else type(e).__name__


def _split(part: str) -> tuple[str, str | None]:
    coll, _, key = part.partition(":")
    return coll, key or None


def _wanted(doc: Any, part: str) -> list[dict]:
    """The items a part of a collection means, in their order."""
    coll, key = _split(part)
    return [i for i in sitedoc.items(doc, coll) if key in (None, i[sitedoc.COLLECTIONS[coll][1]])]


def _kept(keep: list[str], part: str) -> set[str]:
    """The settings of a part, or of one item, that stay as they are here."""
    return {f for p, _, f in (k.rpartition(".") for k in keep) if p == part}


def merged(doc: Any, secrets: dict, theirs: Any, their_secrets: dict, parts: list[str], keep: list[str] | tuple = ()) -> tuple[dict, list[str]]:
    """Makes `doc`, the round-trip document of a site, follow `theirs`. Returns
    its secrets, and the parts the other site does not have any more: those
    stay as they are here, for somebody to decide."""
    gone, used, rest = [], set(), sitedoc.to_json(doc)
    for part in parts:
        coll, key = _split(part)
        if coll in sitedoc.COLLECTIONS:
            field, items = sitedoc.COLLECTIONS[coll][1], _wanted(theirs, part)
            if key and not items:
                gone.append(part)
            following = [i[field] for i in sitedoc.items(theirs, coll)]
            for item in reversed(items):                       # so that the one it goes in front of is there
                k, have = item[field], {i[field]: i for i in sitedoc.items(doc, coll)}
                own = OWN_ITEM[coll] | (_kept(keep, f"{coll}:{k}") - {field} if k in have else set())      # one that is new here comes whole
                value = {f: v for f, v in item.items() if f not in own} | {f: v for f, v in have.get(k, {}).items() if f in own}
                before = next((x for x in following[following.index(k) + 1:] if x in have), None)
                sitedoc.put(doc, coll, k, value, before)
                used |= sitedoc.secrets_in({f: v for f, v in value.items() if f not in own})
                if k in {i[field] for i in sitedoc.items(rest, coll)}:
                    kept = {f: v for f, v in value.items() if f in own}
                    sitedoc.delete(rest, coll, k)
                    rest.setdefault("", []).append(kept)            # its passwords are still in use here
            continue
        own, here, there = OWN.get(part, set()) | _kept(keep, part), sitedoc.to_json(doc.get(part)) or {}, sitedoc.to_json(theirs.get(part)) or {}
        value = {f: v for f, v in there.items() if f not in own} | {f: v for f, v in here.items() if f in own}
        used |= sitedoc.secrets_in({f: v for f, v in value.items() if f not in own})
        if value:
            sitedoc.set_section(doc, part, value)
        else:
            doc.pop(part, None)
        rest[part] = {f: v for f, v in (rest.get(part) or {}).items() if f in own}
    out, elsewhere = dict(secrets), sitedoc.secrets_in(rest)
    for n in used:
        if n not in their_secrets:
            raise Cannot(f"the site it follows has no password {n!r}")
        if n in elsewhere and out.get(n) != their_secrets[n]:
            raise Cannot(f"the password {n!r} is used for something else here. Give one of the two another name")
        out[n] = their_secrets[n]
    return out, gone


def _offers(changes: list[dict], doc: dict, parts: list[str]) -> list[dict]:
    """With each change, what `own` would have to say to stay without it."""
    for c in changes:
        c["keep"] = []
        if c["op"] != "changed" or c.get("collection") not in (None, "wlans", "rules"):
            continue
        if "secret" in c:
            for part in parts:
                coll, _ = _split(part)
                if coll in sitedoc.COLLECTIONS:
                    places = [(f"{coll}:{i[sitedoc.COLLECTIONS[coll][1]]}", i) for i in _wanted(doc, part)]
                else:
                    places = [(part, {f: v for f, v in (doc.get(part) or {}).items() if f not in OWN.get(part, set())})]
                c["keep"] += [f"{p}.{f}" for p, i in places for f, v in i.items() if c["secret"] in sitedoc.secrets_in(v)]
            continue
        at = f"{c['collection']}:{c['key']}" if "collection" in c else c["section"]
        for f in c.get("fields") or []:
            f["keep"] = f"{at}.{f['field'].partition('.')[0]}"
    return changes


def _young(signs: tuple | None) -> bool:
    return any(s and time.time() - s[1] / 1e9 < YOUNG for s in signs or ())


class Across:
    PAUSE = 0.2                          # between two sites, for whoever asks something else meanwhile

    def __init__(self, ctl: Any):
        self.ctl = ctl
        self._kept: dict[str, tuple[tuple, dict]] = {}       # per site what it goes by, and what came out
        self._followed: dict[str, tuple[tuple, dict, dict]] = {}

    def _read(self, name: str) -> tuple[Path, Any, dict]:
        d = self.ctl.site_dir(name)
        return d, _rt().load(whole(d / "site.yml")), load_secrets(d / "secrets.yml", self.ctl.cfg.vault_password_file)

    def _example(self, name: str) -> tuple[dict, dict]:
        """The site that is followed. Many follow the same one."""
        now = _signs(self.ctl.site_dir(name))
        had = self._followed.get(name)
        if not had or had[0] != now or _young(now):
            _, doc, secrets = self._read(name)
            had = self._followed[name] = (now, sitedoc.to_json(doc), secrets)
        return had[1], had[2]

    def _waiting(self, d: Path) -> int | None:
        """How many changes wait. None: nothing was ever applied."""
        names, pw = [x["name"] for x in self.ctl.doc(d.name).get("devices", [])], self.ctl.cfg.vault_password_file
        b = state.base(d, names) if state.in_repo(d) else None
        if b is None:
            return None
        if state.git(d, "diff", "--quiet", b, "--", "site.yml", "secrets.yml").returncode == 0:
            return 0
        return len(state.pending(d, names, pw)["changes"])

    def follows(self, name: str) -> dict | None:
        got = sitedoc.to_json(self.ctl.doc(name).get("follows"))
        return got if isinstance(got, dict) else None

    def _next(self, name: str) -> tuple[Path, str, dict, list[dict], list[str]]:
        """How the site is once it has what it follows: its text and secrets,
        what changes, and what is gone there."""
        d, doc, secrets = self._read(name)
        f = sitedoc.to_json(doc.get("follows")) or {}
        other, parts = f.get("site"), f.get("parts") or []
        if not other:
            raise Cannot("follows no other site")
        if other == name:
            raise Cannot("a site cannot follow itself")
        try:
            theirs, their_secrets = self._example(other)
        except KeyError:
            raise Cannot(f"there is no site {other!r} any more") from None
        if theirs.get("follows"):
            raise Cannot(f"{other} follows another site itself. Follow that one")
        was = copy.deepcopy(sitedoc.to_json(doc))
        try:
            new_secrets, gone = merged(doc, secrets, theirs, their_secrets, parts, f.get("own") or [])
            changes, text = _offers(state.changes(was, doc, secrets, new_secrets), was, parts), ""
            if changes:
                text = dump_site(doc)
                Site.model_validate(_resolve(_yaml().load(text), new_secrets))
        except (ValidationError, KeyError) as e:
            raise Cannot(plain(e)) from None
        return d, text, new_secrets, changes, gone

    def _applied(self, name: str) -> str:
        """Which state its devices have, in one question to git."""
        d = self.ctl.site_dir(name)
        return state.git(d, "for-each-ref", "--format=%(refname) %(objectname)", f"{state.REF}/{d.resolve().name}").stdout

    def _known(self, name: str) -> dict:
        """All of it, whoever asks. Reading a site takes a tenth of a second and
        a page asks every few, so it is kept until something it goes by changes."""
        d = self.ctl.site_dir(name)
        sign = lambda other: (_signs(d), _signs(self.ctl.cfg.sites / other) if other else None, self._applied(name))   # noqa: E731
        had = self._kept.get(name)
        if had and had[0] == (now := sign(had[1]["follows"] and had[1]["follows"]["site"])):
            return had[1]
        out: dict[str, Any] = {"follows": None, "state": None, "changes": [], "gone": [], "error": None, "seen": None, "waiting": None}
        now = None
        try:
            out["follows"] = f = self.follows(name)
            now = sign(f and f["site"])
            out["seen"] = digest(d)
            out["waiting"] = self._waiting(d)
            if f:
                _, _, _, changes, gone = self._next(name)
                out |= {"state": "behind" if changes else "same", "changes": changes, "gone": gone}
        except Exception as e:  # noqa: BLE001 - one broken site is a line of its own, the others are shown
            out |= {"state": "cannot", "error": plain(e)}
        if now and not _young(now[0]) and not _young(now[1]):
            self._kept[name] = (now, out)
        return out

    def warm(self, stop: threading.Event) -> None:
        """After a start, so that nobody waits for the first look at many sites."""
        for name in self.ctl.site_names():
            if stop.wait(self.PAUSE):
                return
            try:
                self._known(name)
            except Exception as e:  # noqa: BLE001 - whoever looks at the page is told
                print(f"{name}: {plain(e)}", file=sys.stderr)

    def look(self, who: Person, name: str) -> dict:
        """What the site would get. In full only for whoever may see both whole."""
        out = self._known(name) | {"firmware": 0}
        try:
            out["firmware"] = sum(bool((x or {}).get("new")) for x in self.ctl.firmware_news(name).values())
        except Exception as e:  # noqa: BLE001 - a broken one says so already
            out["error"] = out["error"] or plain(e)
        if not who.may(name, "everyday"):
            out |= {"seen": None, "waiting": None}
        f = out["follows"]
        if f and not (who.may(name, "everything") and who.may(f["site"], "everything")):
            out |= {"state": "hidden", "changes": [], "gone": [], "error": None}
        return out

    def bring(self, who: Person, name: str) -> dict:
        """The site gets what it follows, as one commit."""
        f = self.follows(name)
        for n in (name, *([f["site"]] if f else [])):
            if not who.may(n, "everything"):
                raise PermissionError("This needs the right to do everything on the site and on the one it follows.")
        for left in (2, 1, 0):
            self.ctl.synced(name)
            d = self.ctl.site_dir(name)
            head = state.head(d) if state.in_repo(d) else None
            _, text, secrets, changes, gone = self._next(name)
            if not changes:
                return {"commit": None, "changes": 0, "gone": gone}
            try:
                r = self.ctl.put_back(name, {"site.yml": text.encode()}, f"Take over from {f['site']}", who, secrets, head)
                return {"commit": r["commit"], "changes": len(changes), "gone": gone}
            except BlockingIOError:                            # all sites may be in one repository
                if not left:
                    raise
        raise AssertionError


def add(app: FastAPI, ctl: Any) -> None:
    ac = ctl.across = Across(ctl)

    @app.get("/api/across")
    def across(request: Request) -> dict:
        """Every site of whoever asks: whom it follows, and what is new there."""
        who = request.state.user
        return {"parts": list(FOLLOWED), "sites": {n: ac.look(who, n) for n in sites_of(who, ctl.site_names())}}

    @app.post("/api/across/bring")
    def bring(request: Request, sites: list[str] = Body(..., embed=True, min_length=1, max_length=1000)) -> dict:
        """One that cannot take it says why, and the others get it all the same."""
        who, out = request.state.user, {}
        for n in dict.fromkeys(sites):
            try:
                if who.role(n) is None:
                    raise KeyError(f"no site {n!r}")
                out[n] = ac.bring(who, n) | {"error": None}
            except Exception as e:  # noqa: BLE001
                out[n] = {"commit": None, "changes": 0, "gone": [], "error": plain(e)}
        return {"sites": out}
