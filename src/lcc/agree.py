"""A second person who has to agree before a change goes onto the devices.

Set per site, or for all of them, by whoever looks after the controller:
nothing without it, or only for what goes beyond everyday changes. Whoever
could apply can agree, as soon as at least one of the changes is not their own.
What was agreed to is the site exactly as it was then: one more change, and it
is asked again. A no holds it until whoever said it changes their mind, or the
site is changed.

Somebody who may do everything on the site can go ahead alone, with a reason.
At night there may be nobody else. Everybody is told.

It is about an apply. What acts at once (a pause, a ban, a restart, new
firmware) does not wait for anybody. And it protects from mistakes and from one
person alone, not from whoever runs the controller's computer or makes its accounts.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Literal

from fastapi import Body, FastAPI, Request

from . import access, state
from .access import ALL, Person
from .load import load_site
from .rollouts import digest

NEEDS = {"all": "every change", "big": "what goes beyond everyday changes"}
KEEP = 90 * 86400
WHY = "A second person has to agree to these changes first."


def rule(ctl: Any, site: str) -> str | None:
    acc = ctl.accounts
    if not acc.used():
        return None
    got = dict(acc._all("select site, needs from second where site in (?, ?)", site, ALL))
    need = got.get(site) or got.get(ALL)
    return need if need in NEEDS else None


def _authors(ctl: Any, d: Path, waits: dict) -> tuple[set[str], bool]:
    """Who changed it, and whether some of it came from somewhere else. What
    came over the git server has whatever name whoever pushed it wrote there."""
    if not state.in_repo(d):
        return set(), False
    if ctl.cfg.git_push:
        commits = state.touched(d, waits["base"])
        made = ctl.accounts.makers(commits)
        return set(made.values()), not commits or len(made) < len(commits)
    if waits["never_applied"]:
        return set(state.git(d, "log", "--format=%an", "--", ".").stdout.splitlines()), False
    return {c["author"] for c in waits["commits"]}, False


def _people(acc: Any, authors: set[str]) -> set[str]:
    """Those of them with an account. Somebody without one is nobody's first
    person: what came from there needs one who agrees, like everything else."""
    return {a for a in authors if acc.person(a)}


def _could(who: Person, site: str, waits: dict) -> bool:
    """Whether they could put all of it onto the devices themselves."""
    if waits["never_applied"]:
        return who.may(site, "everything")
    return who.may(site, "everything") or (who.may(site, "everyday") and not access.beyond(waits["changes"]))


def look(ctl: Any, site: str, d: Path, waits: dict, who: str) -> dict | None:
    """How things stand, or None where nobody else has to agree."""
    need = rule(ctl, site)
    if need is None or not (waits["changes"] or waits["never_applied"]):
        return None
    if need == "big" and not waits["never_applied"] and not access.beyond(waits["changes"]):
        return None
    acc, now = ctl.accounts, digest(d)
    names, foreign = _authors(ctl, d, waits)
    authors = _people(acc, names)
    said = [{"user": u, "at": at, "yes": bool(y), "note": n} for u, at, y, n in
            acc._all("select user, at, yes, note from agreed where site = ? and digest = ? order by at", site, now)]
    # A yes counts as long as whoever gave it could still give it.
    good = {x["user"] for x in said if x["yes"] and (p := acc.person(x["user"])) and _could(p, site, waits)}
    helps = lambda name: bool(foreign or not authors or authors - {name})       # noqa: E731
    people = [p for u in acc.users() if (p := acc.person(u["name"])) and _could(p, site, waits) and helps(p)]
    asked = acc._all("select user, at, note from asked where site = ? and digest = ?", site, now)
    person = acc.person(who)
    return {"needs": need, "digest": now, "enough": len(good) > foreign and all(good - {a} for a in authors) and all(x["yes"] for x in said), "said": said, "authors": sorted(authors),
            "foreign": foreign,                          # nobody knows whose it is, so whoever made it may be one of two
            "asked": dict(zip(("user", "at", "note"), asked[0])) if asked else None,
            "people": sorted(p for p in people if p != str(who) and p not in {x["user"] for x in said}),
            "may": bool(person and person in people),
            "alone": isinstance(who, Person) and who.may(site, "everything")}


def gate(ctl: Any, name: str, d: Path, site: Any, who: str, alone: str | None) -> str | None:
    """Before an apply. Raises, or says what everybody has to hear."""
    if rule(ctl, name) is None:
        return None
    waits = ctl.waits(name, d, [x.name for x in site.devices])
    now = look(ctl, name, d, waits, who)
    if now is None or now["enough"]:
        return None
    if alone and now["alone"]:
        return f"{who} applied changes without a second person: {alone}"
    raise PermissionError(WHY + (" Whoever may do everything here can go ahead alone, with a reason." if now["alone"] else ""))


def add(app: FastAPI, ctl: Any) -> None:
    acc = ctl.accounts

    def standing(site: str, who: Person) -> tuple[Path, Any, dict]:
        d = ctl.synced(site)
        s = load_site(d, ctl.cfg.vault_password_file)
        now = look(ctl, site, d, ctl.waits(site, d, [x.name for x in s.devices]), who)
        if now is None:
            raise ValueError("Nothing waits here for a second person.")
        return d, s, now

    def tell(site: str, s: Any, text: str, level: str, who: Person) -> None:
        ctl.monitor.watch.tell(s, [ctl.store(site).event("agree", text, level, user=str(who))])

    @app.get("/api/agree")
    def rules() -> dict:
        """Where a second person has to agree: per site, `*` for all of them."""
        return {"rules": dict(acc._all("select site, needs from second"))}

    @app.put("/api/agree")
    def put_rule(request: Request, site: str = Body(...), needs: Literal["all", "big", "none"] | None = Body(...)) -> dict:
        """`none` lifts for one site what holds for all, null takes its own rule away."""
        if site != ALL:
            ctl.site_dir(site)
        if needs == "none" and site == ALL:
            needs = None
        sites = ctl.site_names() if site == ALL else [site]
        if needs in NEEDS:
            for n in sites:
                could = [u["name"] for u in acc.users() if (p := acc.person(u["name"])) and p.may(n, "everything")]
                if len(could) < 2:
                    raise ValueError(f"There have to be two accounts first that may do everything on {n}.")
        before = {n: rule(ctl, n) for n in sites}
        with acc.lock:
            acc._do("delete from second where site = ?", site)
            if needs:
                acc._do("insert into second (site, needs) values (?, ?)", site, needs)
        for n in sites:
            now = rule(ctl, n)
            if now != before[n]:
                text = f"From now on a second person has to agree to {NEEDS[now]}" if now else "Nobody has to agree to changes any more"
                tell(n, load_site(ctl.site_dir(n), ctl.cfg.vault_password_file), text, "info", request.state.user)
        return rules()

    @app.post("/api/sites/{site}/agree/ask")
    def ask(site: str, request: Request, note: str = Body("", embed=True, max_length=500)) -> dict:
        who = request.state.user
        _, s, now = standing(site, who)
        note = " ".join(note.split())
        with acc.lock:
            acc._do("delete from asked where site = ?", site)
            acc._do("insert into asked (site, digest, user, at, note) values (?, ?, ?, ?, ?)", site, now["digest"], str(who), int(time.time()), note)
        tell(site, s, f"{who} asks for a second person to look at changes" + (f": {note}" if note else ""), "info", who)
        return standing(site, who)[2]

    @app.post("/api/sites/{site}/agree")
    def answer(site: str, request: Request, seen: str = Body(...), yes: bool = Body(...), note: str = Body("", max_length=500)) -> dict:
        """`seen`: the digest of what they looked at."""
        who = request.state.user
        _, s, now = standing(site, who)
        if seen != now["digest"]:
            raise BlockingIOError("Somebody changed something since. Have another look.")
        if not now["may"]:
            raise PermissionError("These are your own changes, somebody else has to look at them." if set(now["authors"]) <= {str(who)} else
                                  "Only an account that could apply all of this can agree to it.")
        note = " ".join(note.split())
        acc._do("replace into agreed (site, digest, user, at, yes, note) values (?, ?, ?, ?, ?, ?)", site, seen, str(who), int(time.time()), int(yes), note)
        acc._do("delete from agreed where at < ?", int(time.time()) - KEEP)
        tell(site, s, f"{who} {'agrees to the changes' if yes else 'does not agree to the changes'}" + (f": {note}" if note else ""), "good" if yes else "bad", who)
        return standing(site, who)[2]
