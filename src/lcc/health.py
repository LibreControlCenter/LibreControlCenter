"""Does each detector see anything at all? One that has gone blind looks just
like a quiet day, so it is told, once, and again when it is over.

`detectors` judges what the last poll said and `watch` turns it into events. A
detector is fine (ok), or not (with the reason), or it cannot be said right now:
the gateway does not answer, it has just started, or something was not applied yet.
"""

from __future__ import annotations

from typing import Any, Callable

from .model import Site
from .store import Store

DAY = 86400
OLD = 3 * DAY                              # each list and the rules are fetched every day
YOUNG = 900                                # seconds after a start in which nothing is ready yet
LASTS = 900                                # and how long something has to be wrong before anybody is told
FEW = 300                                  # packets between two polls, below which nothing can be said
ENOUGH = 0.8                               # of the packets that are there for Snort


def _one(what: str, ok: bool | None, why: str = "", tell: bool = True) -> dict:
    return {"id": what, "ok": ok, "why": why if ok is False else "", "tell": tell}


def _days(seconds: float) -> int:
    return round(seconds / DAY)


def _snort(i: dict, was: dict | None) -> list[dict]:
    if not i["runs"]:
        why = "the router has not enough memory" if i.get("why") == "memory" else "there are no rules yet" if not i.get("since") else "Snort does not run"
        return [_one("snort", False, why)]
    out = [_one("snort", True)]
    # What the firewall had for it, and what came out of the queue. The queue lets pass what
    # it has no room for, and counts it nowhere.
    keys = ("offered", "taken")
    if was and all(isinstance(x.get(k), int) for x in (i, was) for k in keys):
        offered, taken = (i[k] - was[k] for k in keys)
        if offered >= FEW and taken >= 0:
            out.append(_one("packets", taken >= offered * ENOUGH, f"Snort sees {max(0, round(100 * taken / offered))} % of what it should"))
    return out


LESS = {"memory": "the router has not enough memory for them", "start": "Snort does not start with them"}


def _own(i: dict) -> list[dict]:
    """The long list, for the key of this site. The shorter one of the two that are in it is one, too."""
    used = i.get("set") in ("security", "balanced")
    out = [_one("own rules", used, i.get("refused") or LESS.get(i.get("less") or "") or "they are not here yet")]
    if i.get("set") == "balanced" and i.get("less"):
        out.append(_one("all rules", False, LESS.get(i["less"], ""), False))
    return out


def detectors(site: Site, gateway: dict, now: float, was: dict | None = None) -> list[dict]:
    """`gateway` and `was`: what the gateway said last and before (monitor.uc)."""
    young = ((gateway.get("system") or {}).get("uptime") or 0) < YOUNG
    out: list[dict] = []
    if site.intrusion.mode != "off":
        i = gateway.get("intrusion")
        if i is None or young:
            out.append(_one("snort", None))
        else:
            out += _snort(i, (was or {}).get("intrusion"))
            if i.get("since"):
                age = now - i["since"]
                out.append(_one("rules", age < OLD, f"its rules are {_days(age)} days old"))
            if site.intrusion.key and i.get("own") is not None:
                out += _own(i)
    lists = gateway.get("name_lists")
    if site.detection.names and lists:
        there = [x for x in lists if x["at"]]
        old = [x for x in there if now - x["at"] >= OLD]
        why = next((x["why"] for x in lists if x["why"] and x not in there), "") or next((f"the list is {_days(now - x['at'])} days old" for x in old), "")
        # Just switched on, and nothing went wrong yet: they are on their way.
        out.append(_one("names", None if not there and not why else len(there) == len(lists) and not old, why or "a list is not here yet"))
        out.append(_one("all names", not gateway.get("names_cut"), "there are more than the router can note"))
    if site.detection.connections and gateway.get("flows_read") is not None:
        out.append(_one("connections", gateway["flows_read"] and not gateway.get("flows_cut"), "there are more than the router can count" if gateway["flows_read"] else "the router does not show them"))
    for x in gateway.get("address_lists") or []:
        # A rule that refuses by a list that is not there refuses nobody.
        age = now - x["at"]
        why = "" if x["there"] and age < OLD else x["why"] or (f"it is {_days(age)} days old" if x["there"] else "it is not on the router yet")
        out.append(_one(f"addresses:{x['name']}", None if young and why else not why, why))
    for x in gateway.get("app_lists") or []:
        age = now - x["at"]
        why = "" if x["there"] and age < OLD and not x["why"] else x["why"] or (f"it is {_days(age)} days old" if x["there"] else "it is not on the router yet")
        for who in x["who"]:
            out.append(_one(f"apps:{who}", None if young and why else not why, why))
    t, b = site.threat_blocking, gateway.get("blocklists")
    if t.enabled:
        feeds = t.feeds + (["country"] if t.countries else [])
        there = b is not None and not young and b.get("status") == "active"
        for f in feeds:
            ages = [a for n, a in (b.get("ages") or {}).items() if n.partition(".")[0].partition("-")[0] == f] if there else []
            used = there and any(n.replace("-", ".").startswith(f + ".") for n in b.get("active") or [])
            if not there:
                out.append(_one(f"list:{f}", None))
            elif not used:
                out.append(_one(f"list:{f}", False, "it is not there"))
            else:
                out.append(_one(f"list:{f}", not ages or min(ages) < OLD, f"it is {_days(min(ages, default=0))} days old"))
        # Which way each list works, for the page. That is a choice and no fault: nobody is told.
        if there and b.get("ways"):
            out.append(_one("outward", any("out" in str(b["ways"].get(f) or "") for f in feeds), "none of the lists looks at what goes out", False))
        if there and not site.firewall.log:
            out.append(_one("firewall log", False, "refused connections are not logged", False))
    return out


def apart(site: Site, snaps: dict[str, dict]) -> list[dict]:
    """A switch chip that passes everything on by itself, whatever the kernel says."""
    if not any(n.split for n in site.networks):
        return []
    return [_one(f"apart:{d.name}", not s["not_apart"], ", ".join(s["not_apart"])) for d in site.devices if (s := snaps.get(d.name)) and s.get("not_apart") is not None]


WRONG = {"snort": "Nobody looks for known attacks: {why}", "packets": "Not every packet is looked at for known attacks: {why}",
         "rules": "Nobody looks for new attacks: {why}", "names": "Dangerous names are not looked for: {why}", "all names": "Not every name that is looked up is looked at: {why}",
         "connections": "Not every connection is looked at: {why}", "own rules": "Only the free rules for known attacks are in use: {why}"}
RIGHT = {"connections": "Every connection is looked at again", "names": "Dangerous names are looked for again", "all names": "Every name that is looked up is looked at again", "snort": "Known attacks are looked for again", "packets": "Every packet is looked at for known attacks again", "rules": "The rules for known attacks are new again", "own rules": "The rules of your own key for known attacks are in use"}


def _many(why: str) -> str:
    return "they are not there" if why == "it is not there" else why.replace("it is ", "they are ", 1)


def watch(site: Site, store: Store, found: list[dict], turned: Callable[[str, bool | None], tuple[str, float] | None], event: Callable[..., Any], now: float) -> None:
    """Told once when it has been wrong for a while, and once when it is over."""
    seen, lists = set(), {}
    for d in found:
        if not d["tell"]:
            continue
        seen.add("state:blind:" + d["id"])
        got = turned("blind:" + d["id"], None if d["ok"] is None else not d["ok"])
        if not got:
            continue
        bad, name = got[0] == "bad", d["id"].partition(":")[2]
        if d["id"].startswith("list:"):                       # told together, further down
            lists.setdefault((got[0], d["why"] if bad else ""), []).append((name, got[1]))
            continue
        if d["id"].startswith("apps:"):
            text = (f"What {name} is not to reach may be open: {d['why']}" if bad else f"What {name} is not to reach is blocked again") if name != "first" else \
                f"The order of the apps on a full line does not hold: {d['why']}" if bad else "The order of the apps on a full line holds again"
        elif d["id"].startswith("apart:"):
            text = f"{name} cannot keep apart what is plugged in at {d['why']}" if bad else f"{name} keeps apart what is plugged in again"
        elif name:
            text = f"The list {name} for rules of the firewall does not work: {d['why']}" if bad else f"The list {name} for rules of the firewall works again"
        else:
            text = WRONG[d["id"]].format(why=d["why"]) if bad else RIGHT[d["id"]]
        event("blind", text, got[0], detector=d["id"], at=got[1] if bad else now)
    # After a start without internet all of them are missing at once: that is one thing to tell.
    whole = sum(d["id"].startswith("list:") for d in found)
    for (state, why), some in lists.items():
        names, bad = ", ".join(n for n, _ in some), state == "bad"
        if len(some) == 1:
            text = f"The blocklist {names} does not work: {why}" if bad else f"The blocklist {names} works again"
        elif len(some) == whole:
            text = f"None of the {whole} blocklists works: {_many(why)}" if bad else f"All {whole} blocklists work again"
        else:
            text = f"{len(some)} blocklists do not work ({names}): {_many(why)}" if bad else f"{len(some)} blocklists work again ({names})"
        event("blind", text, state, detector=",".join(f"list:{n}" for n, _ in some), at=min(t for _, t in some) if bad else now)
    # What is switched off is not blind any more, and nobody has to hear that it works again.
    for key, in store._all("select key from notes where key like 'state:blind:%' and value like 'bad%'"):
        if key not in seen and not key.startswith("state:blind:way:"):
            if key.endswith(":packets") and any(d["id"] == "snort" for d in found):
                continue                                      # too little went by to say
            store.note(key, "good")
