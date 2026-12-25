"""Known clients under a new MAC address.

Phones take another address for each Wi-Fi, and some a new one every day. With
only the address to go by, each of them is a stranger again. Two things tell
who it is:

- A password of its own (credentials.py) that is said to be this client's.
  That proves it, so the client keeps everything it has: its name and history,
  its address, pauses, limits and rules. The router does this as it joins
  (files/lcc-moves.uc), whether the controller is there or not.
- The name it gives itself. Anybody can take that one, so it only counts for a
  client nothing depends on. For others the page asks.

What was learned is in the controller's store and in the list the router has,
never in the site: it would be a change to apply every day, and `render` does
not know of it. `Site.macs_of` is what everything else asks.
"""

from __future__ import annotations

import re
from typing import Any

from fastapi import Body, FastAPI, Request

from .model import MAC, Client, Site

MOST = 8                               # addresses the router has for each client; lcc-moves.uc has the same
TWICE = 360                            # seconds: who left without a word is counted for five minutes
HOWS = ("password", "name", "said", "not")


def random(mac: str) -> bool:
    """One somebody made up, not the one the device was built with."""
    return mac[1:2] in "26ae"


def rights(site: Site, c: Client) -> list[str]:
    """The parts of the settings that say something about this client, by its
    name, its group, its address. Whoever takes its place would get that."""
    names = {f"@{c.name}", c.name, *(x for g in site.groups if c.name in g.members for x in (f"@{g.name}", g.name))}
    marks = {*(n.lower() for n in names), *c.all_macs, site.client_ip(c.name)}

    def says(v: Any) -> bool:
        if isinstance(v, dict):
            return any(says(x) for x in (*v, *v.values()))
        if isinstance(v, (list, tuple, set)):
            return any(says(x) for x in v)
        return isinstance(v, str) and v.lower().removesuffix("/32").lstrip("!") in marks
    skip = {"clients", "groups", "networks", "devices", "history", "name", "title"}
    out = [k for k, v in site.model_dump(mode="json", exclude=skip).items() if says(v)]
    return out + (["clients"] if c.options else [])


def overlay(site: Site, store: Any) -> Site:
    """The site as everything but `render` sees it."""
    out: dict[str, list[str]] = {}
    for x in store.learned():
        if x["how"] != "not":
            out.setdefault(x["client"], []).append(x["mac"])
    site._learned = out
    return site


def listing(site: Site, store: Any, creds: list[dict]) -> list[str]:
    """What lcc-moves.uc goes by, in the router's list of logins."""
    names = {c.name for c in site.movers}
    out = [f"mine {c['id']} {c['client']}" for c in creds if c["kind"] == "password" and c.get("client") in names]
    rows = [x for x in store.learned() if x["client"] in names]
    for n in sorted(names):
        out += [f"is {x['mac']} {n} {x['how']}" for x in [x for x in rows if x["client"] == n and x["how"] != "not"][-MOST:]]
    return out + [f"not {x['mac']} {x['client']}" for x in rows if x["how"] == "not"][-200:]


def _crowded(store: Any, cred: dict, other: str = "") -> dict:
    """Two devices have the same password, so it does not tell who is who."""
    who, name = cred["client"], cred["name"]
    store.put_credential(cred | {"client": ""})
    store.note(f"crowd:{cred['id']}", "1")
    cred["client"] = ""
    if other:
        return store.event("new", f"{other} came with the password of {name}, and is another device than {who}. New addresses with it are strangers from now on", "info")
    return store.event("new", f"Two devices are here at once with the password of {name}. New addresses with it are not taken for {who} any more", "info")


def hints(site: Site, store: Any, seen: list[dict]) -> None:
    """What the page can ask about. `maybe` comes from the view; with it goes
    what hangs on that client, and `not` is not asked twice. `password_of`: a
    known client came with this password, and nobody said that it is its own."""
    clients, nots = {c.name: c for c in site.clients}, {(x["mac"], x["client"]) for x in store.learned() if x["how"] == "not"}
    creds, movers = {c["id"]: c for c in store.credentials() if c["kind"] == "password"}, {c.name for c in site.movers}
    owned = {c["client"] for c in creds.values()}
    for c in seen:
        if (who := c.get("maybe")) and (c["mac"], who) in nots:
            del c["maybe"]
        elif who:
            c["rights"] = rights(site, clients[who])
        cred = creds.get((c.get("login") or {}).get("id") or "")
        if cred and not cred["client"] and c.get("name") in movers - owned and not store.note(f"crowd:{cred['id']}"):
            c["password_of"] = cred["id"]


def take(ctl: Any, name: str, site: Site, seen: dict, snaps: dict[str, dict], now: float) -> list[dict]:
    """After a poll: who is one of ours under a new address. Changes `seen`,
    so that nobody hears of a stranger who is none. Returns what happened."""
    store, clients = ctl.store(name), {c.name: c for c in site.clients}
    rows = {x["mac"]: x for x in store.learned()}
    fixed = {m: c.name for c in site.clients for m in c.all_macs}
    if known := [m for m in rows if m in fixed]:     # it is in the settings now
        store.forget_learned(known)
    # Whose client is gone stays for a while: the change may be taken back.
    rows = {m: x for m, x in rows.items() if m not in fixed and x["client"] in clients}
    creds = {c["id"]: c | {"client": c["client"] if c["client"] in clients else ""} for c in store.credentials() if c["kind"] == "password"}
    here, events, new = {c["mac"]: c for c in seen["clients"]}, [], {}

    def is_not(mac: str, who: str) -> bool:
        return mac in fixed or (x := rows.get(mac)) is not None and (x["how"] != "not" or x["client"] == who)

    # What the router did by itself, maybe while nobody was looking.
    for line in (snaps.get(site.gateway.name) or {}).get("moves") or []:
        w = line.split(" ")
        if w[0] == "two" and len(w) == 3 and (cred := creds.get(w[1])) and cred["client"]:
            events.append(_crowded(store, cred))
        elif len(w) == 4 and MAC.match(w[0]) and (cred := creds.get(w[3])) and cred["client"] == w[1] and not is_not(w[0], w[1]):
            new[w[0]] = (w[1], "password")
    # The same for whoever joined at another access point.
    movers = {c.name for c in site.movers}
    for c in seen["clients"]:
        cred = creds.get((c.get("login") or {}).get("id") or "")
        if not cred or not (who := cred["client"]) or who not in movers or not random(c["mac"]) or is_not(c["mac"], who) or c["mac"] in new:
            continue
        others = [m for m, o in here.items() if m != c["mac"] and (o.get("name") == who or random(m) and (o.get("login") or {}).get("id") == cred["id"])]
        if not others:
            new[c["mac"]] = (who, "password")
            ctl.together.pop((name, cred["id"]), None)
        elif now - ctl.together.setdefault((name, cred["id"]), now) > TWICE:
            del ctl.together[name, cred["id"]]
            events.append(_crowded(store, cred))
    # By name, if nothing depends on it.
    hints(site, store, seen["clients"])
    asked = [c.get("maybe") for c in seen["clients"]]
    waits = {n.name for n in site.networks if n.new_devices == "wait" or n.welcome}
    for c in seen["clients"]:
        if not (who := c.get("maybe")) or c["mac"] in new:
            continue
        theirs = (creds.get((c.get("login") or {}).get("id") or "") or {}).get("client")
        if random(c["mac"]) and not c.get("rights") and asked.count(who) == 1 and c.get("network") == clients[who].network and c["network"] not in waits \
                and not c.get("banned") and theirs in (None, "", who):
            new[c["mac"]] = (who, "name")
    for mac, (who, how) in new.items():
        rows[mac] = {"mac": mac, "client": who, "how": how, "at": int(now), "last": int(now), "says": ""}
        if c := here.get(mac):
            c.pop("maybe", None), c.pop("rights", None)
            c |= {"known": True, "name": who, "moved": True}
    # What it calls itself. Another name with the same password is another device.
    for mac, c in here.items():
        x = rows.get(mac)
        if not x or x["how"] == "not":
            continue
        says = c.get("hostname") or x["says"]
        before = {o["says"].lower() for o in rows.values() if o is not x and o["client"] == x["client"] and o["how"] == "password" and o["says"]}
        if x["how"] == "password" and says and not x["says"] and before and says.lower() not in before:
            cred = next((k for k in creds.values() if k["client"] == x["client"]), None)
            if cred:
                events.append(_crowded(store, cred, says))
            x |= {"how": "not"}
            c.pop("name", None), c.pop("moved", None)
            c["known"] = False
        rows[mac] = x | {"says": says, "last": int(now)}
    store.put_learned([rows[m] for m in {*new, *here} if m in rows])
    # Whose password it is, as long as nothing hangs on that.
    for c in seen["clients"]:
        cred = creds.get((c.get("login") or {}).get("id") or "")
        if not cred or cred["client"] or c.get("name") not in movers or store.note(f"crowd:{cred['id']}"):
            continue
        same = [o for o in seen["clients"] if (o.get("login") or {}).get("id") == cred["id"]]
        if len(same) == 1 and not rights(site, clients[c["name"]]) and not any(k["client"] == c["name"] for k in creds.values()):
            cred["client"] = c["name"]
            store.put_credential(cred)
            events.append(store.event("applied", f"The password of {cred['name']} belongs to {c['name']} now: it stays the same client when its address changes", "info", c["mac"]))
    overlay(site, store)
    return events


def add(app: FastAPI, ctl: Any) -> None:
    @app.post("/api/sites/{site}/moves")
    def say(site: str, request: Request, mac: str = Body(...), client: str = Body(...), is_it: bool = Body(True)) -> dict:
        """Somebody says that this address is that client, or that it is not."""
        s, store, mac = ctl.running(site), ctl.store(site), mac.lower()
        c = next((c for c in s.clients if c.name == client), None)
        if not c or not MAC.match(mac):
            raise ValueError("needs a MAC address and a known client")
        if any(mac in x.all_macs for x in s.clients):
            raise ValueError("this address is in the settings already")
        if is_it and c.name not in {x.name for x in s.movers} and rights(s, c):
            raise ValueError(f"settings depend on {c.title or c.name}: add the address there and apply")
        was = next((x for x in store.learned() if x["mac"] == mac), {"at": int(ctl.now()), "last": int(ctl.now()), "says": ""})
        store.put_learned([was | {"mac": mac, "client": client, "how": "said" if is_it else "not"}])
        store.event("applied", f"{mac} is {c.title or c.name}" if is_it else f"{mac} is not {c.title or c.name}", "info", mac, user=request.state.user)
        from .credentials import send
        failed = send(ctl, site, ctl.running(site), [s.gateway.name]) if s.movers else {}
        ctl.monitor.look_again(site)
        return {"failed": failed}
