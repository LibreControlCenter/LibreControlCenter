"""What the detectors found, in one place: at which device, what, how sure that
is, since when and how often.

A detector hands over a hit (`snort`, `address`, `login`, `scan` and so on) and
`book` makes one finding of all that are the same. Every hit is counted, also
those nobody gets a message about any more.

How sure it is: "look" is worth a look, "likely" needs one, "sure" is only what
the rule itself is sure of, or what two detectors that know nothing of each
other say about the same device within an hour.
"""

from __future__ import annotations

import time
from typing import Any

from fastapi import Body, FastAPI, Request

from . import doc as sitedoc
from .model import MAC, Site
from .store import Store

RANK = {"look": 0, "likely": 1, "sure": 2}
# Those that look at different things, so that two of them are no coincidence.
APART = {"snort", "addresses", "names", "connections", "probing"}
AGREE = 3600
OTHERS = 5                                 # addresses at the other end that are kept
# MITRE ATT&CK, for whoever sorts by it.
TECHNIQUE = {"malware": "T1071", "address": "T1071", "attack": "T1190", "login": "T1110", "dhcp": "T1557.003", "air": "T1557.004",
             "scan": "T1046", "access": "T1078", "upload": "T1048", "router": "T1557.002", "decoy": "T1018", "name": "T1071.004", "made-up": "T1568.002", "hidden": "T1048.003", "own-dns": "T1572",
             "calls": "T1071", "many": "T1046", "mail": "T1071.003", "opened": "T1571"}


def _hit(kind: str, family: str, subject: Any, severity: str, at: float, role: str, mac: str | None, ip: str, who: str, other: str = "", **more: Any) -> dict:
    """`role`: whether it is the device that does something ("suspect"), or that
    somebody does something to ("target"), or nobody of ours ("stranger")."""
    return {"kind": kind, "family": family, "subject": str(subject), "severity": severity, "at": int(at), "role": role, "whose": mac or ip or who, "ip": ip,
            "who": who, "test": 0, "others": [other] if other else [], "n": 1, "more": {k: v for k, v in more.items() if v}}


def snort(f: dict, at: float) -> dict:
    """`f` as attacks.sides makes it."""
    # Between two of ours nobody knows yet how often a rule is wrong, and an answer says less than a question.
    severity = "look" if not f["from_inside"] else "sure" if f["kind"] == "malware" and f["sure"] and not f.get("whom") and not f.get("answer") else "likely"
    return _hit(f["kind"], "snort", f["sid"], severity, at, "suspect" if f["from_inside"] else "target", f["mac"], f["ip"], f["who"], f["other"], what=f["what"], cut=f["cut"], whom=f.get("whom"))


def address(p: dict, blocklist: str, at: float) -> dict:
    return _hit("address", "addresses", blocklist, "likely", at, "suspect", p["mac"], p["src"], p["who"] or p["src"], p["dst"])


def login(device: str, ip: str, client: dict | None, inside: bool, at: float) -> dict:
    if not inside:
        return _hit("login", "logins", device, "look", at, "target", None, "", device, ip)
    c = client or {}
    return _hit("login", "logins", device, "likely", at, "suspect", c.get("mac"), ip, c.get("name") or c.get("hostname") or ip)


def dhcp(network: str, ip: str, mac: str | None, who: str, at: float) -> dict:
    return _hit("dhcp", "others", network, "likely", at, "suspect", mac, ip, who or mac or ip)


def air(ssid: str, bssid: str, device: str, at: float) -> dict:
    return _hit("air", "others", ssid, "likely", at, "stranger", bssid, "", ssid, heard_by=device)


def scan(p: dict, what: str, n: int, at: float) -> dict:
    """`what`: "addresses" or "ports"."""
    return _hit("scan", "probing", what, "likely", at, "suspect", p["mac"], p["src"], p["who"] or p["src"], p["dst"], tried=n)


def decoy(p: dict, many: bool, at: float) -> dict:
    """Whoever looks what is there knocks once and goes on. `many`: that one stayed."""
    return _hit("decoy", "probing", "decoy", "likely" if many else "look", at, "suspect", p["mac"], p["src"], p["who"] or p["src"], p["dst"])


def access(device: str, ip: str, client: dict | None, key: str | None, sure_of_it: bool, at: float) -> dict:
    """A login that worked, from where there was none before. `key`: its name, None for a password."""
    c = client or {}
    return _hit("access", "logins", device, "look" if sure_of_it else "likely", at, "suspect", c.get("mac"), ip, c.get("name") or c.get("hostname") or ip, key=key)


def upload(mac: str, who: str, sent: int, most: int, at: float) -> dict:
    return _hit("upload", "others", "upload", "look", at, "suspect", mac, "", who, sent=sent, most=most)


def router(network: str, p: dict, at: float) -> dict:
    return _hit("router", "others", network, "likely", at, "suspect", p["mac"], p["src"], p["who"] or p["mac"])


def name(c: dict, ip: str, listed: str, asked: str, cut: bool, at: float) -> dict:
    """`c`: the client, as far as it is known. `cut`: it got no answer."""
    return _hit("name", "names", listed, "likely", at, "suspect", c.get("mac"), ip, _called(c, ip), asked, cut=cut)


def made_up(c: dict, ip: str, asked: list[str], at: float) -> dict:
    return _hit("made-up", "names", "made-up", "likely", at, "suspect", c.get("mac"), ip, _called(c, ip), tried=len(asked)) | {"others": asked[:OTHERS]}


def hidden(c: dict, ip: str, under: str, n: int, at: float) -> dict:
    return _hit("hidden", "names", under, "likely", at, "suspect", c.get("mac"), ip, _called(c, ip), under, tried=n)


def own_dns(c: dict, ip: str, listed: str, asked: str, at: float) -> dict:
    """It asks a server of its own, encrypted: what else it looks up nobody sees here. That is no fault."""
    return _hit("own-dns", "names", listed, "look", at, "suspect", c.get("mac"), ip, _called(c, ip), asked)


def calls(c: dict, ip: str, to: str, port: int, every: int, sure_of_it: bool, at: float) -> dict:
    """The same address again and again, like clockwork, and no name led there. `sure_of_it`: it asks us for names otherwise."""
    return _hit("calls", "connections", to, "likely" if sure_of_it else "look", at, "suspect", c.get("mac"), ip, _called(c, ip), to, port=port, every=every)


def many(c: dict, ip: str, port: int, outside: bool, tried: list[str], at: float) -> dict:
    """The same door at many addresses. A program that shows what is there does that as well."""
    return _hit("many", "probing", f"{'internet' if outside else 'inside'}:{port}", "likely", at, "suspect", c.get("mac"), ip, _called(c, ip), port=port, tried=len(tried)) | {"others": tried[:OTHERS]}


def mail(c: dict, ip: str, to: list[str], at: float) -> dict:
    return _hit("mail", "connections", "mail", "likely", at, "suspect", c.get("mac"), ip, _called(c, ip), tried=len(to)) | {"others": to[:OTHERS]}


def opened(c: dict, ip: str, port: int, bad: bool, new: bool, at: float) -> dict:
    """A port that this device offers. `new`: not the last time somebody looked."""
    return _hit("opened", "others", port, "likely" if bad else "look", at, "suspect", c["mac"], ip, _called(c, ip), port=port, new=new)


def report(c: dict, by: str, what: str, at: float) -> dict:
    """Somebody else's word."""
    return _hit("report", "others", f"{by}: {what}", "likely", at, "suspect", c["mac"], c.get("ip") or "", _called(c, c["mac"]), by=by, what=what)


def _called(c: dict, ip: str) -> str:
    return c.get("name") or c.get("hostname") or ip


def fine(site: Site, f: dict) -> bool:
    """Whether the site says that this is meant to be so."""
    its = next((m for c in site.clients if f["whose"] in (m := site.macs_of(c))), [])       # a phone with another address today
    return any(x.kind == f["kind"] and x.who in (None, f["whose"], f["ip"], *its) and x.what in (None, f["subject"]) for x in site.detection.fine)


def _same(h: dict) -> tuple:
    return h["whose"], h["role"], h["kind"], h["subject"], h["test"]


def together(hits: list[dict]) -> list[dict]:
    """The same ones of a poll as one, so that a flood is not as many writes."""
    out: dict[tuple, dict] = {}
    for h in hits:
        o = out.setdefault(_same(h), h | {"first": h["at"], "n": 0, "others": []})
        o |= {"n": o["n"] + h["n"], "first": min(o["first"], h["at"]), "at": max(o["at"], h["at"]), "more": o["more"] | h["more"],
              "severity": max(o["severity"], h["severity"], key=RANK.__getitem__), "others": list(dict.fromkeys([*o["others"], *h["others"]]))[:OTHERS]}
    return list(out.values())


def book(site: Site, store: Store, hits: list[dict]) -> list[dict]:
    """Writes them down. Returns those that two detectors agree about since now."""
    agreed = []
    with store.lock:
        for h in together(hits):
            old = next(iter(store.findings("whose = ? and role = ? and kind = ? and subject = ? and test = ?", _same(h))), None)
            new = {"whose": h["whose"], "ip": h["ip"], "who": h["who"], "role": h["role"], "family": h["family"], "kind": h["kind"], "subject": h["subject"], "test": h["test"]}
            if old:
                again = old["state"] == "done" and not h["test"] and h["at"] > old["ended"]
                # Dealt with and here again: how sure it is starts anew.
                more = {k: v for k, v in old["evidence"].items() if not (again and k == "with")}
                new |= {"id": old["id"], "first": min(old["first"], h["first"]), "last": max(old["last"], h["at"]), "n": old["n"] + h["n"],
                        "severity": h["severity"] if again else max(old["severity"], h["severity"], key=RANK.__getitem__), "state": "open" if again else old["state"], "ended": old["ended"],
                        "evidence": more | h["more"] | {"others": list(dict.fromkeys([*h["others"], *more.get("others", [])]))[:OTHERS]}}
            else:
                new |= {"first": h["first"], "last": h["at"], "n": h["n"], "severity": h["severity"], "state": "done" if h["test"] else "open", "ended": 0, "evidence": h["more"] | {"others": h["others"]}}
            new["id"] = store.put_finding(new)
            if (two := _agree(site, store, new)):
                agreed.append(two)
    return agreed


def numbered(store: Store, events: list[dict]) -> list[dict]:
    """Whoever gets the message can answer it: with the number of the finding that it is about."""
    for e in events:
        if (h := e.pop("hit", None)) and (f := next(iter(store.findings("whose = ? and role = ? and kind = ? and subject = ? and test = ?", _same(h))), None)):
            e["data"] = e["data"] | {"finding": f["id"]}
    return events


def _agree(site: Site, store: Store, f: dict) -> dict | None:
    """Two detectors that look at different things, the same device, within an
    hour. What is fine here does not count, and neither does a mere look."""
    if f["test"] or f["role"] != "suspect" or f["family"] not in APART or f["severity"] == "look" or fine(site, f):
        return None
    for o in store.findings("whose = ? and role = 'suspect' and state = 'open' and test = 0 and last between ? and ?", (f["whose"], f["last"] - AGREE, f["last"] + AGREE)):
        # A program that shows what is in the network tries many doors, and Snort finds some of what it sends: only malware counts beside that.
        if "probing" in (o["family"], f["family"]) and "malware" not in (o["kind"], f["kind"]):
            continue
        # A click on one bad link looks up a listed name and reaches for a listed address: that is one thing and not two.
        if {o["family"], f["family"]} == {"names", "addresses"}:
            continue
        if o["family"] in APART and o["family"] != f["family"] and o["severity"] != "look" and not fine(site, o):
            fresh = "sure" not in (f["severity"], o["severity"])
            for x in (f, o):
                x["severity"] = "sure"
                x["evidence"]["with"] = o["kind"] if x is f else f["kind"]
                store.put_finding(x)
            return f if fresh else None
    return None


def waiting(site: Site, store: Store) -> int:
    """How many things there are to do. Two that agree about a device are one."""
    some = store.findings("state = 'open' and test = 0 and last >= ?", (int(time.time()) - 90 * 86400,))
    return len({f["whose"] if f["evidence"].get("with") else f["id"] for f in some if not fine(site, f)})


def add(app: FastAPI, ctl: Any) -> None:
    @app.get("/api/sites/{site}/findings")
    def found(site: str, state: str = "", days: int = 90, limit: int = 200) -> dict:
        """The last first. `state`: open, done, or fine, which is what the site
        says is meant to be so. Without it, all."""
        if state not in ("", "open", "done", "fine"):
            raise ValueError(f"no state {state!r}")
        s = ctl.running(site)
        by_mac = {c["mac"]: c for c in ctl.monitor.live(site, s)["clients"]}
        out = []
        for f in ctl.store(site).findings("last >= ?", (int(time.time()) - max(1, min(days, 400)) * 86400,)):
            c = by_mac.get(f["whose"]) or {}
            f |= {"state": "fine" if fine(s, f) else f["state"], "technique": TECHNIQUE.get(f["kind"]), "test": bool(f["test"]),
                  "who": c.get("name") or c.get("hostname") or f["who"]}
            if state in ("", f["state"]):
                out.append(f)
        return {"list": out[:max(1, min(limit, 500))]}

    @app.post("/api/sites/{site}/findings/{number}")
    def dealt_with(site: str, number: int, done: bool = Body(..., embed=True)) -> dict:
        """Done, until the same is found again. That it is fine here is a
        setting of the site, `detection.fine`."""
        ctl.site_dir(site)
        store = ctl.store(site)
        with store.lock:
            f = next(iter(store.findings("id = ?", (number,))), None)
            if not f:
                raise KeyError(f"no finding {number}")
            f |= {"state": "done" if done else "open", "ended": int(time.time()) if done else 0}
            store.put_finding(f)
        return {"id": number, "state": f["state"]}

    @app.post("/api/sites/{site}/findings/{number}/fine")
    def meant(site: str, number: int, request: Request) -> dict:
        """It is meant to be like that here, at this device: an entry in `detection.fine`, like any other change."""
        s = ctl.running(site)
        f = next(iter(ctl.store(site).findings("id = ?", (number,))), None)
        if not f:
            raise KeyError(f"no finding {number}")
        if not fine(s, f):
            # Of a phone that changes its address, the one from the settings: that one stays.
            who = next((c.mac.lower() for c in s.clients if f["whose"] in s.macs_of(c)), f["whose"]) if MAC.match(f["whose"]) else f["ip"] or None

            def change(doc: Any) -> None:
                have = sitedoc.to_json(doc.get("detection") or {})
                new = {"kind": f["kind"], **({"who": who} if who and f["role"] != "stranger" else {}), "what": f["subject"], "note": f["who"][:200]}
                sitedoc.set_section(doc, "detection", have | {"fine": [*have.get("fine", []), new]})
            who_ = request.state.user                      # what it writes is ours, not something they sent
            ctl.edit(site, change, f"Fine here: {f['who']}, {f['kind']}", str(who_) if who_.fine else who_)
        return {"id": number, "state": "fine"}

    @app.post("/api/sites/{site}/findings")
    def reported(site: str, mac: str = Body(...), what: str = Body(..., min_length=1, max_length=120), by: str = Body(..., min_length=1, max_length=60)) -> dict:
        """Another program found something at a device: a virus scanner, a log watcher.
        Nobody knows here how good it is, so that is never sure."""
        s, mac, now = ctl.running(site), mac.lower(), time.time()
        if not MAC.match(mac):
            raise ValueError(f"{mac!r} is not a MAC address")
        c = next((c for c in ctl.monitor.live(site, s)["clients"] if c["mac"] == mac), None) or {"mac": mac, "name": next((x.title or x.name for x in s.clients if mac in s.macs_of(x)), None)}
        store = ctl.store(site)
        ctl.monitor.watch.tell(s, ctl.monitor.logs.reported(s, store, report(c, " ".join(by.split()), " ".join(what.split()), now), now), now)
        return {"reported": True}
