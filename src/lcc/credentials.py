"""Logins for the Wi-Fi: individual passwords, users, certificates.

- `password`: a WPA2 password of its own beside the one of the Wi-Fi (PPSK),
  for a person, a visitor or a single device. Belongs to one Wi-Fi.
- `login`: a user name with a password, for 802.1X (PEAP or TTLS).
- `certificate`: a user or device with a certificate, for 802.1X (EAP-TLS).
  Its private key is made for it once, handed over, and never kept.

The last two count in every Wi-Fi that asks the site's own RADIUS server.
Each can end by itself and can lead to a network of its own. One whose time
is over is paused: it lets nobody in, and is as it was once it is resumed.

They live in the controller's store, never in the site: going back to an
earlier state must not let somebody in again. Every device that needs them
has them in /etc/lcc/credentials, and /etc/lcc/credentials.sh there puts them
to use, controller or not. A change counts at once and nobody else notices.
A device that was away gets the list when it is back (`settle`, after every
poll that finds another list on it than it should have).
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import re
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from fastapi import Body, FastAPI, Request
from . import actions, moves, people, pki

from .model import USER, Network, Site, Wlan

SH = "/etc/lcc/credentials.sh"
PUSH = f"[ -x {SH} ] || {{ echo 'not there yet'; exit 9; }}; {SH} take"
KINDS = {"password": "password", "login": "login", "certificate": "certificate"}
# Nothing that looks like something else when read out or typed in.
LETTERS = "abcdefghjkmnpqrstuvwxyz23456789"
MOST = {"password": 200, "login": 2000, "certificate": 2000}      # hostapd tries every password. Paused ones are not on the devices and do not count
NAME = re.compile(r"^[^\x00-\x1f\x7f]{1,40}\Z")
PASSWORD = re.compile(r"^[\x21-\x7e]([\x20-\x7e]{6,61}[\x21-\x7e])\Z")
CERT_DAYS = 1825                       # the end somebody asks for is kept by the RADIUS server


def make_key(length: int = 12) -> str:
    raw = "".join(secrets.choice(LETTERS) for _ in range(length))
    return "-".join(raw[i:i + 4] for i in range(0, length, 4))


def ppsk_wlans(site: Site, device: str | None = None) -> list[Wlan]:
    return [w for w in site.sent_by(device) if w.ppsk]


def own_wlans(site: Site, device: str | None = None) -> list[Wlan]:
    """The ones the site's own RADIUS server decides about."""
    return [w for w in site.sent_by(device) if w.enterprise and not w.radius]


def login_wlans(site: Site, device: str | None = None) -> list[Wlan]:
    """Where a station has a name, whoever gave it."""
    return [w for w in site.sent_by(device) if w.ppsk or w.enterprise]


def needs(site: Site, device: str) -> bool:
    return bool(ppsk_wlans(site, device) or own_wlans(site, device)) or site.device(device).asks_own or (site.own_radius or bool(site.movers)) and site.device(device).is_gateway


# --- what the devices get ------------------------------------------------------------

def authority(store: Any, site: Site) -> dict[str, str]:
    """The site's certificate authority, made the first time it is needed."""
    with store.lock:
        ca = {k: store.note(f"ca_{k}") for k in ("cert", "key")}
        if not ca["cert"] or not ca["key"]:
            ca = pki.make_ca(f"{site.title or site.name} Wi-Fi CA")
            for k, v in ca.items():
                store.note(f"ca_{k}", v)
        return ca


def _server(store: Any, site: Site, ca: dict[str, str]) -> str:
    pem = store.note("radius_server")
    if not pem or pki.due(pem, site.radius.hostname):
        s = pki.server(ca, site.radius.hostname)
        pem = store.note("radius_server", s["cert"] + s["key"])
    return pem


def _crl(store: Any, ca: dict[str, str]) -> str:
    """The same text as long as nobody else is revoked, or every poll would
    find another list."""
    # A paused certificate is still a good one, so its server has to be told.
    revoked = sorted({**{c["serial"]: c["paused"] for c in store.credentials() if c["serial"] and c["paused"]}, **dict(store.revoked())}.items())
    mark = digest(ca["cert"] + repr(revoked))
    if store.note("crl_of") != mark:
        store.note("crl", pki.crl(ca, revoked))
        store.note("crl_of", mark)
    return store.note("crl")


def _users(site: Site, users: list[dict]) -> str:
    quote = lambda v: "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'"   # noqa: E731
    out = []
    for u in users:
        check = [f"Cleartext-Password := {quote(u['key'])}"] if u["kind"] == "login" else []
        if u["until"]:
            check.append('Expiration := "' + dt.datetime.fromtimestamp(u["until"], dt.timezone.utc).strftime("%b %d %Y %H:%M:%S UTC") + '"')
        out.append(f"{u['name']} {', '.join(check)}".rstrip())
        vlan = _vlan(site, u)
        if vlan:
            out.append(f'\tTunnel-Type = VLAN, Tunnel-Medium-Type = IEEE-802, Tunnel-Private-Group-Id = "{vlan}"')
        out.append("")
    return "\n".join(out) + "\n"


def network_of(site: Site, c: dict) -> Network | None:
    """By name, or by VLAN when it was renamed."""
    return next((n for n in site.networks if n.name == c["network"]), None) or next((n for n in site.networks if n.vlan == c["vlan"]), None)


def _vlan(site: Site, c: dict) -> int:
    return network_of(site, c).vlan if c["network"] else 0


def _mark(u: dict) -> str:
    """Another one when somebody gets another password or certificate."""
    return u["id"] + digest(u["key"] + u["serial"])[:6]


def listing(site: Site, device: str, creds: list[dict], store: Any = None) -> str:
    """What this device should have in /etc/lcc/credentials. Somebody whose
    time is over is still in it until the next poll takes them out. Of the
    paused ones it has only the number, for a controller that takes over."""
    off = [f"off {c['id']}" for c in creds if c.get("paused")] if needs(site, device) else []
    creds = [c for c in creds if not c.get("paused")]
    # Somebody whose network is gone does not end up in another one.
    creds = [c for c in creds if not c["network"] or network_of(site, c)]
    ppsk = {w.id: w for w in ppsk_wlans(site, device)}
    out = [f"key {c['wlan']} {c['until']} {_vlan(site, c) if ppsk[c['wlan']].assign_network else 0} {c['id']} {c['key']}"
           for c in creds if c["kind"] == "password" and c["wlan"] in ppsk]
    users = [c for c in creds if c["kind"] != "password"]
    own = own_wlans(site, device)
    if own or site.device(device).asks_own:
        out += [f"eap wifi_{w.id}_{b}" for w in own for b in w.bands]
        out += [f"user {u['until']} {_vlan(site, u)} {_mark(u)} {u['name']}" for u in users]
    if site.movers and site.device(device).is_gateway and store is not None:
        out += moves.listing(site, store, creds)
    if site.own_radius and site.device(device).is_gateway and store is not None:
        ca = authority(store, site)
        for name, text in (("ca.pem", ca["cert"] + _crl(store, ca)), ("server.pem", _server(store, site, ca)), ("users", _users(site, users))):
            out += [f"+{name} {line}" for line in text.splitlines()]
    return "".join(f"{x}\n" for x in out + off)


def digest(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()


def send(ctl: Any, name: str, site: Site, devices: list[str] | None = None) -> dict[str, str]:
    """The lists to the devices. device → what went wrong there."""
    todo = [d.name for d in site.devices if needs(site, d.name) and (devices is None or d.name in devices)]
    if ctl.sim or not todo:
        return {}
    if not learned(ctl, name, site):
        return dict.fromkeys(todo, "nobody answers, and this controller has just taken over: the lists are compared first")

    with ctl.credentials_lock, ThreadPoolExecutor(max_workers=8) as ex:      # one after the other, so the newest list stays
        store = ctl.store(name)
        have = store.credentials()
        texts = {d: listing(site, d, have, store) for d in todo}

        def one(dev: str) -> str | None:
            try:
                out = actions.shell(site, dev, PUSH, 30, ctl.cfg.ssh, texts[dev])
            except RuntimeError as e:
                return str(e)
            return None if out.rstrip().endswith("done") else out.strip()[-200:] or "no answer"
        return {d: e for d, e in zip(todo, ex.map(one, todo)) if e}


def applied(ctl: Any, name: str, site: Site, devices: list[str]) -> dict[str, str]:
    """After an apply. The passwords of a Wi-Fi that is gone go with it."""
    have = {w.id for w in (site.wifi.wlans if site.wifi else [])}
    for c in ctl.store(name).credentials():
        if c["kind"] == "password" and c["wlan"] not in have:
            ctl.store(name).drop_credential(c["id"])
    return send(ctl, name, site, devices)


LEARN = "learn logins"                 # in the store: what the devices have is newer than what is here


def learned(ctl: Any, name: str, site: Site) -> bool:
    """After this controller took over from one that did not answer any more:
    what was handed out or revoked there in the last moments only the devices
    know. True once that is settled; until then nobody gets a list from here."""
    store = ctl.store(name)
    if not store.note(LEARN):
        return True
    with ctl.credentials_lock:
        if not store.note(LEARN):
            return True
        lists = {}
        todo = [d.name for d in site.devices if needs(site, d.name)]
        for dev in todo:
            try:
                out = actions.shell(site, dev, "cat /etc/lcc/credentials && echo '# whole'", 20, ctl.cfg.ssh, most=4_000_000)
            except RuntimeError:
                continue
            if out.endswith("# whole\n"):
                lists[dev] = out
        if todo and not lists:
            return False
        new, gone = learn(store, site, lists)
        store.note(LEARN, "")
        if new or gone:
            store.event("applied", f"Taken over from the devices: {new} Wi-Fi logins that were new or changed there, and {gone} that had been revoked", "info")
        return True


def learn(store: Any, site: Site, lists: dict[str, str]) -> tuple[int, int]:
    """The lists of the devices into the store: how many are new or changed,
    and how many are gone. What is paused here stays so, whatever they say: it
    may have been paused while one of them was away."""
    have, here, new, now = {c["id"]: c for c in store.credentials()}, set(), 0, int(time.time())
    nets = {n.vlan: n for n in site.networks}
    where = lambda vlan: {"network": nets[vlan].name, "vlan": vlan} if vlan in nets else {}         # noqa: E731
    for text in lists.values():
        words = {}
        for m in re.finditer(r"^\+users (\S+) Cleartext-Password := '((?:[^'\\\n]|\\.)*)'", text, re.M):
            words[m[1]] = re.sub(r"\\(.)", r"\1", m[2])
        for line in text.splitlines():
            kind, _, rest = line.partition(" ")
            if kind == "off":
                here.add(rest)
                if (was := have.get(rest)) and not was["paused"]:
                    have[rest] = was | {"paused": now}
                    store.put_credential(have[rest])
                    new += 1
                continue
            if kind == "key":
                wlan, until, vlan, cid, key = rest.split(" ", 4)
                it = {"kind": "password", "wlan": wlan, "key": key}
                name = f"Unknown {cid[:4]}"
            elif kind == "user":
                until, vlan, mark, name = rest.split(" ", 3)
                cid = mark[:-6]
                it = {"kind": "login", "key": words[name]} if name in words else {"kind": "certificate"}
            else:
                continue
            if cid in here:
                continue
            here.add(cid)
            was = have.get(cid)
            if was is None:
                store.put_credential({"id": cid, "name": name, "made": now, "until": int(until)} | it | where(int(vlan)))
                new += 1
            elif was["key"] != it.get("key", was["key"]) or was["until"] != int(until):
                have[cid] = was | it | {"until": int(until)}
                store.put_credential(have[cid])
                new += 1
    _learn_moves(store, site, lists, now)
    # Gone is what every device that has a say does not have.
    said = {c["id"] for dev in lists for c in _on(site, dev, list(have.values()))}
    gone = [c for i, c in have.items() if i in said and i not in here and not c["paused"]]
    for c in gone:
        drop(store, c, now)
    return new, len(gone)


def _learn_moves(store: Any, site: Site, lists: dict[str, str], now: int) -> None:
    names, have, rows = {c.name for c in site.clients}, {x["mac"] for x in store.learned()}, []
    creds = {c["id"]: c for c in store.credentials()}
    for line in (x for text in lists.values() for x in text.splitlines()):
        w = line.split(" ")
        if w[0] == "mine" and len(w) == 3 and w[2] in names and w[1] in creds and not creds[w[1]]["client"]:
            store.put_credential(creds[w[1]] | {"client": w[2]})
        elif w[0] in ("is", "not") and len(w) > 2 and w[2] in names and w[1] not in have:
            rows.append({"mac": w[1], "client": w[2], "how": w[3] if w[0] == "is" and w[3] in moves.HOWS else "not", "at": now, "last": now, "says": ""})
    store.put_learned(rows)


def _on(site: Site, device: str, creds: list[dict]) -> list[dict]:
    """Which of them are in the list of this device."""
    ppsk = {w.id for w in ppsk_wlans(site, device)}
    creds = [c for c in creds if not c["network"] or network_of(site, c)]
    return [c for c in creds if c["wlan"] in ppsk] if not own_wlans(site, device) and not site.device(device).asks_own else [c for c in creds if c["kind"] != "password" or c["wlan"] in ppsk]


def drop(store: Any, c: dict, now: float) -> None:
    if c["serial"]:
        store.revoke(c["serial"], now)
    store.drop_credential(c["id"])


def settle(ctl: Any, name: str, site: Site, seen: dict, snaps: dict[str, dict], now: float) -> None:
    """After a poll: who has run out goes, a device with an old list gets the
    new one, and somebody with a login need not wait for a yes."""
    store = ctl.store(name)
    if not learned(ctl, name, site):
        return
    with ctl.credentials_lock:             # somebody may be giving it more time right now
        for c in store.credentials():
            if c["until"] and c["until"] <= now and not c["paused"]:
                store.put_credential(c | {"paused": int(now)})
                store.event("applied", f"The {KINDS[c['kind']]} of {c['name']} has run out and is paused", "info")
    here = {c["login"]["id"] for c in seen["clients"] if (c.get("login") or {}).get("id")}
    if here:
        store.credentials_here(now, here)
    if ctl.sim:
        return
    with ctl.credentials_lock:
        creds = store.credentials()
        # None: the device does not have the script, so an apply is due first.
        old = [d for d, s in snaps.items() if s.get("credentials") and needs(site, d) and s["credentials"] != digest(listing(site, d, creds, store))]
        if old:
            send(ctl, name, site, old)
    waiting = [c["mac"] for c in seen["clients"] if c.get("waiting") and (c.get("login") or {}).get("id")]
    if waiting:
        people.run(ctl, site, [(site.gateway.name, people.cut_command("allow", waiting))])


def name_them(store: Any, clients: list[dict]) -> None:
    """The view knows what a station came with; the store knows whose it is."""
    if not any(c.get("login") for c in clients):
        return
    creds = store.credentials()
    ids, users = {c["id"]: c for c in creds if c["kind"] == "password"}, {c["name"]: c for c in creds if c["kind"] != "password"}
    for c in clients:
        got = c.pop("login", None)
        if not got:
            continue
        if got.get("external"):
            c["login"] = {"name": got["user"], "kind": "external"}
        elif one := ids.get(got.get("key")) or users.get(got.get("user")):
            c["login"] = {"id": one["id"], "name": one["name"], "kind": one["kind"]}


# --- into and out of a backup ----------------------------------------------------------

NOTES = ("ca_cert", "ca_key", "radius_server", "vouchers")


def pack(store: Any) -> dict:
    return {"list": store.credentials(), "revoked": store.revoked(), "notes": {k: v for k in NOTES if (v := store.note(k))}}


def _sound(c: Any) -> bool:
    """One that could have been made here. What it says ends up as lines on the router."""
    try:
        return (c["kind"] in KINDS and bool(re.fullmatch(r"[a-z][0-9a-f]{1,32}", c["id"])) and bool((NAME if c["kind"] == "password" else USER).match(c["name"])) and c["name"] != "DEFAULT"
                and (c["key"] == "" if c["kind"] == "certificate" else bool(PASSWORD.match(c["key"]))) and bool(re.fullmatch(r"[a-z0-9_]{0,64}", c["wlan"]))
                and bool(re.fullmatch(r"[0-9a-f]{0,64}", c["serial"])) and all(type(c[k]) is int and c[k] >= 0 for k in ("vlan", "until", "made", "seen")) and type(c.get("paused", 0)) is int and c.get("paused", 0) >= 0
                and all(re.fullmatch(r"[\w. -]{0,64}", c.get(k) or "") for k in ("network", "client")))
    except (KeyError, TypeError, AttributeError):
        return False


def unpack(store: Any, got: dict | None) -> bool:
    """Only into a controller that has none: a backup must not bring back
    what was revoked since."""
    if not got or store.credentials() or store.note("ca_cert"):
        return False
    if not all(_sound(c) for c in got["list"]) or not all(re.fullmatch(r"[0-9a-f]{1,64}", s) for s, _ in got["revoked"]):
        raise ValueError("the logins in this backup are not as this program writes them. Nothing was restored")
    for k in NOTES:
        if v := got["notes"].get(k):
            store.note(k, str(v))
    for serial, at in got["revoked"]:
        store.revoke(serial, at)
    for c in got["list"]:
        store.put_credential(c)
    return True


# --- the API ------------------------------------------------------------------------------

def wifi_text(w: Wlan, key: str) -> str:
    """What a phone's camera understands."""
    esc = lambda s: re.sub(r'([\\;,:"])', r"\\\1", s)   # noqa: E731
    return f"WIFI:T:WPA;S:{esc(w.ssid)};P:{esc(key)};{'H:true;' if w.hidden else ''};"


def listed(ctl: Any, name: str, site: Site) -> list[dict]:
    """Everything but the passwords. `lost`: its network is gone, so it lets
    nobody in until it gets another one."""
    out = []
    for c in ctl.store(name).credentials():
        n = network_of(site, c) if c["network"] else None
        out.append({k: v for k, v in c.items() if k not in ("key", "serial", "vlan")}
                   | ({"network": n.name} if n else {"lost": True} if c["network"] else {}))
    return out


def add(app: FastAPI, ctl: Any) -> None:
    def load(site: str) -> Site:
        return ctl.running(site)

    def find(site: str, cid: str) -> dict:
        c = next((c for c in ctl.store(site).credentials() if c["id"] == cid), None)
        if not c:
            raise KeyError("this login is gone")
        return c

    def named(site: str, kind: str, name: str, but: str | None = None) -> str:
        name = name.strip()
        if not (NAME if kind == "password" else USER).match(name):
            raise ValueError("needs a name of 1 to 40 characters" if kind == "password" else
                             "a user name is letters, digits and . _ @ - without spaces, 64 at most")
        if kind != "password" and name == "DEFAULT":
            raise ValueError("DEFAULT is everybody to the RADIUS server. Take another name")
        # The RADIUS server and the certificates know a user by name.
        same = [c for c in ctl.store(site).credentials() if c["id"] != but and (c["kind"] == "password") == (kind == "password")]
        if any(c["name"].lower() == name.lower() for c in same):
            raise ValueError(f"{name} is taken already")
        return name

    def where(s: Site, network: str | None) -> dict:
        if not network:
            return {"network": "", "vlan": 0}
        n = next((n for n in s.networks if n.name == network), None)
        if not n:
            raise ValueError(f"there is no network {network!r}")
        return {"network": n.name, "vlan": n.vlan}

    def key(site: str, s: Site, kind: str, wlan: str, given: str | None, but: str | None = None) -> str:
        if not given:
            return make_key()
        if not PASSWORD.match(given):
            raise ValueError("a password has 8 to 63 letters, digits or signs")
        # The first one that fits decides whose it is.
        if kind == "password" and (any(c["key"] == given and c["id"] != but for c in ctl.store(site).credentials() if c["wlan"] == wlan)
                                   or any(w.key == given for w in ppsk_wlans(s) if w.id == wlan)):
            raise ValueError("somebody has this password already")
        return given

    def shown(site: str, s: Site, c: dict, made: dict | None = None) -> dict:
        """What to hand over. `made`: a certificate, while its key is known."""
        from .server import _png, _qr
        out = {k: c[k] for k in ("id", "kind", "name", "until", "network")}
        if c["kind"] == "password":
            w = next((w for w in ppsk_wlans(s) if w.id == c["wlan"]), None)
            if not w:
                raise ValueError("this Wi-Fi has no individual passwords at the moment")
            return out | {"ssid": w.ssid, "password": c["key"], "qr": _qr(wifi_text(w, c["key"])), "png": _png(wifi_text(w, c["key"]))}
        store = ctl.store(site)
        ca, b64 = authority(store, s), lambda raw: base64.b64encode(raw).decode()
        wlans = [{"ssid": w.ssid, "hidden": w.hidden, "wpa3": w.encryption == "wpa3"} for w in own_wlans(s)]
        out |= {"ssids": [w["ssid"] for w in wlans], "server": s.radius.hostname, "ca": ca["cert"], "fingerprint": pki.fingerprint(ca["cert"])}
        if c["kind"] == "login":
            return out | {"password": c["key"], "profile": b64(pki.mobileconfig(ca, s.radius.hostname, wlans, c["name"], password=c["key"]))}
        if made is None:
            return out
        once = make_key(8)                 # opens the file, nothing else
        return out | {"password": once, "p12": b64(pki.p12(ca, made, c["name"], once)),
                      "profile": b64(pki.mobileconfig(ca, s.radius.hostname, wlans, c["name"], made, once))}

    def certificate(site: str, s: Site, name: str) -> dict:
        return pki.issue(authority(ctl.store(site), s), name, dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=CERT_DAYS))

    def room(site: str, kind: str) -> None:
        if sum(c["kind"] == kind and not c["paused"] for c in ctl.store(site).credentials()) >= MOST[kind]:
            raise ValueError(f"{MOST[kind]} are the most; pause or revoke one first")

    def until(minutes: int) -> int:
        return int(time.time()) + minutes * 60 if minutes else 0

    @app.get("/api/sites/{site}/credentials")
    def credentials(site: str) -> list[dict]:
        return listed(ctl, site, load(site))

    @app.get("/api/sites/{site}/credentials/authority")
    def ca(site: str) -> dict:
        s = load(site)
        if not s.radius:
            raise KeyError("this site has no RADIUS server")
        one = authority(ctl.store(site), s)
        return {"ca": one["cert"], "fingerprint": pki.fingerprint(one["cert"]), "server": s.radius.hostname, "revoked": len(ctl.store(site).revoked())}

    @app.post("/api/sites/{site}/credentials")
    def new(site: str, request: Request, kind: str = Body(...), name: str = Body(...), wlan: str = Body(""), network: str | None = Body(None),
            minutes: int = Body(0, ge=0, le=5256000), password: str | None = Body(None)) -> dict:
        """`minutes` 0: until it is revoked."""
        s, store, made = load(site), ctl.store(site), None
        if kind not in KINDS:
            raise ValueError("a password, a login or a certificate")
        if kind == "password":
            if wlan not in {w.id for w in ppsk_wlans(s)}:
                raise ValueError("this Wi-Fi does not have individual passwords")
        elif not s.radius:
            raise ValueError("this site has no RADIUS server")
        with ctl.credentials_lock:
            name = named(site, kind, name)
            room(site, kind)
            if kind == "certificate":
                made = certificate(site, s, name)
            c = {"id": kind[0] + secrets.token_hex(4), "kind": kind, "wlan": wlan if kind == "password" else "", "name": name, **where(s, network),
                 "key": "" if made else key(site, s, kind, wlan, password), "until": until(minutes), "made": int(time.time()), "seen": 0,
                 "serial": made["serial"] if made else ""}
            store.put_credential(c)
        store.event("applied", f"New {KINDS[kind]} for {name}" + (f", valid for {people.lasts(minutes)}" if minutes else ""), "info", user=request.state.user)
        return shown(site, s, c, made) | {"failed": send(ctl, site, s)}

    @app.post("/api/sites/{site}/credentials/{cid}/show")
    def show(site: str, cid: str) -> dict:
        return shown(site, load(site), find(site, cid))

    @app.post("/api/sites/{site}/credentials/{cid}/renew")
    def renew(site: str, cid: str, request: Request, password: str | None = Body(None, embed=True)) -> dict:
        """Another password or certificate for the same one; the old one is
        out from now on."""
        s, store, made = load(site), ctl.store(site), None
        with ctl.credentials_lock:
            c = find(site, cid)
            if c["kind"] == "certificate":
                made = certificate(site, s, c["name"])
                store.revoke(c["serial"], time.time())
                c["serial"] = made["serial"]
            else:
                c["key"] = key(site, s, c["kind"], c["wlan"], password, cid)
            store.put_credential(c)
        store.event("applied", f"{c['name']} has a new {KINDS[c['kind']]}, the old one is out", "info", user=request.state.user)
        return shown(site, s, c, made) | {"failed": send(ctl, site, s)}

    @app.patch("/api/sites/{site}/credentials/{cid}")
    def change(site: str, cid: str, request: Request, name: str | None = Body(None), minutes: int | None = Body(None, ge=0, le=5256000),
               network: str | None = Body(None), client: str | None = Body(None), paused: bool | None = Body(None)) -> dict:
        """`minutes` counts from now; `network` "" is the Wi-Fi's own;
        `client` whose password it is, "" nobody's in particular; `paused` it
        lets nobody in until it is resumed, with the same password."""
        s, turned = load(site), False
        with ctl.credentials_lock:
            c = find(site, cid)
            if name is not None and name.strip() != c["name"]:
                if c["kind"] == "certificate":
                    raise ValueError("a certificate is made out to its name; revoke it and make another")
                c["name"] = named(site, c["kind"], name, cid)
            if minutes is not None:
                c["until"] = until(minutes)
            if paused is not None and paused != bool(c["paused"]):
                if not paused:
                    if c["until"] and c["until"] <= time.time():
                        raise ValueError("its time is over; say how long it is valid from now on")
                    room(site, c["kind"])
                c["paused"], turned = int(time.time()) if paused else 0, True
            if network is not None:
                c |= where(s, network)
            if client is not None:
                if client and (c["kind"] != "password" or client not in {x.name for x in s.movers}):
                    raise ValueError("only a known client of a Wi-Fi with individual passwords can have one")
                c["client"] = client
                # Said once, it stays: the next poll does not guess again.
                ctl.store(site).note(f"crowd:{cid}", "" if client else "1")
            ctl.store(site).put_credential(c)
        if turned:
            said = f"The {KINDS[c['kind']]} of {c['name']} was paused" if paused else f"The {KINDS[c['kind']]} of {c['name']} was resumed"
            ctl.store(site).event("applied", said, "info", user=request.state.user)
            if ctl.sim:
                ctl.sim.revoked(site, cid, bool(paused))
        failed = send(ctl, site, s)
        if turned:
            ctl.monitor.look_again(site)
        return {k: c[k] for k in ("id", "name", "until", "network", "client", "paused")} | {"failed": failed}

    @app.delete("/api/sites/{site}/credentials/{cid}")
    def revoke(site: str, cid: str, request: Request) -> dict:
        with ctl.credentials_lock:
            c = find(site, cid)
            drop(ctl.store(site), c, time.time())
        ctl.store(site).event("applied", f"The {KINDS[c['kind']]} of {c['name']} was revoked", "info", user=request.state.user)
        if ctl.sim:
            ctl.sim.revoked(site, cid)
        failed = send(ctl, site, load(site))
        ctl.monitor.look_again(site)
        return {"name": c["name"], "failed": failed}
