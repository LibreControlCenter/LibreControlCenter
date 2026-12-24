"""Two sites connected over the internet.

Each site has a key and a list of the others (`links`). What one end says about
the other is taken from the other's own settings, so both are written together:
the address ranges, where it is found, and the domain its names end in. A place
this controller does not look after is typed in, and gets what it needs to know
as an answer.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, Request
from pydantic import ValidationError

from . import doc as sitedoc, state, wireguard
from .access import Person
from .across import plain
from .load import _resolve, _rt, _yaml, dump_site, load_secrets, whole
from .model import Site
from .rollouts import digest

KEY = "links_private_key"


class Sites:
    """Several sites that are changed together: first all are looked at, then all are written."""

    def __init__(self, ctl: Any, who: Person):
        self.ctl, self.who = ctl, who
        self.of: dict[str, dict[str, Any]] = {}

    def __getitem__(self, name: str) -> dict[str, Any]:
        if name not in self.of:
            if self.who.role(name) is None or name not in self.ctl.site_names():
                raise KeyError(f"no site {name!r}")
            if not self.who.may(name, "everything"):
                raise PermissionError(f"This also changes {name}, and needs the right to do everything there.")
            self.ctl.synced(name)
            d = self.ctl.site_dir(name)
            doc, secrets = _rt().load(whole(d / "site.yml")), load_secrets(d / "secrets.yml", self.ctl.cfg.vault_password_file)
            self.of[name] = {"dir": d, "seen": digest(d), "doc": doc, "secrets": secrets, "was": copy.deepcopy((sitedoc.to_json(doc), secrets))}
        return self.of[name]

    def links(self, name: str) -> dict | None:
        return sitedoc.to_json(self[name]["doc"].get("links"))

    def put(self, name: str, links: dict) -> None:
        sitedoc.set_section(self[name]["doc"], "links", links)

    def write(self, message: str) -> dict[str, str | None]:
        ready = {}
        for name, s in self.of.items():
            if (sitedoc.to_json(s["doc"]), s["secrets"]) == s["was"]:
                continue
            text = dump_site(s["doc"])
            try:
                Site.model_validate(_resolve(_yaml().load(text), s["secrets"]))
            except (ValidationError, KeyError) as e:
                raise ValueError(f"{name}: {plain(e)}") from None
            ready[name] = text
        out = {}
        for name, text in ready.items():
            d: Path = self.of[name]["dir"]
            head = state.head(d) if state.in_repo(d) else None
            if digest(d) != self.of[name]["seen"]:
                raise BlockingIOError("Somebody changed this site in the meantime. Try again.")
            out[name] = self.ctl.put_back(name, {"site.yml": text.encode()}, message, self.who, self.of[name]["secrets"], head)["commit"]
        return out


def _networks(doc: Any, share: list[str]) -> list[str]:
    import ipaddress
    at = {n["name"]: n["address"] for n in sitedoc.to_json(doc["networks"])}
    return [str(ipaddress.IPv4Interface(at[n]).network) for n in share if n in at]


def ready(s: Sites, name: str, share: list[str], endpoint: str | None, keep: bool = True) -> None:
    """The site's own half: a key, what takes part, and the way through the
    firewall for it, in both directions. `keep`: what is there stays."""
    me, l = s[name], s.links(name)
    doc = me["doc"]
    if l is None:
        plain_doc = sitedoc.to_json(doc)
        names = {n["name"] for n in plain_doc["networks"]} | {(plain_doc.get("vpn") or {}).get("name")}
        port = 51821 if (plain_doc.get("vpn") or {}).get("port", 51820) != 51821 else 51822
        me["secrets"].setdefault(KEY, wireguard.keypair()[0])
        l = {"name": next(n for n in ("sites", "links", "sites2") if n not in names), "port": port, "private_key": {"$secret": KEY},
             "share": [], "peers": []}
    if endpoint or not keep:
        l.pop("endpoint", None)
        l |= {"endpoint": endpoint} if endpoint else {}
    share = list(dict.fromkeys([*(l["share"] if keep else []), *share]))
    if not share:
        raise ValueError(f"{name}: say which networks take part")
    fw = sitedoc.to_json(doc.get("firewall")) or {}
    both = lambda n: ({"src": n, "dest": l["name"]}, {"src": l["name"], "dest": n})   # noqa: E731
    gone = [f for n in l["share"] if n not in share for f in both(n)]
    has = [f for f in fw.get("forwardings") or [] if f not in gone]
    fw["forwardings"] = [*has, *(f for n in share if n not in l["share"] for f in both(n) if f not in has)]
    l["share"] = share
    sitedoc.set_section(doc, "firewall", fw)
    s.put(name, l)


def _key(s: Sites, name: str) -> str:
    v = s.links(name)["private_key"]
    return s[name]["secrets"][v["$secret"]] if isinstance(v, dict) else v


def tell(s: Sites, name: str, other: str) -> None:
    """What `name` knows about `other`, as `other` has it now."""
    mine, theirs, them = s.links(name), s.links(other), sitedoc.to_json(s[other]["doc"])
    old = next((p for p in mine["peers"] if p.get("site") == other), None)
    pair = "link_" + "_".join(sorted((name, other))).replace("-", "_")
    psk = next((x["secrets"][pair] for x in (s[name], s[other]) if pair in x["secrets"]), None) or wireguard.preshared()
    s[name]["secrets"][pair] = s[other]["secrets"][pair] = psk
    peer = {k: v for k, v in (old or {}).items() if k in ("name", "enabled")}
    peer.setdefault("name", str(them.get("title") or other)[:60])
    if any(p["name"] == peer["name"] for p in mine["peers"] if p is not old):
        peer["name"] = other
    nets = _networks(them, theirs["share"])
    peer |= {"site": other, "public_key": wireguard.public(_key(s, other)), "preshared_key": {"$secret": pair},
             **({"endpoint": theirs["endpoint"], "port": theirs.get("port", 51821)} if theirs.get("endpoint") else {}), "networks": nets}
    domain = lambda d: ((d.get("dns") or {}).get("domain") or "lan")   # noqa: E731
    if domain(them) not in {domain(sitedoc.to_json(s[name]["doc"])), *(p.get("domain") for p in mine["peers"] if p is not old)}:
        at = next(n["address"] for n in them["networks"] if n["name"] == theirs["share"][0])
        peer |= {"domain": domain(them), "dns": at.split("/")[0]}
    s.put(name, mine | {"peers": [peer if p is old else p for p in mine["peers"]] if old else [*mine["peers"], peer]})


def connect(s: Sites, one: str, other: str) -> None:
    if one == other:
        raise ValueError("a site cannot be connected to itself")
    if not (s.links(one).get("endpoint") or s.links(other).get("endpoint")):
        raise ValueError("One of the two has to be reachable from the internet: give its public name or address.")
    tell(s, one, other)
    tell(s, other, one)


def drop(s: Sites, name: str, peer: str) -> dict | None:
    """Takes a place out. With the last one everything about it goes."""
    l = s.links(name)
    was = next((p for p in (l or {}).get("peers") or [] if p["name"] == peer), None)
    if was is None:
        return None
    left = [p for p in l["peers"] if p is not was]
    if left:
        s.put(name, l | {"peers": left})
    else:
        sitedoc.apply(s[name]["doc"], [{"op": "remove-links"}])
    for k in ["preshared_key", *([] if left else ["private_key"])]:
        v = (was if k == "preshared_key" else l).get(k)
        if isinstance(v, dict) and v["$secret"] not in sitedoc.secrets_in(sitedoc.to_json(s[name]["doc"])):
            s[name]["secrets"].pop(v["$secret"], None)
    return was


def said(links: dict, share: list[str], key: str) -> dict:
    """What somebody has to enter at the other end."""
    return {"public_key": wireguard.public(key), "endpoint": links.get("endpoint"), "port": links.get("port", 51821), "networks": share}


def add(app: FastAPI, ctl: Any) -> None:
    @app.post("/api/sites/{site}/links")
    def link(site: str, request: Request, to: dict = Body(..., embed=True), share: list[str] = Body([], embed=True),
             endpoint: str | None = Body(None, embed=True)) -> dict:
        """Connects the site: with another one of ours (`to: {site, share,
        endpoint}`), or with a place somebody else looks after (`to: {name,
        public_key, networks, …}`)."""
        s = Sites(ctl, request.state.user)
        ready(s, site, share, endpoint)
        if other := to.get("site"):
            if other not in ctl.site_names():
                raise KeyError(f"no site {other!r}")
            ready(s, other, to.get("share") or [], to.get("endpoint"))
            connect(s, site, other)
            message = f"Connect {site} and {other}"
        else:
            l, name = s.links(site), " ".join(str(to.get("name") or "").split())
            peer = {k: v for k, v in to.items() if k in ("public_key", "endpoint", "port", "networks", "domain", "dns") and v} | {"name": name}
            if to.get("preshared_key"):
                secret = "link_" + "".join(c if c.isalnum() and c.isascii() else "_" for c in name.lower())
                while secret in s[site]["secrets"]:
                    secret += "_"
                s[site]["secrets"][secret] = str(to["preshared_key"]).strip()
                peer["preshared_key"] = {"$secret": secret}
            if not (l.get("endpoint") or peer.get("endpoint")):
                raise ValueError("One of the two has to be reachable from the internet: give its public name or address.")
            s.put(site, l | {"peers": [*l["peers"], peer]})
            message = f"Connect to {name}"
        commits = s.write(message)
        l = s.links(site)
        return {"commits": commits, "ours": said(l, _networks(s[site]["doc"], l["share"]), _key(s, site))}

    @app.put("/api/sites/{site}/links/share")
    def share_(site: str, request: Request, share: list[str] = Body(..., embed=True), endpoint: str | None = Body(None, embed=True)) -> dict:
        """Which of our networks take part, and where we are found. The sites
        of ours at the other ends hear of it."""
        s = Sites(ctl, request.state.user)
        if s.links(site) is None:
            raise KeyError("this site is not connected to any other")
        ready(s, site, share, endpoint, keep=False)
        for p in s.links(site)["peers"]:
            if p.get("site") in ctl.site_names() and s.links(p["site"]):
                connect(s, p["site"], site)
        return {"commits": s.write("Change what takes part in the connections")}

    @app.post("/api/sites/{site}/links/end")
    def end(site: str, request: Request, name: str = Body(..., embed=True)) -> dict:
        """At both ends, if the other one is ours."""
        s = Sites(ctl, request.state.user)
        if (was := drop(s, site, name)) is None:
            raise KeyError(f"no connection to {name!r}")
        if (other := was.get("site")) in ctl.site_names():
            back = next((p["name"] for p in (s.links(other) or {}).get("peers") or [] if p.get("site") == site), None)
            if back:
                drop(s, other, back)
        return {"commits": s.write(f"End the connection to {name}")}
