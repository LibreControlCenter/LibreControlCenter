"""site.yml as data: reading it as JSON and changing it item by item.

The API sees the site as JSON. A secret is `{"$secret": "<name>"}` there, in
both directions; its value never leaves secrets.yml. Changes go into the
round-trip document, so comments, key order and the layout of everything
untouched survive.

Collections are the lists whose items have a key (`COLLECTIONS`); everything
else at the top level is a section, replaced as a whole.
"""

from __future__ import annotations

from typing import Any

from ruamel.yaml.comments import CommentedMap, CommentedSeq, TaggedScalar

from .model import DIALS

# name → (path in the document, key field)
COLLECTIONS: dict[str, tuple[tuple[str, ...], str]] = {
    "networks": (("networks",), "name"),
    "clients": (("clients",), "name"),
    "groups": (("groups",), "name"),
    "wlans": (("wifi", "wlans"), "id"),
    "rules": (("firewall", "rules"), "id"),
    "redirects": (("firewall", "redirects"), "id"),
    "lists": (("firewall", "lists"), "name"),
    "devices": (("devices",), "name"),
}
SECTIONS = {"name", "title", "follows", "banned", "limits", "priority", "management_network", "system", "dns", "wifi", "radius", "firewall", "threat_blocking", "intrusion", "detection",
            "ad_blocking", "routes", "ddns", "vpn", "links", "exits", "wake_on_lan",
            "mdns_reflector", "history", "alerts", "integrations", "access", "packages", "apply"}


def to_json(node: Any) -> Any:
    if isinstance(node, TaggedScalar) and node.tag.value == "!secret":
        return {"$secret": str(node.value)}
    if isinstance(node, dict):
        return {str(k): to_json(v) for k, v in node.items()}
    if isinstance(node, list):
        return [to_json(v) for v in node]
    return node


def secrets_in(node: Any) -> set[str]:
    if isinstance(node, dict):
        if set(node) == {"$secret"}:
            return {node["$secret"]}
        return set().union(*(secrets_in(v) for v in node.values())) if node else set()
    if isinstance(node, list):
        return set().union(*(secrets_in(v) for v in node)) if node else set()
    return set()


def _from_json(value: Any, like: Any = None) -> Any:
    """JSON → round-trip node, taking flow style from `like` (a sibling or
    the value it replaces)."""
    if isinstance(value, dict) and set(value) == {"$secret"}:
        t = TaggedScalar(value["$secret"], style=None, tag="!secret")
        return t
    if isinstance(value, dict):
        m = CommentedMap()
        for k, v in value.items():
            m[k] = _from_json(v, like.get(k) if isinstance(like, dict) else None)
        if isinstance(like, CommentedMap) and like.fa.flow_style():
            m.fa.set_flow_style()
        return m
    if isinstance(value, list):
        s = CommentedSeq(_from_json(v, like[0] if isinstance(like, list) and like else None)
                         for v in value)
        if isinstance(like, CommentedSeq) and like.fa.flow_style():
            s.fa.set_flow_style()
        return s
    return value


def _merge(target: CommentedMap, value: dict) -> None:
    """Make `target` equal `value`, keeping comments and the order of keys
    that stay."""
    for k in [k for k in target if k not in value]:
        del target[k]
    for k, v in value.items():
        old = target.get(k)
        if isinstance(old, CommentedMap) and isinstance(v, dict) and set(v) != {"$secret"}:
            _merge(old, v)
        elif to_json(old) != v:
            target[k] = _from_json(v, old)


def _list(doc: Any, collection: str, create: bool = False) -> CommentedSeq:
    if collection not in COLLECTIONS:
        raise KeyError(f"no collection {collection!r}")
    path, _ = COLLECTIONS[collection]
    node = doc
    for i, part in enumerate(path):
        if part not in node:
            if not create:
                return CommentedSeq()
            node[part] = CommentedSeq() if i == len(path) - 1 else CommentedMap()
        node = node[part]
    return node


def items(doc: Any, collection: str) -> list:
    return to_json(list(_list(doc, collection)))


def put(doc: Any, collection: str, key: str, value: dict, before: str | None = None) -> bool:
    """Create or replace one item. Returns True if it was new. A new item
    goes to the end, or in front of `before` (order matters for rules)."""
    field = COLLECTIONS[collection][1]
    value = {field: key} | {k: v for k, v in value.items() if k != field}
    seq = _list(doc, collection, create=True)
    for item in seq:
        if item.get(field) == key:
            _merge(item, value)
            return False
    node = _from_json(value, seq[0] if len(seq) else None)
    pos = len(seq)
    if before is not None:
        pos = next((i for i, it in enumerate(seq) if it.get(field) == before), None)
        if pos is None:
            raise KeyError(f"{collection}: no {before!r} to insert before")
    seq.insert(pos, node)
    return True


def delete(doc: Any, collection: str, key: str) -> None:
    field = COLLECTIONS[collection][1]
    seq = _list(doc, collection)
    for i, item in enumerate(seq):
        if item.get(field) == key:
            del seq[i]
            return
    raise KeyError(f"{collection}: no {key!r}")


def move(doc: Any, collection: str, key: str, before: str | None) -> None:
    """Move an item in front of `before`, or to the end."""
    field = COLLECTIONS[collection][1]
    seq = _list(doc, collection)
    i = next((i for i, it in enumerate(seq) if it.get(field) == key), None)
    if i is None:
        raise KeyError(f"{collection}: no {key!r}")
    item = seq.pop(i)
    pos = len(seq) if before is None else next(
        (j for j, it in enumerate(seq) if it.get(field) == before), None)
    if pos is None:
        seq.insert(i, item)
        raise KeyError(f"{collection}: no {before!r}")
    seq.insert(pos, item)


def _named(doc: Any) -> list:
    """The firewall's rules and redirects: everything that can name a client
    or a network."""
    return [(coll, item) for coll in ("rules", "redirects") for item in list(_list(doc, coll))]


def _ha(doc: Any) -> Any:
    return (doc.get("integrations") or {}).get("homeassistant") or {}


def _swap(seq: Any, old: str, new: str | None) -> None:
    """Replace `old` in a list in place, or take it out."""
    for i in reversed([i for i, v in enumerate(seq or []) if v == old]):
        if new is None:
            del seq[i]
        else:
            seq[i] = new


class _Who(list):
    """`who` of a list of entries, as a list that writes through: an entry
    whose `who` is taken out goes as a whole."""
    def __init__(self, entries: Any):
        super().__init__(e.get("who") for e in entries)
        self.entries = entries

    def __setitem__(self, i, v):
        super().__setitem__(i, v)
        self.entries[i]["who"] = v

    def __delitem__(self, i):
        super().__delitem__(i)
        del self.entries[i]


def _whos(doc: Any) -> list:
    """Every list outside the firewall that names clients or groups as `@name`."""
    out = [_Who((doc.get(a) or {}).get(b) or []) for a, b in (("dns", "special"), ("alerts", "watch"))]
    out.append(_Who(doc.get("limits") or []))
    out += [doc["priority"][k] for k in ("first", "last") if (doc.get("priority") or {}).get(k)]
    out += [doc["detection"]["never"]] if (doc.get("detection") or {}).get("never") else []
    out += [e[k] for e in doc.get("exits") or [] for k in ("who", "without") if e.get(k)]
    return out + [w.get(k) for w in _list(doc, "wlans") for k in ("only", "never") if w.get(k)]


def rename(doc: Any, collection: str, key: str, new: str) -> None:
    """Give a network or client another name, everywhere it is used."""
    if collection not in ("networks", "clients", "groups"):
        raise ValueError(f"{collection} cannot be renamed")
    seq = _list(doc, collection)
    item = next((i for i in seq if i.get("name") == key), None)
    if item is None:
        raise KeyError(f"{collection}: no {key!r}")
    if any(i.get("name") == new for i in seq):
        raise ValueError(f"{new!r} is already taken")
    item["name"] = new
    ha = _ha(doc)
    if collection in ("clients", "groups"):
        for who in _whos(doc):
            _swap(who, f"@{key}", f"@{new}")
        for g in _list(doc, "groups") if collection == "clients" else []:
            _swap(g.get("members"), key, new)
        _named_anew(doc, key, new)
        if collection == "groups":
            return
        if ha.get("client") == key:
            ha["client"] = new
        for n in (doc.get("dns") or {}).get("names") or []:
            if n.get("client") == key:
                n["client"] = new
        return
    if doc.get("management_network") == key:
        doc["management_network"] = new
    for item in [*_list(doc, "clients"), *_list(doc, "wlans")]:
        if item.get("network") == key:
            item["network"] = new
    for r in [*(r for _, r in _named(doc)), *((doc.get("firewall") or {}).get("forwardings") or [])]:
        for f in ("src", "dest"):
            if r.get(f) == key:
                r[f] = new
    for r in doc.get("routes") or []:
        if r.get("network") == key:
            r["network"] = new
    for x in (doc.get("dns") or {}).get("special") or []:
        if x.get("who") == key:
            x["who"] = new
    _swap(doc.get("mdns_reflector"), key, new)
    _swap((doc.get("links") or {}).get("share"), key, new)
    for e in doc.get("exits") or []:
        _swap(e.get("who"), key, new)
    for k in ("first", "last"):
        _swap((doc.get("priority") or {}).get(k), key, new)
    _swap((doc.get("history") or {}).get("names"), key, new)
    _swap((doc.get("detection") or {}).get("ports"), key, new)
    _swap(ha.get("report_unknown"), key, new)
    for d in _list(doc, "devices"):
        for port, spec in d["ports"].items():
            if spec == key:
                d["ports"][port] = new
            elif isinstance(spec, dict):
                if spec.get("untagged") == key:
                    spec["untagged"] = new
                _swap(spec.get("tagged"), key, new)


def _dialled(doc: Any, new: Any) -> None:
    """The devices of the VPN are a part of its section. Who has another name now
    gets it in groups and rules too, and who is gone leaves them: another one
    would get the address, and with it what was allowed to the first."""
    after = {p["public_key"]: p["name"] for p in (new or {}).get("peers") or []}
    todo = [(p["name"], after.get(p["public_key"])) for p in (doc.get("vpn") or {}).get("peers") or []]
    for was, name in [(w, n) for w, n in todo if w != n]:
        old = f"{DIALS}{was}"
        if name is None:
            _gone(doc, old)
            for g in _list(doc, "groups"):
                _swap(g.get("members"), old, None)
        else:
            _named_anew(doc, old, f"{DIALS}{name}")
            for g in _list(doc, "groups"):
                _swap(g.get("members"), old, f"{DIALS}{name}")


def _named_anew(doc: Any, key: str, new: str) -> None:
    for _, r in _named(doc):
        for f in ("src_ip", "dest_ip", "src_mac"):
            if isinstance(r.get(f), list):
                _swap(r[f], f"@{key}", f"@{new}")
            elif r.get(f) == f"@{key}":
                r[f] = f"@{new}"


def _gone(doc: Any, key: str) -> None:
    for coll, r in _named(doc):
        for f in ("src_ip", "dest_ip", "src_mac"):
            v = r.get(f)
            if v == f"@{key}" or (isinstance(v, list) and list(v) == [f"@{key}"]):
                remove(doc, coll, r["id"])      # it was only about this one
                break
            if isinstance(v, list):
                _swap(v, f"@{key}", None)


def remove(doc: Any, collection: str, key: str) -> None:
    """Delete an item together with what only made sense because of it: the
    rules about a client or a network, a counter on a rule. A network that
    still has clients or WLANs stays."""
    if collection == "networks":
        used = [f"{what} {i[f]}" for what, coll, f in (("client", "clients", "name"), ("WLAN", "wlans", "ssid"))
                for i in _list(doc, coll) if i.get("network") == key]
        if used:
            raise ValueError(f"{key} is still used by {', '.join(used)}; move them first")
        fw = doc.get("firewall") or {}
        for coll, r in _named(doc):
            if key in (r.get("src"), r.get("dest")):
                remove(doc, coll, r["id"])
        if list((doc.get("links") or {}).get("share") or []) == [key]:
            raise ValueError(f"{key} is the only network the other sites reach. End those connections first")
        _swap((doc.get("links") or {}).get("share"), key, None)
        for e in doc.get("exits") or []:
            _swap(e.get("who"), key, None)
        for k in ("first", "last"):
            _swap((doc.get("priority") or {}).get(k), key, None)
        fwd = fw.get("forwardings") or []
        for i in reversed([i for i, f in enumerate(fwd) if key in (f["src"], f["dest"])]):
            del fwd[i]
        routes = doc.get("routes") or []
        for i in reversed([i for i, r in enumerate(routes) if r.get("network") == key]):
            del routes[i]
        _swap(_Who((doc.get("dns") or {}).get("special") or []), key, None)
        _swap(doc.get("mdns_reflector"), key, None)
        _swap((doc.get("history") or {}).get("names"), key, None)
        _swap((doc.get("detection") or {}).get("ports"), key, None)
        _swap(_ha(doc).get("report_unknown"), key, None)
        for d in _list(doc, "devices"):
            for port, spec in d["ports"].items():
                if spec == key:
                    d["ports"][port] = CommentedMap()
                elif isinstance(spec, dict):
                    if spec.get("untagged") == key:
                        del spec["untagged"]
                    _swap(spec.get("tagged"), key, None)
    elif collection == "devices":
        for w in _list(doc, "wlans"):
            if list(w.get("devices") or []) == [key] and w.get("enabled", True):
                raise ValueError(f"{w['ssid']} is only sent by {key}. Change that first, or every access point would send it")
            _swap(w.get("devices"), key, None)
        if key in ((mesh := (doc.get("wifi") or {}).get("mesh") or {}).get("devices") or []):
            if len(mesh["devices"]) < 3:   # nobody left to be linked with, and an empty list means everybody
                del doc["wifi"]["mesh"]
            else:
                _swap(mesh["devices"], key, None)
    elif collection in ("clients", "groups"):
        for w in _list(doc, "wlans"):
            if list(w.get("only") or []) == [f"@{key}"]:
                raise ValueError(f"{key} is the only one who may join {w['ssid']}. Change that first, or everybody could")
        for who in _whos(doc):
            _swap(who, f"@{key}", None)
        for g in _list(doc, "groups") if collection == "clients" else []:
            _swap(g.get("members"), key, None)
        _gone(doc, key)
        names = ((doc.get("dns") or {}).get("names") or []) if collection == "clients" else []
        for i in reversed([i for i, n in enumerate(names) if n.get("client") == key]):
            del names[i]
    elif collection == "lists":
        if used := [r["id"] for _, r in _named(doc) for f in ("src_list", "dest_list") if key in ([v] if isinstance(v := r.get(f), str) else v or [])]:
            raise ValueError(f"the list {key} is used by {', '.join(used)}. Without it those rules would be for everybody")
    elif collection in ("rules", "redirects"):
        counters = _ha(doc).get("counters") or []
        for i in reversed([i for i, c in enumerate(counters) if c["rule"] == key]):
            del counters[i]
    delete(doc, collection, key)


def apply(doc: Any, ops: list[dict]) -> None:
    """Several changes that only make sense together, in order. The caller
    validates the site once, after the last one."""
    for o in ops:
        match o.get("op"):
            case "put":
                put(doc, o["collection"], o["key"], o["value"], o.get("before"))
            case "move":
                move(doc, o["collection"], o["key"], o.get("before"))
            case "rename":
                rename(doc, o["collection"], o["key"], o["to"])
            case "remove":
                remove(doc, o["collection"], o["key"])
            case "section":
                if o["value"] is None and o["section"] in SECTIONS:
                    doc.pop(o["section"], None)
                else:
                    set_section(doc, o["section"], o["value"])
            case "remove-vpn" | "remove-links":
                what = o["op"].removeprefix("remove-")
                name = (doc.get(what) or {}).get("name", {"vpn": "vpn", "links": "sites"}[what])
                for coll, r in _named(doc):
                    if name in (r.get("src"), r.get("dest")):
                        remove(doc, coll, r["id"])
                fwd = (doc.get("firewall") or {}).get("forwardings") or []
                for i in reversed([i for i, f in enumerate(fwd) if name in (f["src"], f["dest"])]):
                    del fwd[i]
                if what == "vpn":
                    _dialled(doc, None)
                doc.pop(what, None)
            case other:
                raise ValueError(f"unknown change {other!r}")


def set_section(doc: Any, section: str, value: Any) -> None:
    if section not in SECTIONS:
        raise KeyError(f"no section {section!r}")
    if section == "vpn":
        _dialled(doc, value)
    if value is None:
        doc.pop(section, None)
        return
    old = doc.get(section)
    if isinstance(old, CommentedMap) and isinstance(value, dict):
        _merge(old, value)
    else:
        doc[section] = _from_json(value, old)


def restore(doc: Any, old_doc: Any, objects: list[dict]) -> None:
    """Put the given objects back the way they are in `old_doc`:
    {"collection", "key"} an item, {"collection"} the order of a collection,
    {"section"} a section (without the collections inside it)."""
    for o in objects:
        if "section" in o:
            name = o["section"]
            colls = {p[1] for p, _ in COLLECTIONS.values() if p[0] == name and len(p) > 1}
            old = to_json(old_doc.get(name)) if old_doc is not None else None
            if colls:
                cur = doc.get(name)
                for k in [k for k in cur if k not in colls and k not in (old or {})]:
                    del cur[k]
                for k, v in (old or {}).items():
                    if k not in colls:
                        if isinstance(cur.get(k), CommentedMap) and isinstance(v, dict):
                            _merge(cur[k], v)
                        else:
                            cur[k] = _from_json(v, cur.get(k))
            elif old is None:
                doc.pop(name, None)
            else:
                set_section(doc, name, old)
            continue
        coll = o["collection"]
        field = COLLECTIONS[coll][1]
        old_seq = to_json(list(_list(old_doc, coll))) if old_doc is not None else []
        old_keys = [i[field] for i in old_seq]
        seq = _list(doc, coll, create=True)
        if "key" not in o:                       # the order
            pos = {k: i for i, k in enumerate(old_keys)}
            items = sorted(seq, key=lambda it: (it.get(field) not in pos, pos.get(it.get(field), 0)))
            seq[:] = items
            continue
        key = o["key"]
        old_item = next((i for i in old_seq if i[field] == key), None)
        if old_item is None:
            delete(doc, coll, key)
            continue
        if any(it.get(field) == key for it in seq):
            put(doc, coll, key, old_item)
            continue
        after = old_keys[old_keys.index(key) + 1:]
        before = next((k for k in after if any(it.get(field) == k for it in seq)), None)
        put(doc, coll, key, old_item, before)
