"""to_uci: a list of uci sections as a file, the way `uci commit` writes it.

The same way, so that a file stays the same byte for byte when somebody commits
something on the router itself (Home Assistant switches the guest Wi-Fi) and nothing
in it has changed: then it is no difference.

In:  [{"type": "interface", "name": "lan", "options": {"proto": "static",
       "ipaddr": ["192.168.1.1/24"]}}, ...]
     no name, or an empty one: a section without a name.
     Values: text or number → option, list → list, bool → '1' or '0', None → left out.
"""

import re

_NAME = re.compile(r"^[A-Za-z0-9_]+\Z")
_TYPE = re.compile(r"^[A-Za-z0-9_-]+\Z")


def _quote(value):
    if isinstance(value, bool):
        value = "1" if value else "0"
    return "'" + str(value).replace("'", "'\\''") + "'"


def to_uci(sections):
    out, seen = ["\n"], {}
    for sec in sections:
        stype = sec["type"]
        name = sec.get("name")
        if not _TYPE.match(stype):
            raise ValueError(f"{stype!r} cannot be the type of a section")
        if name:
            if not _NAME.match(name):
                raise ValueError(f"{name!r} cannot be the name of a section")
            # uci reads nothing at all of a file in which a name has two types: the firewall would let nobody through.
            if name in seen:
                raise ValueError(f"{name}: this name is already taken by a {seen[name]}, give the {stype} another one")
            seen[name] = stype
            out.append("config %s '%s'\n" % (stype, name))
        else:
            out.append("config %s\n" % stype)
        for key, value in (sec.get("options") or {}).items():
            if not _NAME.match(key):
                raise ValueError(f"{key!r} cannot be the name of an option")
            if value is None:
                continue
            if isinstance(value, (list, tuple)):
                for item in value:
                    out.append("\tlist %s %s\n" % (key, _quote(item)))
            else:
                out.append("\toption %s %s\n" % (key, _quote(value)))
        out.append("\n")
    return "".join(out)


def ubus_uci_to_sections(values, keep_types=None, drop_types=None):
    """Sektionen aus `ubus call uci get {"config": ...}` (.values) übernehmen."""
    result = []
    items = sorted(values.values(), key=lambda s: s.get(".index", 0))
    for sec in items:
        stype = sec[".type"]
        if keep_types is not None and stype not in keep_types:
            continue
        if drop_types is not None and stype in drop_types:
            continue
        opts = {k: v for k, v in sec.items() if not k.startswith(".")}
        result.append({
            "type": stype,
            "name": None if sec.get(".anonymous") else sec[".name"],
            "options": opts,
        })
    return result


class FilterModule(object):
    def filters(self):
        return {"to_uci": to_uci, "ubus_uci_to_sections": ubus_uci_to_sections}
