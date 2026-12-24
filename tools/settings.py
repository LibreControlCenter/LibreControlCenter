#!/usr/bin/env python3
"""Every setting of a site.yml, written down from the model itself:
`python tools/settings.py > docs/settings.md`. What a setting is for comes from
its comment in the model."""
from __future__ import annotations

import ast
import inspect
import io
import re
import tokenize

from pydantic import BaseModel

from lcc import model

HEAD = """# Every setting

What a `site.yml` can say. The page has all of it too, most of it in plain
words; this is for writing the file by hand and for programs that use the API.
`examples/demo/site.yml` shows how it looks together. Made from the model by
`tools/settings.py`.

"must" means there is no default. `!secret name` works wherever a secret is asked for.
"""


def comments(src: str) -> tuple[dict[int, str], set[int]]:
    out, alone = {}, set()
    for t in tokenize.generate_tokens(io.StringIO(src).readline):
        if t.type == tokenize.COMMENT:
            text = t.string.lstrip("# ").rstrip(" -")
            out[t.start[0]] = "" if t.string.startswith("# ---") else text
            if not t.line[:t.start[1]].strip():
                alone.add(t.start[0])
    return out, alone


def told(src: str) -> dict[str, dict[str, str]]:
    said, alone = comments(src)
    out: dict[str, dict[str, str]] = {}
    for c in ast.parse(src).body:
        if not isinstance(c, ast.ClassDef):
            continue
        mine = out[c.name] = {}
        for n in c.body:
            if not (isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)):
                continue
            above, line = [], n.lineno - 1
            while line in alone:
                above.insert(0, said[line])
                line -= 1
            beside = [said[i] for i in range(n.lineno, (n.end_lineno or n.lineno) + 1) if i in said and i not in alone]
            mine[n.target.id] = " ".join([*above, *beside])
    return out


def takes(t: dict, defs: dict) -> str:
    """What may stand there, in words."""
    if t.get("$ref", "").endswith("/Port"):
        return "[Port](#port), or only the network of whatever is plugged in"
    if "$ref" in t:
        name = t["$ref"].rsplit("/", 1)[1]
        d = defs[name]
        return f"[{name}](#{name.lower()})" if "properties" in d else takes(d, defs)
    for k in ("anyOf", "oneOf"):
        if k in t:
            return " or ".join(dict.fromkeys(takes(x, defs) for x in t[k] if x.get("type") != "null"))
    if "allOf" in t:
        return takes(t["allOf"][0], defs)
    if "enum" in t:
        return ", ".join(f"`{x}`" for x in t["enum"])
    if "const" in t:
        return f"`{t['const']}`"
    if t.get("type") == "array":
        items = t.get("items") or {}
        return "list of " + (takes(items, defs) if items else "anything")
    if t.get("type") == "object":
        more = t.get("additionalProperties")
        return "names, each with " + takes(more, defs) if isinstance(more, dict) and more else "names with values"
    low, high = t.get("minimum", t.get("exclusiveMinimum")), t.get("maximum", t.get("exclusiveMaximum"))
    if t.get("type") in ("integer", "number"):
        if low is not None and high is not None:
            return f"{low} to {high}"
        return f"number from {low}" if low is not None else f"number up to {high}" if high is not None else "number"
    return {"boolean": "yes or no", "string": "text"}.get(str(t.get("type")), "anything")


def unless(f: dict, must: bool) -> str:
    if must:
        return "must"
    d = f.get("default")
    if d is None or d == [] or d == {} or isinstance(d, dict):
        return ""
    if isinstance(d, bool):
        return "yes" if d else "no"
    return f"`{d}`" if d != "" else ""


def cell(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"\bNone\b", "none", text)).replace("|", "\\|").strip()


def page() -> str:
    why = told(inspect.getsource(model))
    top = model.Site.model_json_schema()
    defs = top["$defs"]
    order, seen = [("Site", top)], {"Site"}

    def refs(x: object) -> list[str]:
        if isinstance(x, dict):
            own = [x["$ref"].rsplit("/", 1)[1]] if "$ref" in x else []
            return own + [r for k, v in x.items() if k != "$defs" for r in refs(v)]
        return [r for v in x for r in refs(v)] if isinstance(x, list) else []

    for _, d in order:            # grows while it is read: whatever is named comes after who names it
        for r in refs(d):
            if r not in seen:
                seen.add(r)
                order.append((r, defs[r]))
    out = [HEAD]
    for name, d in order:
        if "properties" not in d:
            continue
        cls = getattr(model, name)
        assert issubclass(cls, BaseModel)
        doc = inspect.cleandoc(cls.__doc__ or "") if "__doc__" in cls.__dict__ else ""
        words: dict[str, str] = {}
        for k in reversed(cls.__mro__):
            words |= {f: w for f, w in why.get(k.__name__, {}).items() if w or f not in words}
        out.append(f"\n## {name}\n" + (f"\n{doc}\n" if doc else ""))
        out.append("\n| Setting | Takes | If not said | |\n|---|---|---|---|\n")
        if issubclass(cls, model._Ordered):   # written flat, without `options`
            out[-1] = ("\n`id` is a short name of its own. Beside it stand the options of OpenWrt's firewall, "
                       "with the same meaning as there: " + ", ".join(f"`{o}`" for o in sorted(cls.allowed() - cls.lists()))
                       + ", and as a list or a single one " + ", ".join(f"`{o}`" for o in sorted(cls.lists())) + ".\n")
            continue
        for f, p in d["properties"].items():
            out.append(f"| `{f}` | {cell(takes(p, defs))} | {cell(unless(p, f in d.get('required', [])))} | {cell(words.get(f, ''))} |\n")
    return "".join(out)


if __name__ == "__main__":
    print(page(), end="")
