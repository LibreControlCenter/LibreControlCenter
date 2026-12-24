"""What we say in German where there is no page to do it: mails and messages.
The texts are the page's (`web/next/de-server.json`, see lang.js)."""

from __future__ import annotations

import json
import re
from functools import cache
from pathlib import Path


@cache
def _heard() -> list[tuple[re.Pattern, str]]:
    raw = json.loads((Path(__file__).parent / "web" / "next" / "de-server.json").read_text(encoding="utf-8"))
    return [(re.compile("(.+?)".join(map(re.escape, re.split(r"\{\d+\}", en))), re.S), de) for en, de in raw]


def german(text: str) -> str:
    """The first pattern that fits. What none fits stays as it is."""
    for pattern, de in _heard():
        if m := pattern.fullmatch(text):
            return re.sub(r"\{(\d+)\}", lambda n: german(m[int(n[1]) + 1]), de)
    return text
