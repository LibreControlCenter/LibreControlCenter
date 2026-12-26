"""Who is let in without an account and without a token, while there are none.

On this computer (`lcc serve` on loopback) that is whoever sits at it. A web page
from elsewhere that is open in the same browser is not: it could send orders
here, and under a name of its own that leads to 127.0.0.1 also read the answers.
So the name in the address has to be this computer's, and a request must not
come from another page.

Under Home Assistant it is its administrators. The Supervisor says since 2026.10.4
which groups somebody is in. Before, it passed on what the browser said about that,
so there it is no proof.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.request
from urllib.parse import urlsplit

from fastapi import Request

HERE = ("localhost", "127.0.0.1", "[::1]")
SINCE = (2026, 10, 4)
AGAIN = 60                               # seconds until an older Supervisor is asked anew


def at_this_computer(request: Request) -> None:
    """Raises for whoever is not."""
    host = request.headers.get("host", "").lower()
    if re.sub(r":\d+\Z", "", host) not in HERE:
        raise PermissionError("Without accounts the page only answers at localhost. Make an account first to reach it under another name.")
    origin = request.headers.get("origin")
    if request.headers.get("sec-fetch-site") in ("cross-site", "same-site") or origin is not None and urlsplit(origin).netloc.lower() != host:
        raise PermissionError("This came from another web page, and was refused.")


class Supervisor:
    """Whether what it says about groups is its own word."""
    def __init__(self) -> None:
        self._sure, self._asked, self._lock = False, 0.0, threading.Lock()

    def says_groups(self) -> bool:
        with self._lock:
            if not self._sure and (not self._asked or time.monotonic() - self._asked > AGAIN):
                self._asked = time.monotonic()
                self._sure = version() >= SINCE
            return self._sure


def version() -> tuple[int, ...]:
    """Nothing if it does not say. Every add-on may ask this."""
    try:
        ask = urllib.request.Request("http://supervisor/info", headers={"Authorization": f"Bearer {os.environ['SUPERVISOR_TOKEN']}"})
        with urllib.request.urlopen(ask, timeout=5) as r:
            m = re.match(r"(\d+)\.(\d+)\.(\d+)", str(json.loads(r.read(100_000))["data"]["supervisor"]))
    except (OSError, ValueError, KeyError, TypeError):
        return ()
    return tuple(map(int, m.groups())) if m else ()


def administrator(request: Request, supervisor: Supervisor) -> None:
    """Raises for any other login at Home Assistant."""
    if not supervisor.says_groups():
        raise PermissionError("Home Assistant does not say who is an administrator. Update its Supervisor to 2026.10.4 or newer.")
    if "system-admin" not in [g.strip() for g in request.headers.get("x-remote-user-groups", "").split(",")]:
        raise PermissionError("Until there are accounts, only administrators of Home Assistant get in here.")
