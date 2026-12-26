"""What the controller fetches from the internet once a day and keeps on its disk:
rules, lists of names. What cannot be fetched stays as it was, and an hour later
it is tried again."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

DAY = 86400
AGAIN = 3600                               # after one that failed


class _Closed(urllib.request.HTTPRedirectHandler):
    """Whoever begins with https stays with it: what is sent on to an address without
    encryption could be changed on the way, and it ends up on a router."""
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        if req.type == "https" and not newurl.lower().startswith("https://"):
            raise urllib.error.URLError("it sends us on to an address without encryption")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def opened(url: str, seconds: float) -> Any:
    """An answer to read from. Raises what urllib does."""
    if not url.lower().startswith(("https://", "http://")):
        raise ValueError("not a web address")
    return urllib.request.build_opener(_Closed).open(urllib.request.Request(url, headers={"User-Agent": "LibreControlCenter"}), timeout=seconds)


class Daily:
    """Lines of text, one file for each thing they are fetched for: an address, or a key."""

    def __init__(self, folder: Path | None, kind: str, get: Callable[[str], list[str]]) -> None:
        self.folder, self.kind, self.get = folder, kind, get
        self.why: dict[str, str] = {}                  # what went wrong last time
        self.given: dict[str, list[str]] = {}          # made up for the demo, which fetches nothing
        self._tried: dict[str, float] = {}
        self._going: set[str] = set()
        self._lock = threading.Lock()

    def file(self, what: str) -> Path | None:
        return self.folder / f"{self.kind}-{hashlib.sha256(what.encode()).hexdigest()[:16]}.gz" if self.folder else None

    def at(self, what: str) -> int:
        """When it was fetched, 0 for never."""
        if what in self.given:
            return int(time.time()) - 5 * 3600
        f = self.file(what)
        try:
            return int(f.stat().st_mtime) if f else 0
        except OSError:
            return 0

    def load(self, what: str) -> list[str] | None:
        if what in self.given:
            return self.given[what]
        f = self.file(what)
        try:
            if not f:
                return None
            with gzip.open(f, "rt") as t:
                json.loads(t.readline())
                return [x.rstrip("\n") for x in t]
        except (OSError, EOFError, ValueError):
            return None

    def due(self, what: str, now: float) -> bool:
        return now - self.at(what) >= DAY and now - self._tried.get(what, 0) >= AGAIN and what not in self._going

    def renew(self, what: str, now: float) -> bool:
        """Fetches it, unless it is new. Not more often than once an hour, whatever happens."""
        with self._lock:
            if not self.due(what, now):
                return False
            self._going.add(what)
            self._tried[what] = now
        try:
            lines, f = self.get(what), self.file(what)
            if f:
                new = f.with_suffix(".new")
                with gzip.open(new, "wt", compresslevel=6) as t:
                    t.write(json.dumps({"at": int(now)}) + "\n")
                    t.writelines(f"{x}\n" for x in lines)
                new.chmod(0o600)
                new.replace(f)
                os.utime(f, (now, now))
            self.why.pop(what, None)
            return True
        except (RuntimeError, OSError) as e:
            self.why[what] = str(e) if isinstance(e, RuntimeError) else type(e).__name__
            return False
        finally:
            with self._lock:
                self._going.discard(what)
