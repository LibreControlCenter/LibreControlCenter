"""Snort's rules of whoever has a key from snort.org: about 20,000 instead of the
700 that are free. The key stays here. The pack is far too big for a router (170 MB,
mostly programs that nobody needs here), so the controller reads it, picks, and
gives each router only the rules; which of them it has the memory for, it decides
itself (files/lcc-intrusion).

A router says after every poll which ones it has, so one that was restarted, or
whose place another one has taken, gets them again by itself.

Whoever gives in their key has accepted Cisco's terms: the rules are for one's own
sensors, 30 days late without a subscription, and not to be passed on.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import tarfile
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from typing import IO, Any, Callable, Iterable

from . import transport
from .model import Site

URL = "https://www.snort.org/rules/Talos_LightSPD.tar.gz?oinkcode="
DAY = 86400
AGAIN = 3600                               # after one that failed
LEAST = 5000                               # fewer than that is not the pack
MOST = 300 << 20                           # bytes: what it may be at most, taken apart
FOLDER = re.compile(r"^lightspd/rules/(\d+(?:\.\d+){1,3})/[^/]+\.rules$")
SID, GID = re.compile(r"\bsid:\s*(\d+)\s*;"), re.compile(r"\bgid:\s*(\d+)\s*;")
BITS = re.compile(r"\bflowbits:\s*(\w+)\s*,\s*([^;,]+)")
FOR_PEOPLE = re.compile(r"(?<=(?<!\\)[;(])\s*(?:reference|metadata):[^;]*;")
LEVELS = ("security-ips", "balanced-ips")  # Talos' own sets: the bigger one, and the one inside it
GIDS = ("1", "7")                          # what attacks.LINE reads

Version = tuple[int, ...]


def version(text: str) -> Version:
    return tuple(int(x) for x in re.findall(r"\d+", text)[:4])


class _Limited:
    """No more than that: a pack that never ends is none."""
    def __init__(self, f: IO[bytes], most: int) -> None:
        self.f, self.left = f, most

    def read(self, n: int = -1) -> bytes:
        got = self.f.read(n)
        self.left -= len(got)
        if self.left < 0:
            raise ValueError("the pack is bigger than it can be")
        return got


def read(pack: IO[bytes]) -> list[tuple[Version, str]]:
    """Every rule in it, with the version of Snort that it needs. The pack comes
    as it is read, and only up to the end of the rules: they stand at its beginning."""
    out: list[tuple[Version, str]] = []
    # Taken apart here, so that what comes out has its limit as well.
    with gzip.GzipFile(fileobj=pack) as whole, tarfile.open(fileobj=_Limited(whole, MOST), mode="r|") as tar:      # type: ignore[arg-type]
        for m in tar:
            f = FOLDER.match(m.name)
            if f and m.isfile() and (content := tar.extractfile(m)):
                out += [(version(f[1]), line) for raw in content if (line := raw.decode(errors="replace").strip()).startswith("alert ")]
            elif len(out) >= LEAST and not m.name.startswith("lightspd/rules"):
                break
    if len(out) < LEAST:
        raise ValueError(f"there are only {len(out)} rules in it")
    return out


def _bits(rule: str) -> tuple[set[str], set[str]]:
    """What it notes about a connection for others, and what it waits for."""
    out: tuple[set[str], set[str]] = (set(), set())
    for do, names in BITS.findall(rule):
        where = 0 if do in ("set", "setx", "toggle") else 1 if do in ("isset", "isnotset") else None
        if where is not None:
            out[where].update(x.strip() for x in re.split(r"[&|]", names))
    return out


def _short(rule: str, levels: Iterable[str]) -> str:
    """Without what only people read, and with the sets that it belongs to."""
    drop = "drop" if "policy balanced-ips drop" in rule else "alert"
    rule = FOR_PEOPLE.sub("", rule)
    said = ",".join(f"policy {x} {drop if x == 'balanced-ips' else 'alert'}" for x in levels)
    return re.sub(r"\s*\)\s*$", f" metadata:{said}; )", rule)


def pick(rules: list[tuple[Version, str]], snort: Version) -> list[str]:
    """What this Snort can use, one line each. Some rules only wait for what
    another one noted: that one comes along, without saying anything itself."""
    newest: dict[tuple[str, str], tuple[Version, str]] = {}
    for needs, rule in rules:
        sid, gid = SID.search(rule), GID.search(rule)
        if needs > snort or not sid or (g := gid[1] if gid else "1") not in GIDS:
            continue
        had = newest.get((g, sid[1]))
        if not had or needs >= had[0]:
            newest[g, sid[1]] = needs, rule
    levels = {k: [x for x in LEVELS if f"policy {x}" in rule] for k, (_, rule) in newest.items()}
    for k, x in levels.items():
        if "balanced-ips" in x and "security-ips" not in x:
            levels[k] = list(LEVELS)
    quiet: dict[tuple[str, str], set[str]] = {}
    bits = {k: b for k, (_, rule) in newest.items() if any((b := _bits(rule)))}
    for level in LEVELS:
        while True:
            there = {x for k, (sets, _) in bits.items() if level in levels[k] or level in quiet.get(k, ()) for x in sets}
            missing = {x for k, (_, waits) in bits.items() if level in levels[k] or level in quiet.get(k, ()) for x in waits} - there
            more = [k for k, (sets, _) in bits.items() if sets & missing and level not in levels[k] and level not in quiet.get(k, ())]
            if not more:
                break
            for k in more:
                quiet.setdefault(k, set()).add(level)
    out = []
    for k, (_, rule) in newest.items():
        mine = [x for x in LEVELS if x in levels[k] or x in quiet.get(k, ())]
        if not mine:
            continue
        if k in quiet and not levels[k] and "flowbits:noalert" not in rule:
            rule = re.sub(r"\s*\)\s*$", " flowbits:noalert; )", rule)
        out.append(_short(rule, mine))
    return out


def fetch(key: str, seconds: float = 60) -> list[tuple[Version, str]]:
    """The key stands in the address, so nothing of that may get into a message."""
    try:
        with urllib.request.urlopen(urllib.request.Request(URL + key, headers={"User-Agent": "LibreControlCenter"}), timeout=seconds) as r:
            return read(r)
    except urllib.error.HTTPError as e:
        why = "snort.org does not take the key" if e.code in (401, 403, 404, 422) else "snort.org says: later" if e.code == 429 else f"snort.org answers {e.code}"
        raise RuntimeError(why) from None
    except (OSError, EOFError, ValueError, tarfile.TarError) as e:
        said = str(e) if isinstance(e, ValueError) and key not in str(e) else type(e).__name__
        raise RuntimeError(f"the rules could not be fetched ({said})") from None


class Signatures:
    """The rules as they were last fetched, on the disk, one pack for each key."""
    def __init__(self, folder: Path | None, get: Callable[[str], list[tuple[Version, str]]] = fetch) -> None:
        self.folder, self.get = folder, get
        self.why: dict[str, str] = {}                  # key → what went wrong last time
        self.refused: dict[str, str] = {}              # site → and with its router
        self.lock, self.busy = threading.Lock(), set[str]()
        self._tried: dict[str, float] = {}
        self._ready: dict[tuple[str, Version], tuple[int, str, bytes]] = {}
        self._going: set[str] = set()
        self._lock = threading.Lock()

    def said(self, site: Site) -> str | None:
        """Why the router of this site may not have the rules of its key, or only old ones."""
        return self.why.get(site.intrusion.key or "") or self.refused.get(site.id)

    def _file(self, key: str) -> Path | None:
        return self.folder / f"snort-{hashlib.sha256(key.encode()).hexdigest()[:16]}.rules.gz" if self.folder else None

    def _load(self, key: str) -> tuple[int, list[tuple[Version, str]]] | None:
        f = self._file(key)
        try:
            if not f:
                return None
            with gzip.open(f, "rt") as t:
                return int(json.loads(t.readline())["at"]), [(version(v), rule) for v, _, rule in (x.rstrip("\n").partition(" ") for x in t)]
        except (OSError, EOFError, ValueError, KeyError):
            return None

    def _at(self, key: str) -> int:
        f = self._file(key)
        try:
            return int(f.stat().st_mtime) if f else 0
        except OSError:
            return 0

    def renew(self, key: str, now: float) -> None:
        """Fetches them, unless they are new. Not more often than once an hour, whatever happens."""
        with self._lock:
            if now - self._at(key) < DAY or now - self._tried.get(key, 0) < AGAIN or key in self._going:
                return
            self._going.add(key)
            self._tried[key] = now
        try:
            rules, f = self.get(key), self._file(key)
            if f:
                new = f.with_suffix(".new")
                with gzip.open(new, "wt", compresslevel=6) as t:
                    t.write(json.dumps({"at": int(now)}) + "\n")
                    t.writelines(f"{'.'.join(map(str, v))} {rule}\n" for v, rule in rules)
                new.chmod(0o600)
                new.replace(f)
                os.utime(f, (now, now))
            with self._lock:
                self.why.pop(key, None)
                self._ready = {k: v for k, v in self._ready.items() if k[0] != key}
        except (RuntimeError, OSError) as e:
            self.why[key] = str(e) if isinstance(e, RuntimeError) else type(e).__name__
        finally:
            with self._lock:
                self._going.discard(key)

    def of(self, key: str, snort: Version) -> tuple[int, str, bytes] | None:
        """When they were fetched, their digest, and the rules for this version, packed."""
        at = self._at(key)
        got = self._ready.get((key, snort))
        if got and got[0] == at:
            return got
        if not at or not (had := self._load(key)):
            return None
        picked = "\n".join(pick(had[1], snort)) + "\n"
        packed = gzip.compress(picked.encode(), 6, mtime=0)
        out = at, hashlib.sha256(packed).hexdigest(), packed
        with self._lock:
            self._ready = {k: v for k, v in self._ready.items() if k != (key, snort)} | {(key, snort): out}
        return out


def settle(ctl: Any, name: str, site: Site, snaps: dict[str, dict], now: float) -> None:
    """After a poll: new rules once a day, and to the router what it does not have."""
    key, i = site.intrusion.key, (snaps.get(site.gateway.name) or {}).get("intrusion")
    if ctl.closed or ctl.sim or not key or site.intrusion.mode == "off" or not i or i.get("own") is None or not i.get("version"):
        return
    with ctl.signatures.lock:
        if name in ctl.signatures.busy:
            return
        ctl.signatures.busy.add(name)

    def go() -> None:
        try:
            ctl.signatures.renew(key, now)
            got = ctl.signatures.of(key, version(i["version"]))
            if got and i["own"] != got[1]:
                send(ctl, site, *got)
        finally:
            with ctl.signatures.lock:
                ctl.signatures.busy.discard(name)
    threading.Thread(target=go, daemon=True).start()


def send(ctl: Any, site: Site, at: int, digest: str, packed: bytes) -> None:
    try:
        rc, _, err = transport.remote(site, site.gateway.name, ctl.cfg.ssh, f"/etc/lcc/intrusion.sh take {digest} {at}", packed, 60)
        if rc:
            ctl.signatures.refused[site.id] = err.strip()[-200:] or "the router did not take them"
        else:
            ctl.signatures.refused.pop(site.id, None)
    except RuntimeError:
        pass                                           # it is away: the next poll tells
