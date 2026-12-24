"""Changing what a radio link between devices is made of.

While the devices are linked by radio, a new key or channel on one of them cuts
off the others, and with them the way to tell them the new one. So all of them
get it in one go: each takes its package and fetches what it needs, none begins
before the last one is ready, and it stays only if every single one can be
reached again afterwards. Otherwise all of them go back.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Callable

from . import state
from .load import _resolve, _yaml
from .model import Site


def link(site: Site | None, device: str) -> tuple | None:
    """What this device has to have in common with the others."""
    if site is None or not any(d.name == device for d in site.devices) or not (m := site.meshed(device)):
        return None
    return site.name, m.key, m.band, site.wifi.radios[m.band].channel, site.wifi.country


def last(d: Path, device: str, vault: str | None) -> Site | None:
    """The site as this device last got it."""
    had = state.applied(d, [device])[device] if state.in_repo(d) else None
    if not had or not (raw := state.file_at(d, had["commit"], "site.yml")):
        return None
    try:
        return Site.model_validate(_resolve(_yaml().load(raw.decode()), state.secrets_at(d, had["commit"], vault)))
    except (ValueError, KeyError):
        return None                    # from a version that allowed something else


def together(site: Site, d: Path, names: list[str], vault: str | None) -> list[str]:
    """Those of `names` that have to change at the same moment. Raises if one
    that is linked with them is not among `names`."""
    if not (site.wifi and site.wifi.mesh) and not state.in_repo(d):
        return []
    was = {x.name: link(last(d, x.name, vault), x.name) for x in site.devices}
    if not any(was[n] and was[n] != link(site, n) for n in names):
        return []
    group = [x.name for x in site.devices if was[x.name]]
    if away := [n for n in group if n not in names]:
        raise ValueError(f"The radio link between the access points changes. {', '.join(away)} has to get it in the same moment, so apply to all of them")
    return group if len(group) > 1 else []


class Gate:
    """Where devices wait for each other. `at` is asked again and again. The
    router hears last that it may begin: the way to the others leads through it."""

    def __init__(self, names: list[str], router: str | None = None) -> None:
        self.names, self.router, self.there = set(names), router, {"hold": set(), "told": set(), "good": set()}
        self.first, self.why = "", None
        self.lock = threading.Lock()

    def at(self, step: str, name: str) -> str:
        """"wait", "go", or "back" because it did not work for somebody."""
        with self.lock:
            self.there[step].add(name)
            if self.why:
                return "back"
            ready = self.there[step] >= self.names and (step != "hold" or name != self.router or self.there["told"] >= self.names - {name})
            return "go" if ready else "wait"

    def told(self, name: str) -> None:
        with self.lock:
            self.there["told"].add(name)

    def through(self, name: str, work: Callable[[], tuple[dict | None, str | None]]) -> tuple[dict | None, str | None]:
        """What `work` returns, told to the others: this one is done, or it did not work here."""
        try:
            plan, wrong = work()
        except BaseException as e:
            self.failed(name, str(e))
            raise
        if not wrong:
            with self.lock:
                for s in self.there.values():
                    s.add(name)
        elif not self.failed(name, wrong):
            wrong = f"It has its old settings, because it did not work on {self.first}"
        return plan, wrong

    def failed(self, name: str, why: str) -> bool:
        """Whether this is the first one."""
        with self.lock:
            if self.why is None:
                self.first, self.why = name, why
            return self.first == name
