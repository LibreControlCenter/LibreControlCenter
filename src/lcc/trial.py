"""Does the detection work, from one end to the other? A client that is made up
on the router asks a server on the internet for a page with a name that one of
Snort's rules looks for. Snort has to see it, the router has to write it down,
the controller has to read it, and a message has to go out.

Which server it asks is `detection.test`. The request says nothing about who
asks or why. It is told step by step, so that it is clear where it ends.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, Request

from . import actions
from .alerts import as_mail, message
from .attacks import TRIAL
from .checks import meant
from .model import Site

PATH = "/rebots.php"                       # what rule TRIAL looks for, and nothing else; it is in the free set as well
SCRIPT = (Path(__file__).parent / "trial.sh").read_text()
WAITS = 100                                # seconds until the controller has read the line: three rounds
WHY = {"no name": "the router does not find the server", "no tools": "the router has no ip-full or kmod-veth", "no address": "the router gave the test client no address"}
WORDS = "This is a test. The router found the harmless request that was made for it."


def _where(site: Site, network: str | None) -> Any:
    """The network to ask from: one where a client gets an address and the internet."""
    good = [n for n in site.networks if {"dhcp", "internet"} <= set(meant(site, n)) and not n.welcome]
    n = next((n for n in good if network in (None, n.name)), None)
    if not n:
        raise ValueError(f"nobody gets to the internet from {network}" if network else "nobody gets to the internet from any network")
    return n


def ready(site: Site) -> None:
    if site.intrusion.mode == "off":
        raise ValueError("the router does not look for known attacks. Switch that on first")
    if TRIAL in site.intrusion.ignore:
        raise ValueError(f"the test needs rule {TRIAL}, and that one is not looked for here")


def go(ctl: Any, name: str, site: Site, network: Any) -> dict:
    steps: list[dict] = []

    def step(what: str, ok: bool, why: str = "") -> bool:
        steps.append({"id": what, "ok": ok, "why": "" if ok else why})
        return ok
    if ctl.sim:
        return {"steps": [{"id": x, "ok": True, "why": ""} for x in ("request", "snort", "controller")], "demo": True}
    logs = ctl.monitor.logs
    with logs.trial(site.id):
        said = actions.shell(site, site.gateway.name, f"sh -s {network.name} {network.vlan} {site.detection.test} {PATH}", 60, ctl.cfg.ssh, given=SCRIPT).splitlines()
        if not said or said[-1] != "done":
            raise RuntimeError(f"{site.gateway.name} could not make the test")
        mine = next((x.split()[1] for x in said if x.startswith("client ")), "")
        why = next((w for x, w in WHY.items() if x in said), "nothing was sent")
        if not step("request", "asked" in said, why) or not step("snort", any(x.startswith("found ") for x in said), "Snort did not find it"):
            return {"steps": steps}
        end = time.time() + WAITS
        while (seen := logs.seen(site.id, mine)) is None and time.time() < end:
            ctl.monitor.look_again(name, 25)
            time.sleep(2)
        if not step("controller", seen is not None, "the controller did not read it in the router's log"):
            return {"steps": steps}
    e = {"kind": "attack", "level": "info", "text": WORDS, "who": None, "at": int(time.time())}
    watch, a = ctl.monitor.watch, site.alerts
    for way, on, send in (("webhook", a.webhook, lambda: watch.send(a.webhook, message(site, e) | {"title": "Test"})), ("mail", a.mail, lambda: watch.mail(a.mail, *as_mail(site, [e])))):
        if on:
            try:
                send()
                step(way, True)                         # it was taken. Whether it arrived only the one who gets it can say
            except Exception as x:  # noqa: BLE001 - whatever it was, whoever tries it should read it
                step(way, False, f"{type(x).__name__}: {x}")
    if not a.webhook and not a.mail:
        step("message", False, "there is no address to send messages to")
    elif "attack" not in a.kinds:
        step("kinds", False, "messages about known attacks are switched off")
    return {"steps": steps}


def add(app: FastAPI, ctl: Any) -> None:
    @app.post("/api/sites/{site}/detection/test")
    def test(site: str, request: Request, network: str | None = Body(None, embed=True)) -> dict:
        """Starts it; the result is that of the job, a list of steps."""
        s = ctl.running(site)
        ready(s)
        net = _where(s, network)
        job = ctl.start(site, "detection", request.state.user, [], lambda _: go(ctl, site, s, net))
        return {"job": job.id}
