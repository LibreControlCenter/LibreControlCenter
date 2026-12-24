"""The web UI in a real browser, served under a prefix the way Home Assistant's
ingress does it (/api/hassio_ingress/<token>/, stripped before it reaches the
add-on). Skipped without Playwright and its Chromium."""

import contextlib
import shutil
import socket
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

import pytest

pw = pytest.importorskip("playwright.sync_api")
uvicorn = pytest.importorskip("uvicorn")

from lcc import state  # noqa: E402
from lcc.server import Config, create_app  # noqa: E402

DEMO = Path(__file__).parent.parent / "examples" / "demo"
PREFIX = "/api/hassio_ingress/Zm9vYmFy"


def git(d, *args):
    return subprocess.run(["git", "-C", str(d), *args], capture_output=True, text=True,
                          check=True).stdout


class Ingress:
    """Strips the prefix like the Supervisor's proxy; anything outside it is a 404,
    so a URL the UI builds from the host root fails the test."""

    def __init__(self, app):
        self.app = app
        self.outside: list[str] = []

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            path = scope["path"]
            if not path.startswith(PREFIX + "/"):
                self.outside.append(path)
                await send({"type": "http.response.start", "status": 404, "headers": []})
                await send({"type": "http.response.body", "body": b"outside the prefix"})
                return
            scope = dict(scope, path=path[len(PREFIX):], raw_path=path[len(PREFIX):].encode())
        await self.app(scope, receive, send)


@pytest.fixture
def site(tmp_path):
    root = tmp_path / "sites"
    shutil.copytree(DEMO, root / "demo")
    git(root, "init", "-q")
    git(root, "-c", "user.name=t", "-c", "user.email=t@t", "add", ".")
    git(root, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "start")
    state.record(root / "demo", ["gw", "ap-hall"], state.head(root / "demo"))
    return root


@contextlib.contextmanager
def serve(app):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    while not server.started:
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}/"
    server.should_exit = True
    t.join(5)


@pytest.fixture
def served(site):
    proxy = Ingress(create_app(Config(site, monitor_interval=0)))
    with serve(proxy) as base:
        yield base.rstrip("/") + PREFIX + "/", proxy


@pytest.fixture
def page(served):
    with pw.sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except Exception as e:  # no browser installed
            pytest.skip(f"no Chromium for Playwright: {e}")
        pg = browser.new_page(viewport={"width": 390, "height": 844})
        pg.errors = []
        pg.on("pageerror", lambda e: pg.errors.append(str(e)))
        pg.on("console", lambda m: "Content Security Policy" in m.text and pg.errors.append(m.text))
        pg.on("dialog", lambda d: d.accept())
        yield pg
        browser.close()


def test_it_works_under_the_ingress_prefix(served, page):
    """From the address without anything behind it on to every part of the page."""
    base, proxy = served
    page.goto(base)
    page.wait_for_url(f"{base}next/**")
    page.get_by_text("ap-hall").first.wait_for()
    for route in ("clients", "wifi", "log", "menu", "devices", "networks/visitors", "settings", "settings?paper", "settings?report", "review"):
        page.goto(f"{base}next/#/{route}")
        page.wait_for_load_state("networkidle")
    assert proxy.outside == []
    assert page.errors == []


def test_api_docs_are_not_served(served):
    import urllib.error
    import urllib.request
    base, _ = served
    for path in ("docs", "openapi.json", "redoc"):
        try:
            body = urllib.request.urlopen(base + path).read()
        except urllib.error.HTTPError as e:
            assert e.code == 404
        else:
            assert b"swagger" not in body.lower() and b"openapi" not in body.lower()
