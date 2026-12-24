"""Tries the company's login (docs/operating.md, "Signing in") with a real
Keycloak and a real browser. Not part of the checks: it needs podman, about
500 MB on disk and 700 MB of memory.

    PYTHONPATH=src python tools/company.py [IMAGE]

What it sets up in Keycloak is what the guide tells people to click.
"""
import base64
import json
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

from lcc import factor

IMAGE = sys.argv[1] if len(sys.argv) > 1 else "quay.io/keycloak/keycloak:latest"
ADMIN, WORD, SECRET = (secrets.token_urlsafe(16) for _ in range(3))
SEED = secrets.token_hex(10)                                   # what the authenticator app of "ada" knows

USED: set[int] = set()


def port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


THERE, HERE = port(), port()
KC, US = f"http://localhost:{THERE}", f"http://localhost:{HERE}"


def ask(method, path, body=None, token=None, form=False):
    data = None if body is None else urllib.parse.urlencode(body).encode() if form else json.dumps(body).encode()
    r = urllib.request.Request(KC + path, data, method=method, headers={
        "Content-Type": "application/x-www-form-urlencoded" if form else "application/json", **({"Authorization": f"Bearer {token}"} if token else {})})
    with urllib.request.urlopen(r, timeout=20) as a:
        raw = a.read()
    return json.loads(raw) if raw else None


def wait(what, seconds, why):
    for _ in range(seconds):
        try:
            return what()
        except (OSError, urllib.error.URLError):
            time.sleep(1)
    raise SystemExit(f"{why} did not come up")


def mapper(name, kind, **config):
    return {"name": name, "protocol": "openid-connect", "protocolMapper": kind, "config": {k.replace("_", "."): v for k, v in config.items()}}


def person(name, group, otp=False):
    creds = [{"type": "password", "value": WORD, "temporary": False}]
    if otp:
        creds.append({"type": "otp", "secretData": json.dumps({"value": SEED}),
                      "credentialData": json.dumps({"subType": "totp", "digits": 6, "period": 30, "algorithm": "HmacSHA1", "counter": 0})})
    return {"username": name, "enabled": True, "email": f"{name}@example.com", "emailVerified": True, "firstName": name, "lastName": "Example",
            "credentials": creds, "groups": [f"/{group}"]}


REALM = {
    "realm": "office", "enabled": True, "sslRequired": "none", "groups": [{"name": n} for n in ("network-admins", "helpers", "sales")],
    "users": [person("ada", "network-admins", otp=True), person("bob", "helpers"), person("cleo", "sales")],
    "clients": [{"clientId": "librecontrolcenter", "secret": SECRET, "protocol": "openid-connect", "publicClient": False, "standardFlowEnabled": True,
                 "redirectUris": [US + "/api/oidc/back"], "attributes": {"pkce.code.challenge.method": "S256"},
                 "protocolMappers": [
                     mapper("groups", "oidc-group-membership-mapper", claim_name="groups", full_path="false", id_token_claim="true", access_token_claim="false", userinfo_token_claim="false"),
                     mapper("amr", "oidc-amr-mapper", id_token_claim="true", access_token_claim="false")]}],
}


def references(token):
    """What Keycloak calls each step of its sign-in: it says nothing by itself."""
    steps = ask("GET", "/admin/realms/office/authentication/flows/browser/executions", token=token)
    for kind, name in (("auth-username-password-form", "pwd"), ("auth-otp-form", "otp")):
        step = next(s for s in steps if s.get("providerId") == kind)
        ask("POST", f"/admin/realms/office/authentication/executions/{step['id']}/config",
            {"alias": f"says {name}", "config": {"default.reference.value": name, "default.reference.maxAge": "36000"}}, token)


def serve(folder: Path, second: bool):
    conf = folder / "oidc.yml"
    conf.write_text(json.dumps({"issuer": f"{KC}/realms/office", "client_id": "librecontrolcenter", "client_secret": SECRET, "url": US,
                                "rights": {"network-admins": {"*": "everything"}, "helpers": {"*": "look"}}, "second_factor": second}))
    conf.chmod(0o600)
    p = subprocess.Popen([sys.executable, "-m", "lcc.cli", "serve", str(folder / "sites"), "--demo", "--listen", f"127.0.0.1:{HERE}", "--data", str(folder / "data"),
                          "--oidc", str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    wait(lambda: urllib.request.urlopen(US + "/api/login/ways", timeout=5).read(), 30, "the controller")
    return p


def come_in(browser, name, code=False):
    """Signs somebody in like a person would. Returns what the page says of them."""
    c = browser.new_context()
    page = c.new_page()
    page.set_default_timeout(20000)
    page.goto(US + "/next/")
    page.get_by_role("link", name="Company login").click()
    page.locator("#username").fill(name)
    page.locator("#password").fill(WORD)
    page.locator("#kc-login").click()
    if code:
        while (step := int(time.time() // 30)) in USED:                 # each code is good for one time there
            page.wait_for_timeout(500)
        USED.add(step)
        page.locator("#otp").fill(factor.code(base64.b32encode(SEED.encode()).decode(), step))
        page.locator("#kc-login").click()
    page.locator("main, .locked").first.wait_for()
    page.wait_for_timeout(1500)
    text = page.locator("body").inner_text()
    me = page.evaluate("async () => { const t = Object.values(localStorage).find((x) => /^[\\w-]{43}$/.test(x)); "
                       "return (await fetch('../api/me', { headers: { Authorization: 'Bearer ' + t } })).json() }")
    c.close()
    return text, me


def main():
    name = f"lcc-company-{THERE}"
    subprocess.run(["podman", "run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{THERE}:8080", "--memory", "1g",
                    "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin", "-e", f"KC_BOOTSTRAP_ADMIN_PASSWORD={ADMIN}", IMAGE, "start-dev"], check=True, stdout=subprocess.DEVNULL)
    ours = None
    try:
        login = {"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": ADMIN}
        token = lambda: ask("POST", "/realms/master/protocol/openid-connect/token", login, form=True)["access_token"]      # noqa: E731
        t = wait(token, 180, "Keycloak")
        print("Keycloak", ask("GET", "/admin/serverinfo", token=t)["systemInfo"]["version"])
        ask("POST", "/admin/realms", REALM, t)
        references(token())
        with tempfile.TemporaryDirectory() as d, sync_playwright() as p:
            b, bad = p.chromium.launch(), 0

            def check(what, ok, said):
                nonlocal bad
                bad += not ok
                print("ok  " if ok else "BAD ", what, "" if ok else f"\n     {said}")

            ours = serve(Path(d), False)
            text, me = come_in(b, "ada", code=True)
            check("password and code: everything", me.get("rights") == {"*": "everything"} and me.get("name") == "ada", (text[:300], me))
            text, me = come_in(b, "bob")
            check("another group: only look", me.get("rights") == {"*": "look"}, (text[:300], me))
            text, me = come_in(b, "cleo")
            check("no group named here: not in", "rights" not in me and "That did not work" in text, (text[:300], me))
            ours.terminate()
            ours.wait()
            ours = serve(Path(d), True)
            text, me = come_in(b, "bob")
            check("a second factor is asked: the password alone is not enough", "rights" not in me and "That did not work" in text, (text[:300], me))
            text, me = come_in(b, "ada", code=True)
            check("a second factor is asked: in with password and code", me.get("rights") == {"*": "everything"}, (text[:300], me))
            b.close()
        return bad
    finally:
        if ours:
            ours.terminate()
        subprocess.run(["podman", "stop", "-t", "2", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    sys.exit(main())
