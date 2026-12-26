"""The page in another language: everything it says goes through lang.js, and
the German fits on a phone."""

import ast
import json
import re
import urllib.request
from pathlib import Path

from lcc.words import german

from test_next import PAGES, browser, phone  # noqa: F401

NEXT = Path(__file__).parent.parent / "src" / "lcc" / "web" / "next"
TEXTS = """() => {
  const out = [], walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n; (n = walk.nextNode()); ) {
    const p = n.parentElement;
    if (p && !p.closest("script, style, pre, code") && n.data.trim()) out.push(n.data);
  }
  for (const a of ["aria-label", "placeholder", "title"])
    for (const e of document.querySelectorAll(`[${a}]`)) out.push(e.getAttribute(a));
  return out;
}"""
# The same in every language.
NAMES = set("""wpa wpa2 wpa3 dhcp dns ntp tcp udp ssh vpn vlan nat sqm mtu pppoe adsl tkip owe eap radius syslog uci json yaml webhook starttls tls
    ghz mhz dbm mbit min utc wan lan wol wake usb ipv4 ipv6 mqtt http https rdp smb sip telnet internet openwrt steven black cake fq_codel
    powerdns scaleway api nsupdate basic token hostapd dnsmasq netifd version cachesize started interface now down sta connected ap0 phy1 the
    january february march april june july august september october november december
    is monday tuesday wednesday thursday friday saturday sunday mon tue wed thu fri sat sun
    jan feb mar apr may jun jul aug sep oct nov dec europe america asia australia york los angeles new
    mosquitto_pub mosquitto_sub things_drop_wan drop bind english deutsch wireless banip luci uhttpd snort server webapp malware other classification priority""".split())


def walk(phone, lang):
    """Every page and every line on it in this language: what it says, by where."""
    doc, said = phone.api(), {}
    pages = PAGES + ["#/devices?week", "#/config/gw?running"] + [f"#/networks/{n['name']}" for n in doc["networks"]] + ["#/devices/nas"]
    phone.open("#/map")
    phone.page.evaluate("l => localStorage.setItem('lcc.look', JSON.stringify({lang: l}))", lang)
    phone.page.reload()
    phone.page.locator("main").wait_for()

    def look(where):
        said[where] = phone.page.evaluate(TEXTS)
        assert phone.page.evaluate("document.documentElement.scrollWidth") <= 390, where
    for where in pages:
        phone.page.evaluate("h => location.hash = h", where)
        phone.wait(250)
        look(where)
        lines = phone.page.locator("button.ln-h")
        for i in range(lines.count()):
            lines.nth(i).tap()
            phone.wait(100)
            pane = phone.page.locator(".pane")
            look(f"{where} {i}")
            phone.page.go_back()
            pane.wait_for(state="detached")
    return said


def test_everything_it_says_can_be_translated(phone):
    """With brackets around all that goes through lang.js, only names are left outside of them."""
    data = json.dumps([phone.api(), phone.api("/live"), phone.api("/events?limit=200"), json.load(urllib.request.urlopen(phone.base + "api/apps")),
                       json.load(urllib.request.urlopen(phone.base + "api/zones"))]).lower()
    left = {}
    for where, texts in walk(phone, "xx").items():
        for s in texts:
            r = s
            while (n := re.sub(r"⟦[^⟦⟧]*⟧", " ", r)) != r:
                r = n
            for w in re.findall(r"[^\W\d_]\w{2,}", re.sub(r"\S+[./]\S+", " ", r)):
                if w.lower() not in NAMES and w.lower() not in data:
                    left.setdefault(f"{where}: {s}", w)
    assert not left


def test_german_fits_and_is_german(phone):
    said = walk(phone, "de")
    all_of_it = " ".join(x for texts in said.values() for x in texts)
    for word in ("Übersicht", "Einstellungen", "Neue Firmware für 2 Geräte", "Das Internet ist wieder da, nach 4 min", "Portfreigabe"):
        assert word in all_of_it
    phone.open("#/settings")
    phone.tap("Suchen")
    find = phone.page.get_by_label("Suchen, oder sagen, was sich ändern soll")
    for q in ("Geräte", "gerate", "Appearance", "backup"):                    # its own words, without the dots, and the English ones
        find.fill(q)
        phone.wait(250)
        assert phone.page.locator(".found").inner_text().strip(), q


def test_the_language_is_chosen_in_the_browser(phone):
    phone.open("#/settings")
    assert phone.page.locator("html").get_attribute("lang") == "en"
    phone.page.locator("button.ln-h", has_text="Appearance").tap()
    phone.wait(200)
    phone.page.locator(".pane").get_by_text("Deutsch").tap()
    phone.wait(800)
    assert phone.page.locator("html").get_attribute("lang") == "de"
    assert "Aussehen" in phone.page.locator("body").inner_text()
    phone.page.locator(".pane").get_by_text("English").tap()
    phone.wait(800)
    assert "Appearance" in phone.page.locator("body").inner_text()


def test_no_german_without_its_english():
    """A text that was changed in the code would stay English without a word."""
    lines = (NEXT / "de.js").read_text().splitlines()
    pairs = [json.loads("{" + x.strip().rstrip(",") + "}") for x in lines if re.match(r'  ".*": ".*",$', x)]
    pairs = [next(iter(x.items())) for x in pairs]
    assert len(pairs) > 2000
    flat = lambda s: re.sub(r"\s+", " ", s)                                    # noqa: E731
    code = flat(" ".join(p.read_text() for p in NEXT.glob("*.js") if p.name not in ("de.js", "de-wrong.js", "de-said.js"))).replace('\\"', '"')
    gone = []
    for en, de in pairs:
        assert sorted(re.findall(r"\{\d+\}", en)) == sorted(re.findall(r"\{\d+\}", de)), en
        if not all(flat(part) in code for part in re.split(r"\{\d+\}", en)):
            gone.append(en)
    assert not gone


# What is only said on a command line, or before there is a page.
ELSEWHERE = {"cli.py", "demo.py", "db.py", "backup.py", "older.py", "first.py"}


def said(n):
    """The texts an expression can become, each in its parts, None for what is filled in."""
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        return [[n.value]]
    if isinstance(n, ast.JoinedStr):
        return [[v.value if isinstance(v, ast.Constant) else None for v in n.values]]
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        return [a + b for a in said(n.left) for b in said(n.right)]
    return said(n.body) + said(n.orelse) if isinstance(n, ast.IfExp) else [[None]]


def in_the_code(of):
    """Every text the code says there, as "{0} is gone", and where."""
    for f in sorted(NEXT.parent.parent.glob("*.py")):
        for n in ast.walk(ast.parse(f.read_text())) if f.name not in ELSEWHERE else ():
            for parts in said(x) if (x := of(n)) is not None else ():
                i = iter(range(20))
                text = "".join(f"{{{next(i)}}}" if p is None else p for p in parts)
                if re.search("[a-z]{2}", re.sub(r"\{\d+\}", "", text)):
                    yield text, f"{f.name}:{n.lineno}"


def refusals():
    def of(n):
        if isinstance(n, ast.Raise) and isinstance(n.exc, ast.Call) and n.exc.args:
            return n.exc.args[getattr(n.exc.func, "id", "") == "HTTPException" and len(n.exc.args) > 1]
    return ((t, w) for t, w in in_the_code(of) if "--partner" not in t and "--git-push" not in t)


def test_every_event_is_there_in_german():
    def of(n):
        if isinstance(n, ast.Call) and getattr(n.func, "attr", getattr(n.func, "id", "")) in ("event", "tell_all") and len(n.args) > 1:
            return n.args[1]
    pairs = json.loads((NEXT / "de-server.json").read_text())
    for en, de in pairs:
        assert sorted(re.findall(r"\{\d+\}", en)) == sorted(re.findall(r"\{\d+\}", de)), en
    code = dict(in_the_code(of))
    # Some have a word of ours filled in, which bends in German: each is there on its own.
    tries = lambda t: [re.sub(r"\{0\}", w, t) for w in ("Xyz", "first", "second", "password")] + [re.sub(r"\{1\}", w, t) for w in ("on", "password")]       # noqa: E731
    missing = {t: w for t, w in code.items() if all(german(x) == x for x in (re.sub(r"\{\d+\}", "Xyz", y) for y in tries(t)))}
    assert len(code) > 30 and not missing


def test_every_sentence_of_the_devices_log_is_there_in_german():
    from lcc import said as log
    raw = (NEXT / "de-said.js").read_text()
    have = dict(json.loads(f"[{a}, {b}]") for a, b in re.findall(r"""^  ("(?:[^"\\]|\\.)*"):\s*("(?:[^"\\]|\\.)*"),$""", raw, re.M))
    code = {x for _, _, say, more, _ in log.KNOWN for x in (say, more) if x} | {w for _, w in log.WHY} | set(log.PIECES.values()) | {"with a key that nobody here knows"}
    assert code == set(have)
    for en, de in have.items():
        assert sorted(re.findall(r"\{\w+\}", en)) == sorted(re.findall(r"\{\w+\}", de)), en


def test_every_refusal_is_there_in_german():
    raw = (NEXT / "de-wrong.js").read_text()
    pairs = [[json.loads(x) if x[0] == '"' else x[1:-1].replace("\\'", "'") for x in m] for m in
             re.findall(r"""\[\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'),\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'),?\s*\]""", raw)]
    have, code = {en for en, _ in pairs}, dict(refusals())
    assert len(code) > 300 and not {t: w for t, w in code.items() if t not in have}
    ours = have - {en for en, _ in pairs[next(i for i, p in enumerate(pairs) if p[0] == "Field required"):]}
    assert not ours - set(code), "not in the code any more"
    for en, de in pairs:
        assert set(re.findall(r"\{\d\}", de)) <= set(re.findall(r"\{\d\}", en)), en


def test_a_refusal_in_german(phone):
    phone.open("#/map")
    phone.page.evaluate("localStorage.setItem('lcc.look', JSON.stringify({lang: 'de'}))")
    phone.page.reload()
    phone.page.locator("main").wait_for()
    said = lambda *ask: phone.page.evaluate(                                                    # noqa: E731
        "async (a) => { const { api } = await import('./store.js'); try { await api(...a); return '' } catch (e) { return e.message } }", list(ask))
    assert "ist kein Netzwerk" in said("DELETE", "sites/demo/networks/lan")
    assert said("DELETE", "sites/demo/networks/nowhere") == "networks: es gibt kein 'nowhere'"
    net = phone.api()["networks"][0]
    assert "vlan: " in (text := said("PUT", "sites/demo/networks/lan", net | {"vlan": "x"})) and "ganze Zahl" in text


def test_the_record_of_changes_in_german(phone):
    phone.open("#/map")
    phone.page.evaluate("localStorage.setItem('lcc.look', JSON.stringify({lang: 'de'}))")
    phone.page.reload()
    phone.page.locator("main").wait_for()
    # Written in English, whatever the page speaks, and read in German.
    subject = phone.page.evaluate("""async () => {
        const { edit, api, store } = await import(document.querySelector('script[src]').src.replace('app.js', 'store.js'));
        while (!store.doc) await new Promise((r) => setTimeout(r, 50));
        await edit('clients', 'nas', { network: 'things' });
        return (await api('GET', 'sites/demo/history'))[0].subject }""")
    assert subject == "Change client nas: network"
    said = lambda *lines: phone.page.evaluate("async (a) => { const { record } = await import('./lang.js'); return a.map(record) }", list(lines))       # noqa: E731
    assert said(subject, "Add a rule", "Remove port forward web", "Move tv to things", "Discard all changes", "Change gw port lan1, lan2",
                "Set secret wifi_main", "Go back to 2026-12-24 07:00", "Somebody wrote this by hand") == [
        "Client nas geändert: Netz", "Regel hinzugefügt", "Portfreigabe web entfernt", "tv nach things verschoben", "Alle Änderungen verworfen",
        "gw, Anschluss lan1, lan2 geändert", "Passwort wifi_main gesetzt", "Zurück zum Stand vom 2026-12-24 07:00", "Somebody wrote this by hand"]


def test_a_german_sentence_proposes_too(phone):
    phone.open("#/map")
    phone.page.evaluate("localStorage.setItem('lcc.look', JSON.stringify({lang: 'de'}))")
    phone.page.reload()
    phone.page.locator("main").wait_for()
    phone.tap("Suchen")
    find = phone.page.get_by_label("Suchen, oder sagen, was sich ändern soll")
    for q in ("Werbung blockieren außer für printer", "block ads except for printer"):
        find.fill(q)
        phone.page.get_by_role("button", name="Bestätigen").wait_for()
    find.fill("Werbung blockieren außer für printer im Garten")
    phone.page.locator(".missed").wait_for()
    assert "garten" in phone.page.locator(".missed").inner_text().lower()
    find.fill("Werbung blockieren außer für printer")
    phone.page.locator(".missed").wait_for(state="detached")
    phone.tap("Bestätigen")
    phone.wait(900)
    assert phone.api()["dns"]["special"] == [{"who": "@printer", "ads": False}]
