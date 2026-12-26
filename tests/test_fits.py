"""Does everything fit: every page, drawn for sites nobody here has, from a single network to
thirty with names as long as they may be, on a small phone and on a wide screen, in both languages.
What counts as broken: a page wider than the screen, something in a drawing that is outside of it, on
top of something else or without a size, and words that end where nothing says that they go on."""
import json
import random
import shutil

import pytest
from crawl import PLACES, copy_of
from playwright.sync_api import sync_playwright
from test_ui import serve

from lcc import load
from lcc.server import Config, create_app
from test_next import DEMO

FITS = """() => {
  const out = [], W = document.documentElement.clientWidth, main = document.querySelector("main"), say = (e) => (e.textContent || "").trim().replace(/\\s+/g, " ").slice(0, 40);
  const where = (e) => { const s = e.closest("section, .ln, .card, .stage, .pane"); return (e.closest("[class]") || e).getAttribute("class") + " in " + ((s && (s.querySelector("h1, h2, h3, b") || {}).textContent) || "the page").trim().slice(0, 30); };
  const seen = (e) => e.checkVisibility({ opacityProperty: true, visibilityProperty: true });
  // What is left of a box after everything around it that cuts off, and whether it was said that it goes on.
  const cut = (e, r) => {
    let b = { l: r.left, r: r.right, t: r.top, b: r.bottom };
    for (let p = e; p && p !== document.body; p = p.parentElement) {
      const s = getComputedStyle(p), q = p.getBoundingClientRect();
      if (s.overflowX !== "visible") b = { ...b, l: Math.max(b.l, q.left), r: Math.min(b.r, q.right) };
      if (s.overflowY !== "visible") b = { ...b, t: Math.max(b.t, q.top), b: Math.min(b.b, q.bottom) };
    }
    return b;
  };
  const scrolls = (e) => { for (let p = e; p && p !== main; p = p.parentElement) if (/auto|scroll/.test(getComputedStyle(p).overflowX)) return true; return false; };
  if (document.scrollingElement.scrollWidth > W + 1) {
    const e = [...main.querySelectorAll("*")].filter((x) => seen(x) && !scrolls(x) && x.getBoundingClientRect().right > W + 1).at(-1);
    out.push(`wider than the screen by ${document.scrollingElement.scrollWidth - W}: ${e ? where(e) + ": " + say(e) : "?"}`);
  }
  for (const svg of main.querySelectorAll("svg")) {
    const r = svg.getBoundingClientRect();
    if (!seen(svg) || !r.width) continue;
    for (const s of svg.querySelectorAll("rect, circle, path, line")) {
      const bad = ["width", "height", "r", "x", "y", "cx", "cy", "d", "stroke-width"].find((a) => /NaN|undefined|Infinity/.test(s.getAttribute(a) || "") || (["width", "height", "r"].includes(a) && Number(s.getAttribute(a) || 0) < 0));
      if (bad) out.push(`drawn with ${bad}=${s.getAttribute(bad)}: ${where(svg)}`);
    }
    const texts = [...svg.querySelectorAll("text")].filter((t) => seen(t) && t.textContent.trim()).map((t) => [t, t.getBoundingClientRect()]);
    for (const [t, b] of texts) {
      const out_of = getComputedStyle(svg).overflow === "visible" ? { left: 0, right: W, top: -1e9, bottom: 1e9 } : r;
      // A line of text is a bit higher than its letters.
      if (b.left < out_of.left - 1.5 || b.right > out_of.right + 1.5 || b.top < out_of.top - 4 || b.bottom > out_of.bottom + 4) out.push(`cut off: "${say(t)}" ${where(svg)}`);
    }
    texts.forEach(([t, a], i) => texts.slice(i + 1).forEach(([u, b]) => {
      if (Math.min(a.right, b.right) - Math.max(a.left, b.left) > 2 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 5) out.push(`on top of each other: "${say(t)}" and "${say(u)}" ${where(svg)}`);
    }));
  }
  // The words of the page itself, each piece as it is seen.
  const words = [], walk = document.createTreeWalker(main, NodeFilter.SHOW_TEXT);
  for (let n; (n = walk.nextNode()); ) {
    const e = n.parentElement;
    if (!n.data.trim() || e.closest("svg, option, pre, code, .cfg-list") || !seen(e)) continue;
    const range = document.createRange(); range.selectNodeContents(n);
    for (const r of range.getClientRects()) {
      const b = cut(e, r), told = (() => { for (let p = e, i = 0; p && i < 4; p = p.parentElement, i++) { const s = getComputedStyle(p); if (s.textOverflow === "ellipsis" || s.webkitLineClamp !== "none") return true; } return false; })();
      if (b.r - b.l < 1 || b.b - b.t < 1) { if (!told && !scrolls(e) && r.width > 1 && r.height > 1) out.push(`not to be seen: "${say(e)}" ${where(e)}`); continue; }
      if (!told && !scrolls(e) && (r.right - b.r > 2 || b.l - r.left > 2)) out.push(`ends in the middle: "${say(e)}" ${where(e)}`);
      if (b.r > W + 1.5 && !scrolls(e)) out.push(`beyond the screen: "${say(e)}" ${where(e)}`);
      words.push([e, b]);
    }
  }
  const still = (e) => { for (let p = e; p && p !== main; p = p.parentElement) if (/fixed|sticky|absolute/.test(getComputedStyle(p).position)) return false; return true; };
  const flat = words.filter(([e]) => still(e)).sort((x, y) => x[1].t - y[1].t);
  flat.forEach(([e, a], i) => { for (let j = i + 1; j < flat.length && flat[j][1].t < a.b - 5; j++) { const [f, b] = flat[j]; if (e === f || e.contains(f) || f.contains(e)) continue;
    if (Math.min(a.r, b.r) - Math.max(a.l, b.l) > 3 && Math.min(a.b, b.b) - Math.max(a.t, b.t) > 6) out.push(`on top of each other: "${say(e)}" and "${say(f)}" ${where(e)}`); } });
  return [...new Set(out)];
}"""
NAMES = ["Küche", "Gäste im Erdgeschoss und im Garten", "IT", "Donaudampfschifffahrtsgesellschaft", "W" * 24, "Cameras outside", "iiiiiiiiii", "Voice"]


def many(folder):
    """Thirty networks, a dozen access points and a client in each network, all with names that ask for room."""
    path = folder / "site.yml"
    doc = load._rt().load(path.read_text())
    ap = next(d for d in doc["devices"] if d.get("role") == "ap")
    for i in range(27):
        n = f"net{i}"
        doc["networks"].append({"name": n, "title": f"{NAMES[i % len(NAMES)]} {i}"[:32], "vlan": 100 + i, "address": f"10.77.{i}.1/24"})
        doc["clients"].append({"name": f"{'a-client-with-a-very-long-name-for-a-phone' if i % 3 else 'pc'}-{i}", "mac": f"02:00:00:00:01:{i:02x}", "network": n, "host": 10})
        doc["firewall"]["rules"].append({"id": f"out{i}", "name": f"Refuses-what-{n}-has-no-business-with", "src": n, "dest": "wan", "proto": ["tcp"], "dest_port": 25, "target": "REJECT"})
    for i in range(9):
        doc["devices"].append({**json.loads(json.dumps(ap)), "name": f"ap-in-the-long-corridor-{i}", "hostname": f"ap-corridor-{i}", "address": f"192.168.10.{40 + i}"})
    with path.open("w") as f:
        load._rt().dump(doc, f)


def one(folder):
    """As small as it gets: made anew, with a network and a router."""
    path = folder / "site.yml"
    doc = load._rt().load(path.read_text())
    keep = {"name", "management_network", "networks", "devices", "access", "system"}
    for k in [k for k in doc if k not in keep]:
        del doc[k]
    del doc["networks"][1:]
    doc["devices"][:] = [d for d in doc["devices"] if d.get("role") == "gateway"]
    doc["devices"][0]["ports"] = {p: "lan" for p in doc["devices"][0]["ports"]}
    with path.open("w") as f:
        load._rt().dump(doc, f)


SITES = {"demo": lambda _: None, "many": many, "one": one}
LOOKS = [(320, "en"), (390, "de"), (1280, "en")]


def odd(names, seed=4):
    """Refused, in the most uneven way: one has nearly all of it."""
    rnd = random.Random(seed)
    zones = [*names, "wan", "router"]
    return [[a, b, 90000 if i == 0 else rnd.randint(1, 4)] for i, (a, b) in enumerate((a, b) for a in zones for b in zones if a != b)][:400]


@pytest.fixture(scope="module")
def chromium():
    with sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


@pytest.mark.parametrize("which", SITES)
@pytest.mark.parametrize("width,lang", LOOKS, ids=lambda x: str(x))
def test_every_page_fits(chromium, tmp_path, which, width, lang):
    shutil.copytree(DEMO, tmp_path / "from")
    SITES[which](tmp_path / "from")
    root = copy_of(tmp_path / "from", tmp_path / "sites", "demo")
    wrong = {}
    with serve(create_app(Config(root, monitor_interval=2, demo=True))) as base:
        context = chromium.new_context(viewport={"width": width, "height": 800}, reduced_motion="reduce")
        page = context.new_page()
        page.on("pageerror", lambda e: wrong.setdefault(str(e).splitlines()[0], "script"))
        page.on("console", lambda m: m.type == "error" and "attribute" in m.text and wrong.setdefault(m.text[:160], "console"))
        page.add_init_script(f"localStorage.setItem('lcc.look', {json.dumps(json.dumps({'lang': lang}))});localStorage.setItem('lcc.site', 'demo');")
        doc = json.loads(page.request.get(f"{base}api/sites/demo").text())
        nets = [n["name"] for n in doc["networks"]]

        def uneven(route):
            got = route.fetch()
            if got.status != 200 or "pairs" not in (j := got.json()):
                return route.fulfill(response=got)
            route.fulfill(json=j | {"pairs": odd(nets)})
        page.route("**/log/firewall?*", uneven)
        page.goto(f"{base}next/#/map")
        page.locator("main").wait_for()
        page.wait_for_timeout(2500)
        for place in [*PLACES, f"#/networks/{nets[-1]}", f"#/config/{doc['devices'][0]['name']}?after"]:
            page.evaluate("h => { location.hash = h; }", place)
            page.wait_for_timeout(350)
            for w in page.evaluate(FITS):
                wrong.setdefault(w, place)
        context.close()
    assert not wrong, "\n" + "\n".join(f"{p}  {w}" for w, p in wrong.items())
