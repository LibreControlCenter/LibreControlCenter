"""Uses the page at /next/ the way somebody with too much time would: follows
every link and tries every kind of button, switch, picker and field on every
page, each from the same start, against the simulated devices. What counts as
broken: an error in the script, an answer 5xx, any error on a page that was only opened, a page that says it broke or
shows nothing, and values that were never meant to be read.

    python tests/crawl.py <folder with sites> <site> [part/parts]

tries the pages with a site of your own; it works on a copy. Parts, like 2/8,
can run at the same time."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import Error

PLACES = ["#/" + p for p in ("map", "log", "fwlog", "devlog", "review", "devices", "devices?week", "devices?groups", "hardware", "networks", "wifi", "internet", "dns", "vpn", "rules", "ports", "blocked", "findings", "users", "settings", "menu")]
START = """
window.__busy = 0; const real = window.fetch;
window.fetch = (...a) => { window.__busy++; return real(...a).finally(() => setTimeout(() => window.__busy--, 0)); };
window.print = () => {}; window.open = () => null; window.confirm = () => true; window.alert = () => {}; HTMLAnchorElement.prototype.click = function () { this.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true })); };
"""
# What can be used on the page now, each with a name that is the same for the
# same control in another row.
FIND = """() => {
  const seen = {}, out = [];
  window.__all = [...document.querySelectorAll("main button, main select, main input, main textarea, .apply button, dialog button, dialog select, dialog input, dialog textarea")].filter((e) => !e.disabled && e.offsetParent !== null);
  window.__all.forEach((e, i) => {
    const row = e.closest("label"), t = (e.getAttribute("aria-label") || (e.tagName === "BUTTON" ? e.innerText : (row ? row.innerText : "") || e.placeholder) || e.type || "").trim().slice(0, 60);
    const kind = e.tagName.toLowerCase() + (e.getAttribute("role") || (e.tagName === "INPUT" ? e.type : ""));
    // The section it stands in: the sheet, the open line, or the card.
    const box = e.closest(".sheet, dialog, .ln, section, .card, .in-sheet"), head = box && box.getAttribute("aria-label") || box && (box.querySelector("button.ln-h b, h1, h2, h3, header b") || {}).textContent;
    out.push([i, kind, t, (box ? box.className.split(" ")[0] : "") + (head || "")]);
  });
  return out;
}"""
USE = """([i, how]) => {
  const e = window.__all[i]; if (!e || !e.isConnected) return null;
  const put = (v) => { Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e), "value").set.call(e, v); };
  if (e.tagName === "SELECT") { const l = [...e.options].filter((o) => o.value !== e.value && !o.disabled); const o = how ? l.at(-1) : l[0]; if (!o) return null; put(o.value); e.dispatchEvent(new Event("input", { bubbles: true })); e.dispatchEvent(new Event("change", { bubbles: true })); return o.text; }
  if (e.tagName === "BUTTON" || e.type === "checkbox" || e.type === "radio") { e.click(); return "click"; }
  if (e.type === "file") return null;
  const v = how ? "7" : "zz top"; e.focus(); put(e.type === "number" || e.type === "range" ? "7" : e.type === "time" ? "07:00" : e.type === "date" ? "2030-01-02" : v);
  e.dispatchEvent(new Event("input", { bubbles: true })); e.dispatchEvent(new Event("change", { bubbles: true })); e.blur(); return v;
}"""
LINKS = """() => [...document.querySelectorAll("main a[href^='#/'], dialog a[href^='#/'], .apply a[href^='#/']")].map((a) => a.getAttribute("href"))"""
EACH = int(os.environ.get("CRAWL_EACH", 1))
WRONG = re.compile(r"\bundefined\b|\bNaN\b|\[object |This page broke|\bnull\b|Invalid Date")


class Crawl:
    def __init__(self, page, base, root, site, elsewhere=True):
        self.page, self.base, self.root, self.site = page, base, root, site
        self.places, self.wrong, self.tried, self.dirty, self.anew, self.asleep, self.doing = [], [], 0, False, False, True, "loading"
        page.on("pageerror", lambda e: self.bad(str(e).splitlines()[0]))
        page.on("console", lambda m: "Content Security Policy" in m.text and self.bad(m.text[:200]))
        page.on("response", lambda r: r.status >= 500 and self.bad(f"{r.status} from {r.request.method} {r.url.split('/api/')[-1]}"))
        page.on("response", lambda r: self.asleep and r.status >= 400 and self.bad(f"{r.status} from {r.request.method} {r.url.split('/api/')[-1]}"))
        page.on("request", lambda r: r.method != "GET" and setattr(self, "dirty", True))
        page.on("dialog", lambda d: d.accept())
        page.add_init_script(START + f"localStorage.setItem('lcc.site', {json.dumps(site)});")
        self.doc = json.load(urllib.request.urlopen(f"{base}api/sites/{site}"))
        if elsewhere:
            page.route("**/live", self.moved)

    def moved(self, route):
        """One client is connected in another network than it is set up for."""
        live = route.fetch().json()
        nets = [n["name"] for n in self.doc["networks"]]
        for c in live.get("clients", []):
            if c.get("known") and c.get("network") in nets and len(nets) > 1:
                c.update(network=next(n for n in nets if n != c["network"]), ip="10.254.0.9")
                break
        route.fulfill(json=live)

    def bad(self, what):
        line = f"{self.doing}: {what}"
        if line not in self.wrong:
            self.wrong.append(line)

    def settle(self):
        """Some choices load the page anew, the language for one: then it is the new page that has to come to rest."""
        for last in (False, False, True):
            try:
                self.page.evaluate("""async () => { const next = () => new Promise((r) => requestAnimationFrame(() => setTimeout(r, 0))), end = Date.now() + 6000;
                  await next(); do await next(); while (window.__busy > 0 && Date.now() < end); await next(); }""")
                return
            except Error as e:
                if last or "navigation" not in str(e):
                    raise
                self.page.locator("main").wait_for()
                self.anew = True

    def fresh(self, where):
        """The page as it is without anything done before."""
        if self.anew:  # what the browser keeps, like the language, goes too
            self.page.evaluate("() => localStorage.clear()")
            self.page.reload()
            self.page.locator("main").wait_for()
            self.anew = False
        if self.dirty:
            subprocess.run(["git", "-C", str(self.root), "reset", "-q", "--hard", "start"], check=True)
            self.dirty = False
            self.page.evaluate("""async (site) => { location.hash = "#/nowhere"; const l = await import(document.querySelector(`script[src]`).src.replace(`app.js`, `store.js`)); l.set({ job: null, toast: null }); await l.loadSite(site); }""", self.site)
        self.page.evaluate("() => { location.hash = '#/nowhere'; }")
        self.settle()
        self.page.evaluate("h => { location.hash = h; }", where)
        self.settle()

    def look(self):
        text = self.page.evaluate("() => { const m = document.querySelector('main').cloneNode(true); m.querySelectorAll('pre, code, .cfg-list, option').forEach((e) => e.replaceWith('code')); return m.textContent; }")
        if len(text.strip()) < 8:
            self.bad("the page is empty")
        for m in WRONG.finditer(text):
            self.bad(f"says {text[max(0, m.start() - 40):m.end() + 25]!r}")

    def run(self, part=1, parts=1, seconds=900):
        self.page.goto(f"{self.base}next/#/map")
        self.page.locator("main").wait_for()
        assert self.page.evaluate("async () => (await import(document.querySelector(`script[src]`).src.replace(`app.js`, `store.js`))).store.site") == self.site
        end = time.time() + seconds
        queue = PLACES + [f"#/networks/{n['name']}" for n in self.doc["networks"]] + [f"#/config/{d['name']}?{v}" for d in self.doc["devices"][:2] for v in ("running", "after", "diff", "source")]
        seen, kinds, count, todo = set(queue), {}, {}, []
        while queue:
            where = queue.pop(0)
            self.doing = where
            self.fresh(where)
            self.look()
            self.places.append(where)
            # Nothing was done yet, so nothing may be refused or missing.
            for t in self.page.locator("main .err").all_inner_texts():
                self.bad(f"shows the error {t!r}")
            for i, kind, name, box in self.page.evaluate(FIND):
                if self.often(count, where, kind, name, box):
                    todo.append((where, i, kind, name))
            for h in self.page.evaluate(LINKS):
                # The same place for another thing: three of each are enough.
                kind = re.sub(r"[^:?]*\d[^:?]*", "0", re.sub(r"^(#/\w+)/[^?]+", r"\1/x", h))
                kind = ":".join(kind.split(":")[:3])
                if h not in seen and kinds.get(kind, 0) < 3:
                    kinds[kind] = kinds.get(kind, 0) + 1
                    seen.add(h)
                    queue.append(h)
        self.asleep, count2 = False, dict(count)
        for n, (where, i, kind, name) in enumerate(todo):
            if n % parts == part - 1:
                if time.time() > end:
                    self.bad("not everything was reached in time")
                    break
                self.use(where, i, kind, name, count2)
        return self

    @staticmethod
    def often(count, where, kind, name, box):
        """Whether this kind of control still has to be tried: EACH of a kind."""
        key = (where.split("/")[1].split("?")[0], kind, re.sub(r"\d+", "0", name), re.sub(r"\d+", "0", box))
        count[key] = count.get(key, 0) + 1
        return count[key] <= EACH

    def use(self, where, i, kind, name, count):
        def short(k, n):
            return n.splitlines()[0] if n else k

        def step(at, k, n, how):
            did = self.page.evaluate(USE, [at, how])
            if did is not None:
                self.doing += f" [{short(k, n)}]" + ("" if did == "click" else f" = {did}")
                self.settle()
            return did
        for how in ((0,) if kind.startswith("button") else (0, 1)):
            self.doing = where
            self.fresh(where)
            before = {(k, n, b) for _, k, n, b in self.page.evaluate(FIND)}
            if step(i, kind, name, how) is None:
                continue
            self.tried += 1
            self.look()
            # What only that brought up is tried next, each from the start again.
            for j, k2, n2, b2 in [x for x in self.page.evaluate(FIND) if tuple(x[1:]) not in before]:
                if not self.often(count, where, k2, n2, b2):
                    continue
                for how2 in ((0,) if k2.startswith("button") else (0, 1)):
                    self.doing = where
                    self.fresh(where)
                    self.page.evaluate(FIND)
                    step(i, kind, name, how)
                    now = self.page.evaluate(FIND)
                    if j < len(now) and now[j][2] == n2 and step(j, k2, n2, how2) is not None:
                        self.tried += 1
                        self.look()


def copy_of(src, root, site):
    shutil.copytree(src, root / site)
    for args in (["init", "-q"], ["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "start"], ["tag", "start"]):
        subprocess.run(["git", "-C", str(root), *args], check=True)
    return root


def crawl(browser, src, root, site, part=1, parts=1, seconds=900):
    from test_ui import serve

    from lcc.server import Config, create_app
    copy_of(src, root, site)
    with serve(create_app(Config(root, monitor_interval=2, demo=True))) as base:
        for _ in range(60):
            if json.load(urllib.request.urlopen(f"{base}api/sites/{site}/live")).get("clients"):
                break
            time.sleep(0.25)
        context = browser.new_context(viewport={"width": 390, "height": 844}, has_touch=True, is_mobile=True)
        try:
            return Crawl(context.new_page(), base, root, site).run(part, parts, seconds)
        finally:
            context.close()


if __name__ == "__main__":
    import contextlib

    import test_ui
    from playwright.sync_api import sync_playwright
    if not hasattr(test_ui.serve, "__wrapped__"):
        test_ui.serve = contextlib.contextmanager(test_ui.serve)
    folder, site, which = [*sys.argv[1:], "1/1"][:3]
    part, parts = map(int, which.split("/"))
    with sync_playwright() as p, tempfile.TemporaryDirectory() as tmp:
        b, t = p.chromium.launch(), time.time()
        c = crawl(b, Path(folder) / site, Path(tmp) / "sites", site, part, parts, float(os.environ.get("CRAWL_SECONDS", 900)))
        print(f"part {which}: {len(c.places)} places, {c.tried} things used, {time.time() - t:.0f} s, {len(c.wrong)} wrong")
        print("\n".join("  " + w for w in c.wrong))
        if os.environ.get("CRAWL_LIST"):
            print("\n".join("  . " + w for w in c.places))
        b.close()
