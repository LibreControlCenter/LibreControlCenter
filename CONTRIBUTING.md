# Helping

What helps most right now is another device. LibreControlCenter runs on one router
model and on a virtual one. If you try it on something else, say how it went, also if
everything worked ("It runs on my device" under "New issue").

Try it on a device that nobody needs at that moment. An apply that breaks the network
goes back by itself, but that too was only tried on those two.

## A fault

Open an issue with the file from "Settings", "Report for help". It has no names, addresses
or passwords in it. For a way to get in, see `SECURITY.md`.

## A change

For anything larger than a fix, open an issue first, so that nobody works for nothing.

```
uv venv && uv pip install -e . -r requirements.txt -r tests/requirements.txt
npm ci --prefix tools/page
playwright install chromium
PYTHONPATH=src pytest -n 4 --ignore tests/lab --ignore tests/test_crawl.py tests
```

These tests run for every pull request. `tools/gate.sh` runs all of it, with a real OpenWrt
in QEMU, and takes about 25 minutes on a computer with KVM. It has to pass before a release, so
you do not have to run it yourself.

- A new setting goes into `src/lcc/model.py` and is optional. `tools/settings.py` writes
  `docs/settings.md` from it.
- A new text on the page gets its German in `src/lcc/web/next/de.js`, a new refusal of the
  server in `de-wrong.js`. The tests say which one is missing.
- The page has no build step and loads nothing from elsewhere. `npm run format` in `tools/page`
  puts its code in shape.
- What runs on a device is `ash` or `ucode`, and has to work with what OpenWrt brings.
- Nothing from a real network belongs in here: no names, addresses, MACs or logs.
  `examples/demo` is made up.

What you send in is under the same licence as the rest, AGPL-3.0-or-later.
