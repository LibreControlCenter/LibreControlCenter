"""The order of the tests on the virtual router, and which of them have passed.

A run of all of them takes twenty minutes. With LCC_LAB_PASSED (a file that
tools/gate.sh names after the code that is tested) a test that has passed for this
code is not run again, unless the test itself or what it is given has changed. The
helpers (home.py, vm.py) do not count: mending one says nothing new about the code."""
import hashlib
import inspect
import os
from pathlib import Path

# The longest first, or the last one would run alone at the end.
FIRST = ("ap", "ap2", "switch", "firmware", "features", "stops", "off", "test_logins", "test_wifi_hours", "test_a_version_that_breaks")
KEPT = os.environ.get("LCC_LAB_PASSED")
_keys, _bad = {}, set()


def key(item) -> str:
    """The test by name and by its words, with those of its fixtures."""
    parts = [item.nodeid, inspect.getsource(item.function)]
    for name, defs in sorted(item._fixtureinfo.name2fixturedefs.items()):
        for f in (defs[-1].func, *(c.cell_contents for c in defs[-1].func.__closure__ or ())):
            if inspect.isfunction(f):
                parts += [name, inspect.getsource(f)]
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


def pytest_collection_modifyitems(config, items):
    def place(item):
        group = item.get_closest_marker("xdist_group")
        return next((i for i, w in enumerate(FIRST) if (group and group.args[0] == w) or item.name.startswith(w)), len(FIRST))
    items.sort(key=place)
    if KEPT:
        done = set(Path(KEPT).read_text().split()) if Path(KEPT).exists() else set()
        _keys.update((i.nodeid, key(i)) for i in items)
        before = [i for i in items if _keys[i.nodeid] in done]
        config.hook.pytest_deselected(items=before)
        items[:] = [i for i in items if _keys[i.nodeid] not in done]


def pytest_runtest_logreport(report):
    # With several workers each of them knows its tests, and the one above them none.
    name = report.nodeid.split("@")[0]
    if not report.passed:
        _bad.add(name)
    elif report.when == "teardown" and name in _keys and name not in _bad:
        with open(KEPT, "a") as f:
            f.write(_keys[name] + "\n")
