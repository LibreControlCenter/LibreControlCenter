"""LCC_PART=3/8 runs the third of eight parts, so that several machines share the
tests. Together they are all of them, and each part takes about as long.

took.txt says how many seconds a test takes; one that is not in it counts as
short. When the parts drift apart, take the numbers from GitHub's log anew."""
import os
from collections import Counter
from pathlib import Path

import pytest
from starlette.testclient import TestClient

# Without accounts the API only answers at the name of this computer (lcc.visit).
TestClient.__init__.__defaults__ = tuple("http://localhost" if x == "http://testserver" else x for x in TestClient.__init__.__defaults__)


def share(tests: dict[str, str], part: int, of: int, took: dict[str, int]) -> list[str]:
    """`tests`: test → what it has to stay together with. Those of one part, the longest first."""
    long = Counter()
    for name, group in tests.items():
        long[group] += took.get(name, 1)
    full, mine = [0] * of, {}
    for group, seconds in sorted(long.items(), key=lambda x: (-x[1], x[0])):
        at = full.index(min(full))
        full[at] += seconds
        if at == part - 1:
            mine[group] = len(mine)
    return sorted((n for n in tests if tests[n] in mine), key=lambda n: mine[tests[n]])


def pytest_collection_modifyitems(config, items):
    if not (want := os.environ.get("LCC_PART")):
        return
    part, of = map(int, want.split("/"))
    if not 1 <= part <= of:
        raise pytest.UsageError(f"LCC_PART={want}: there is no such part")
    lines = (Path(__file__).parent / "took.txt").read_text().splitlines()
    took = {name: int(seconds) for seconds, _, name in (x.partition(" ") for x in lines)}
    by, tests = {i.nodeid: i for i in items}, {}
    for name, i in by.items():
        group = i.get_closest_marker("xdist_group")
        tests[name] = f"{i.path.name} {group.args[0]}" if group else name
    mine = share(tests, part, of, took)
    config.hook.pytest_deselected(items=[by[n] for n in by.keys() - set(mine)])
    items[:] = [by[n] for n in mine]


@pytest.fixture(autouse=True)
def state_home(tmp_path_factory, monkeypatch):
    """What a controller remembers never lands in the real home folder."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path_factory.mktemp("state")))


def pytest_sessionfinish(session, exitstatus):
    """In the gate a test that did not run is one that did not pass."""
    report = session.config.pluginmanager.get_plugin("terminalreporter")
    if os.environ.get("LCC_GATE") and report and report.stats.get("skipped") and not exitstatus:
        report.write_line("skipped, which the gate does not allow (-rs says why)")
        session.exitstatus = 1
