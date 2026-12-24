import os

import pytest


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
