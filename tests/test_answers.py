"""A device that never comes to an end, and what else can go wrong when one is asked (lcc.limit)."""
import os
import subprocess
import time
from pathlib import Path

import pytest

from lcc import actions, firmware, limit, monitor, transport
from lcc.load import load_site

SITE = load_site(Path(__file__).parent.parent / "examples" / "demo")
SH = lambda text: ["sh", "-c", text]        # noqa: E731


def test_what_comes_back(monkeypatch):
    r = limit.answer(SH("cat; echo oops >&2; exit 3"), 10, b"x" * 3_000_000)
    assert (r.returncode, len(r.stdout), r.stderr) == (3, 3_000_000, b"oops\n")
    assert limit.answer(SH("echo a; echo b >&2"), 10, together=True).stdout == b"a\nb\n"
    assert limit.answer(SH("exit 0"), 10, b"x" * 3_000_000).returncode == 0      # it did not want to hear it
    assert limit.answer(SH("cat; echo there"), 10).stdout == b"there\n"          # and does not wait for what is typed here


def test_no_answer_in_time():
    for text in ("sleep 30", "echo a; exec sleep 30", "exec >&- 2>&-; exec sleep 30"):
        was = time.monotonic()
        with pytest.raises(subprocess.TimeoutExpired):
            limit.answer(SH(text), 0.5)
        assert time.monotonic() - was < 5, text


@pytest.fixture
def talks(tmp_path, monkeypatch):
    """Every device says the same thing for ever."""
    (tmp_path / "ssh").write_text("#!/bin/sh\nexec yes 'and another thing'\n")
    (tmp_path / "ssh").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setattr(limit, "MOST", 200_000)
    return tmp_path


def test_a_device_that_never_comes_to_an_end(talks):
    ssh, far = transport.Ssh(), "far more than it should"
    with pytest.raises(transport.Unreachable, match=far):
        transport.remote(SITE, "gw", ssh, "true")
    with pytest.raises(RuntimeError, match=far):
        actions.shell(SITE, "gw", "true", 20, ssh)
    with pytest.raises(RuntimeError, match=far):
        monitor.ssh_poll(SITE, "gw", ssh, str(talks))
    rc, said = firmware.ssh(SITE, "gw", ssh, "true", 20)
    assert rc == 255 and far in said
    rc, said = firmware.ssh(SITE, "gw", ssh, "true", 20, out=talks / "copy")
    assert rc == 255 and (talks / "copy").stat().st_size == 0
