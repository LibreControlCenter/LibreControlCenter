"""The page's code as a whole: names, types, one way of writing. The tools are
only for development: `npm ci` in tools/page brings them."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

TOOLS = Path(__file__).parent.parent / "tools/page"


@pytest.mark.parametrize("what", ["lint", "types", "formatted"])
def test_page_code(what):
    if not shutil.which("npm") or not (TOOLS / "node_modules").is_dir():
        if os.environ.get("LCC_GATE"):
            pytest.fail("the gate needs them: npm ci in tools/page")
        pytest.skip("no npm, or no `npm ci` in tools/page yet")
    r = subprocess.run(["npm", "run", "-s", what], cwd=TOOLS, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
