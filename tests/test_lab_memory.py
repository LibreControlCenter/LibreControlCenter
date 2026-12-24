"""A test on the virtual router that has passed for this code does not run again."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent / "lab" / "conftest.py"
TESTS = """
import pytest
import helper

@pytest.fixture(scope="module")
def made():
    return 1

@pytest.fixture
def ends():
    yield
    assert helper.ENDS

def test_good(made): assert made
def test_bad(): assert helper.GOOD
def test_ends_badly(ends): pass
@pytest.mark.xdist_group("one")
@pytest.mark.parametrize("n", [1, 2])
def test_many(n): assert n
"""


@pytest.mark.parametrize("how", [[], ["-n", "2", "--dist", "loadgroup"]])
def test_only_what_has_not_passed(tmp_path, how):
    shutil.copy(HERE, tmp_path / "conftest.py")
    (tmp_path / "test_it.py").write_text(TESTS)

    def run():
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *how, "."], cwd=tmp_path, capture_output=True, text=True,
                           env=os.environ | {"LCC_LAB_PASSED": str(tmp_path / "passed"), "PYTHONDONTWRITEBYTECODE": "1"})
        return r.returncode, r.stdout
    (tmp_path / "helper.py").write_text("GOOD = ENDS = False\n")
    rc, said = run()
    assert rc == 1 and "1 failed, 4 passed, 1 error" in said, said
    # Only the helper is mended: the two that were not well, and nobody else.
    (tmp_path / "helper.py").write_text("GOOD = ENDS = True\n")
    rc, said = run()
    assert rc == 0 and "2 passed" in said, said
    rc, said = run()
    assert rc == 5, said
    # A test, or what it is given, says something else now.
    (tmp_path / "test_it.py").write_text(TESTS.replace("return 1", "return 2").replace("assert n\n", "assert n > 0\n"))
    rc, said = run()
    assert rc == 0 and "3 passed" in said, said
