"""The tests in parts, for several machines (conftest.py)."""
from tests.conftest import share

TESTS = {"a": "x", "b": "x", "c": "c", "d": "d", "e": "e"}
TOOK = {"a": 5, "b": 40, "c": 30, "d": 20}


def test_each_runs_once_and_what_belongs_together_stays_so():
    assert [share(TESTS, i, 3, TOOK) for i in (1, 2, 3)] == [["a", "b"], ["c"], ["d", "e"]]


def test_more_parts_than_tests():
    assert sorted(n for i in range(1, 10) for n in share(TESTS, i, 9, {})) == sorted(TESTS)
