"""Everything on every page is used once (crawl.py), in parts that can run at
the same time: `pytest tests/test_crawl.py -k 3of8`."""
import pytest
from crawl import crawl
from test_next import DEMO, browser, pw  # noqa: F401

PARTS = 8


@pytest.mark.parametrize("part", range(1, PARTS + 1), ids=lambda p: f"{p}of{PARTS}")
def test_everything_used_once(browser, tmp_path, part):  # noqa: F811
    c = crawl(browser, DEMO, tmp_path / "sites", "demo", part, PARTS)
    assert not c.wrong, "\n".join(c.wrong)
    assert len(c.places) > 100 and c.tried > 40
