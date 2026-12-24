"""What docs/using.md names is on the page, written the same way."""

import re
from pathlib import Path

ROOT = Path(__file__).parent.parent
# Words to search for, not names of something.
SEARCHED = {"vlan", "dyndns"}


def test_what_the_guide_names_is_there():
    guide = (ROOT / "docs/using.md").read_text()
    page = "\n".join(p.read_text() for p in (ROOT / "src/lcc/web/next").glob("*.js*"))      # and what the server says, in the list for the German of it
    named = {re.sub(r"\s+", " ", x) for x in re.findall(r'"([^"]+)"', guide)} - SEARCHED
    said = set(re.findall(r'["\'`>]\s*([^"\'`<>{}$]+?)\s*(?=["\'`<{$])', page))
    assert len(named) > 30
    assert not {n for n in named if not any(s == n or s.startswith(n) for s in said)}


def test_its_links_lead_somewhere():
    for f in [ROOT / "README.md", *(ROOT / "docs").glob("*.md")]:
        for to in re.findall(r"\]\((?!https?:|#|mailto:)([^)#]+)", f.read_text()):
            assert (f.parent / to).exists(), f"{f.name}: {to}"
