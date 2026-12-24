"""The list of every setting is the model's own."""
import sys
from pathlib import Path

ROOT = Path(__file__).parents[1]


def test_the_list_of_settings_is_current(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    sys.modules.pop("settings", None)
    import settings
    assert settings.page() == (ROOT / "docs/settings.md").read_text(), "python tools/settings.py > docs/settings.md"
