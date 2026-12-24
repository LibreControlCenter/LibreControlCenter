"""Two changes made side by side become one site, or say what contradicts."""

import copy
from pathlib import Path

import pytest

from lcc import doc as sitedoc, join
from lcc.load import _rt, dump_site

TEXT = (Path(__file__).parents[1] / "examples/demo/site.yml").read_text()


def both(ours, theirs) -> dict:
    base, a, b = (_rt().load(TEXT) for _ in range(3))
    ours(a)
    theirs(b)
    join.onto(b, base, a)
    return sitedoc.to_json(_rt().load(dump_site(b)))


def put(coll, key, **fields):
    def change(d):
        old = next((i for i in sitedoc.items(d, coll) if i.get(sitedoc.COLLECTIONS[coll][1]) == key), {})
        sitedoc.put(d, coll, key, old | fields)
    return change


def keys(d, coll):
    return [i[sitedoc.COLLECTIONS[coll][1]] for i in sitedoc.items(d, coll)]


DEMO = sitedoc.to_json(_rt().load(TEXT))
CLIENT, OTHER = keys(DEMO, "clients")[:2]
RULES = keys(DEMO, "rules")


def test_two_added_at_the_same_place():
    d = both(put("clients", "a", mac="02:00:00:00:00:a1"), put("clients", "b", mac="02:00:00:00:00:b1"))
    assert {"a", "b"} <= set(keys(d, "clients")) and len(keys(d, "clients")) == len(keys(DEMO, "clients")) + 2


def test_two_fields_of_one_thing():
    d = both(put("clients", CLIENT, note="x"), put("clients", CLIENT, host=99))
    c = next(c for c in d["clients"] if c["name"] == CLIENT)
    assert c["note"] == "x" and c["host"] == 99


def test_the_same_change_twice_is_none():
    assert both(put("clients", CLIENT, host=99), put("clients", CLIENT, host=99))["clients"] == \
        both(put("clients", CLIENT, host=99), lambda d: None)["clients"]


@pytest.mark.parametrize("ours, theirs", [
    (put("clients", CLIENT, host=98), put("clients", CLIENT, host=99)),
    (put("clients", CLIENT, host=98), lambda d: sitedoc.delete(d, "clients", CLIENT)),
    (lambda d: sitedoc.delete(d, "clients", CLIENT), put("clients", CLIENT, host=98)),
    (put("clients", "new", mac="02:00:00:00:00:a1"), put("clients", "new", mac="02:00:00:00:00:b1")),
])
def test_what_contradicts_is_named(ours, theirs):
    with pytest.raises(join.Contradiction, match="new|" + CLIENT):
        both(ours, theirs)


def test_removed_on_both_sides():
    gone = lambda d: sitedoc.delete(d, "clients", CLIENT)   # noqa: E731
    assert CLIENT not in keys(both(gone, gone), "clients")


def test_removed_here_and_another_changed_there():
    d = both(lambda d: sitedoc.delete(d, "clients", CLIENT), put("clients", OTHER, note="x"))
    assert CLIENT not in keys(d, "clients") and next(c for c in d["clients"] if c["name"] == OTHER)["note"] == "x"


def test_sections_by_field_and_what_is_in_them_apart():
    wlan = keys(DEMO, "wlans")[0]
    d = both(lambda d: d["wifi"].update(country="FR"), put("wlans", wlan, isolate=True))
    assert d["wifi"]["country"] == "FR" and next(w for w in d["wifi"]["wlans"] if w["id"] == wlan)["isolate"] is True
    d = both(lambda d: d["system"].update(timezone="Europe/Paris"), lambda d: d["system"].update(ntp=["a.example"]))
    assert d["system"]["timezone"] == "Europe/Paris" and d["system"]["ntp"] == ["a.example"]


def test_the_order_of_rules():
    last = lambda d: sitedoc.move(d, "rules", RULES[0], None)   # noqa: E731
    assert keys(both(last, put("clients", CLIENT, note="x")), "rules")[-1] == RULES[0]
    assert keys(both(put("clients", CLIENT, note="x"), last), "rules")[-1] == RULES[0]
    assert keys(both(last, last), "rules") == [*RULES[1:], RULES[0]]
    with pytest.raises(join.Contradiction):
        both(last, lambda d: sitedoc.move(d, "rules", RULES[-1], RULES[0]))


def test_nothing_else_moves():
    """Comments and layout of what nobody changed stay as they are."""
    a, b = _rt().load(TEXT), _rt().load(TEXT)
    join.onto(b, _rt().load(TEXT), a)
    assert dump_site(b) == dump_site(_rt().load(TEXT))


def test_passwords_by_name():
    base = {"a": "1", "b": "1", "c": "1"}
    assert join.secrets(base, base | {"a": "2"}, {"b": "3", "c": "1", "a": "1"}) == {"a": "2", "b": "3", "c": "1"}
    assert join.secrets(base, {"a": "1", "b": "1"}, copy.copy(base)) == {"a": "1", "b": "1"}
    with pytest.raises(join.Contradiction) as e:
        join.secrets(base, base | {"a": "ours-value"}, base | {"a": "theirs-value"})
    assert "'a'" in str(e.value) and "value" not in str(e.value)
