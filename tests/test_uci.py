from lcc.uci import to_uci, ubus_uci_to_sections


def test_format_matches_uci_commit():
    out = to_uci([
        {"type": "interface", "name": "lan", "options": {
            "proto": "static", "ipaddr": ["10.0.0.1/24"], "auto": True, "skip": None}},
        {"type": "rule", "options": {"name": "it's"}},
    ])
    assert out == (
        "\nconfig interface 'lan'\n\toption proto 'static'\n\tlist ipaddr '10.0.0.1/24'\n"
        "\toption auto '1'\n\nconfig rule\n\toption name 'it'\\''s'\n\n")


def test_ubus_sections_keep_order_and_anonymity():
    secs = ubus_uci_to_sections({
        "b": {".type": "led", ".name": "b", ".index": 2, "x": "1"},
        "cfg01": {".type": "button", ".name": "cfg01", ".anonymous": True, ".index": 1},
        "s": {".type": "system", ".name": "s", ".index": 0},
    }, drop_types=["system"])
    assert [(s["type"], s["name"]) for s in secs] == [("button", None), ("led", "b")]
