"""The page for somebody who does not see it, or has no mouse."""

from test_next import PAGES, browser, phone  # noqa: F401

NAMELESS = """() => [...document.querySelectorAll("a[href], button, input, select, textarea, [role=switch], [role=img], svg[role=group]")]
  .filter((e) => e.checkVisibility() && !e.closest("[aria-hidden=true]"))
  .filter((e) => !(e.getAttribute("aria-label") || e.textContent.trim() || (e.labels && [...e.labels].some((l) => l.textContent.trim()))))
  .map((e) => e.outerHTML.slice(0, 160))"""
HERE = "document.activeElement.textContent.trim()"


def test_everything_has_a_name(phone):
    nameless = {}
    phone.open("#/map")
    for where in PAGES + ["#/networks/lan", "#/devices/nas", "#/hardware/gw", "#/devices?add-device"]:
        phone.page.evaluate("h => location.hash = h", where)
        phone.wait(250)
        if got := phone.page.evaluate(NAMELESS):
            nameless[where] = got
        lines = phone.page.locator("button.ln-h")
        for i in range(lines.count()):
            lines.nth(i).tap()
            phone.wait(100)
            if got := phone.page.evaluate(NAMELESS):
                nameless[f"{where} {i}"] = got
            phone.page.go_back()
            phone.page.locator(".pane").wait_for(state="detached")
    assert not nameless


def test_the_focus_goes_along(phone):
    page = phone.page
    phone.open("#/map")
    assert page.title() == "Overview, demo, LibreControlCenter"
    page.locator("nav.tabs").get_by_text("Wi-Fi").focus()
    page.keyboard.press("Enter")
    phone.wait(300)
    assert page.evaluate(HERE) == "Wi-Fi" and page.evaluate("document.activeElement.tagName") == "H1"
    assert page.title().startswith("Wi-Fi, ")
    row = page.locator("button.ln-h").nth(1)
    name = row.locator("b").inner_text()
    row.focus()
    page.keyboard.press("Enter")
    phone.wait(300)
    assert page.evaluate("document.activeElement.tagName") == "H2" and page.evaluate(HERE) == name
    page.go_back()
    phone.wait(300)
    assert page.evaluate("document.activeElement.className") == "ln-h" and page.evaluate(HERE).startswith(name)


def test_what_happens_is_said(phone):
    """A place that is always there gets the words: one that appears with them is often not read out."""
    page = phone.page
    phone.open("#/settings?look")
    region = page.locator(".told[role=status]")
    assert region.count() == 1 and not region.inner_text()
    phone.open("#/internet?internet:more")
    phone.page.evaluate("h => location.hash = h", "#/internet?internet")
    phone.wait(300)
    page.get_by_text("Port, IPv6 and NAT").first.tap()
    phone.wait(200)
    field = page.get_by_label("MTU", exact=True).first
    field.fill("5")
    field.blur()
    phone.wait(300)
    assert field.get_attribute("aria-invalid") == "true"
    assert "576" in page.get_by_role("alert").first.inner_text()
