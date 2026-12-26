"""No list of choices is the end of it: what it does not offer can be typed."""

from test_next import browser, phone  # noqa: F401

READ = """async ([l]) => {
  const { typedTime } = await import(new URL("limits.js", document.baseURI));
  return l.map((v) => { try { return typedTime(1, 525600)[1](v); } catch (e) { return e.message; } });
}"""


def test_a_time_is_read_as_people_write_it(phone):      # noqa: F811
    phone.open("#/map")
    good = {"90": 90, "1:30": 90, "2 h": 120, "2,5 Std": 150, "3 days": 4320, "3 Tage": 4320, "45min": 45}
    assert phone.page.evaluate(READ, [list(good)]) == list(good.values())
    for said in phone.page.evaluate(READ, [["", "soon", "0", "-5", "99999 days", "1:75"]]):
        assert str(said).startswith("A time like"), said


def test_a_lease_time_that_is_not_offered(phone):      # noqa: F811
    phone.open("#/networks/visitors?addresses")
    group = phone.page.get_by_role("group", name="Lease time")
    group.get_by_role("button", name="Another…").tap()
    box = phone.page.get_by_label("Lease time, another")
    box.fill("a while")
    box.press("Enter")
    phone.wait(300)
    assert "like 45m" in phone.page.locator(".err").first.inner_text()
    box.fill("45m")
    box.press("Enter")
    phone.wait(900)
    assert group.locator("[aria-pressed=true]").inner_text().strip() == "45m"
    assert next(n for n in phone.api()["networks"] if n["name"] == "visitors")["dhcp"]["leasetime"] == "45m"
