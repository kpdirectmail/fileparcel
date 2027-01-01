"""The home screen (DESIGN §8c): what it shows by default, what an administrator can choose for it, and that open
pages follow when it, or messages, are switched on or off."""

from __future__ import annotations

import json
import re

import pytest
from conftest import (MOBILE_DEVICES, ApiClient, api_storage_state, assert_no_overflow, assert_tap_targets, cookie_state, login,
                      png_bytes, shot)
from helpers_roles import roles_admin, unique  # noqa: F401 - roles_admin is a pytest fixture
from playwright.sync_api import Page, expect

KEYS = ["home.enabled", "home.title", "home.message", "home.sections", "home.functions", "messages.enabled"]


@pytest.fixture
def settings(roles_admin):  # noqa: F811
    """Changes settings as an administrator; the defaults come back afterwards."""
    def change(**values) -> None:
        roles_admin.call("PATCH", "/api/v1/admin/settings", {k.replace("__", "."): v for k, v in values.items()})

    yield change
    for key in KEYS:
        roles_admin.request("DELETE", f"/api/v1/admin/settings/{key}")


@pytest.fixture
def someone(server, roles_admin, new_page):  # noqa: F811
    """someone(name, role, profile, scheme) -> (api, page, user): an account with a browser of its own."""
    watches = []

    def make(name: str, role: str = "member", profile: str = "desktop", scheme: str = "light",
             expected: tuple | list = ()) -> tuple[ApiClient, Page, dict]:
        user, password = roles_admin.new_user("home", role, display_name=unique(name))
        api = server.client()
        api.login(user["username"], password)
        page, watch = new_page(profile, scheme, storage_state=cookie_state(server, api))
        watches.append((watch, expected))
        user["password"] = password
        return api, page, user

    yield make
    for w, expected in watches:
        w.errors[:] = [e for e in w.errors if not any(x in e for x in expected)]
        w.assert_clean()


def block(page: Page, name: str):
    return page.locator(f"[data-block={name}]")


def tiles(page: Page) -> list[str]:
    return page.locator(".home-tile").evaluate_all("els => els.map(e => e.dataset.fn)")


def blocks(page: Page) -> list[str]:
    return page.locator(".home-block").evaluate_all("els => els.map(e => e.dataset.block)")


def share(api: ApiClient, node: str, user: dict, role: str = "viewer") -> None:
    api.ok("POST", f"/api/v1/nodes/{node}/grants", {"subject_type": "user", "subject_id": user["id"], "role": role})


def test_default(server, someone, roles_admin, new_page, request):  # noqa: F811
    """Signing in leads to it: announcements, one's own notifications, and every function one may use."""
    ann_api, ann, ann_user = someone("Ann ")
    ben_api, _, ben_user = someone("Ben ")
    title = unique("Water off ")
    news = roles_admin.call("POST", "/api/v1/announcements", {"title": title, "body": "From ten to eleven.\nFill a <b>bucket</b>.", "important": True})
    folder = ben_api.ok("POST", f"/api/v1/nodes/{ben_api.root_id()}/folders", {"name": "Harbour <i>plans"})
    share(ben_api, folder["id"], ann_user)
    try:
        page, watch = new_page()
        login(page, server, ann_user["username"], ann_user["password"])
        page.wait_for_url(re.compile(r"/home$"))
        expect(page.get_by_role("heading", level=1)).to_have_text(f"Welcome, {ann_user['display_name']}")
        assert blocks(page) == ["announcements", "notifications", "functions"]
        # the important one is in the block, and not in a banner above it as well
        row = block(page, "announcements").locator(".home-news", has_text=title)
        expect(row).to_contain_text("Fill a <b>bucket</b>.")
        expect(row).to_contain_text("Important")
        expect(page.locator(".app-banners .alert", has_text=title)).to_be_hidden()
        # looking at the home screen does not count as having read it
        page.goto("/files")
        expect(page.locator(".app-banners .alert", has_text=title)).to_be_visible()
        page.locator(".brand").click()
        page.wait_for_url(re.compile(r"/home$"))

        notes = block(page, "notifications")
        expect(notes.locator(".home-row")).to_have_text([re.compile(re.escape(f"{ben_user['display_name']} shared “Harbour <i>plans” with you"))])
        shown = tiles(page)
        assert shown[:2] == ["upload", "files"] and shown[-1] == "settings", shown
        assert {"shared", "messages", "announcements", "links", "requests", "recent", "starred", "trash", "activity"} <= set(shown), shown
        assert "admin" not in shown
        expect(page.get_by_role("link", name="Customize")).to_have_count(0)
        expect(page.locator(".sidebar-nav [data-nav=home]")).to_have_attribute("aria-current", "page")
        shot(page, request, "member")

        # a message in the public chat arrives while the page is open
        conv = next(c for c in ben_api.ok("GET", "/api/v1/chat")["conversations"] if c["kind"] == "public")
        ben_api.ok("POST", f"/api/v1/chat/conversations/{conv['id']}/messages", {"client_id": "b" * 31 + "1", "text": "a word of it"})
        line = notes.locator(".home-row", has_text=f"new message in {conv['name']}")
        expect(line).to_be_visible()
        assert "a word of it" not in notes.inner_text()
        expect(page.locator("[data-fn=messages] .nav-badge")).to_be_visible()

        # clearing empties the list of events for good; what is unread stays until it is read
        notes.get_by_role("button", name="Clear all").click()
        expect(notes.get_by_text("shared")).to_have_count(0)
        expect(line).to_be_visible()
        page.reload()
        expect(line).to_be_visible()
        expect(notes.get_by_text("shared")).to_have_count(0)
        expect(notes.get_by_role("button", name="Clear all")).to_be_hidden()

        row.click()
        page.wait_for_url(re.compile(r"/announcements#"))
        expect(page.locator(".news-item", has_text=title)).to_be_visible()
        page.go_back()
        expect(block(page, "announcements").locator(".home-news", has_text=title)).not_to_contain_text("New")
        page.locator("[data-fn=files]").click()
        page.wait_for_url(re.compile(r"/files$"))
        page.keyboard.press("g")
        page.keyboard.press("h")
        page.wait_for_url(re.compile(r"/home$"))
        with page.expect_file_chooser():
            page.locator("[data-fn=upload]").click()
        watch.assert_clean()
    finally:
        roles_admin.call("DELETE", f"/api/v1/announcements/{news['id']}")


def test_many_notifications(someone):
    """Only the newest are shown at first; the focus goes on where the button was."""
    _, page, user = someone("Ann ")
    ben_api, _, _ = someone("Ben ")
    root = ben_api.root_id()
    for i in range(8):
        share(ben_api, ben_api.ok("POST", f"/api/v1/nodes/{root}/folders", {"name": f"Pier {i}"})["id"], user)
    page.goto("/home")
    notes = block(page, "notifications")
    expect(notes.locator(".home-row")).to_have_count(6)
    expect(notes.locator(".home-row").first).to_contain_text("Pier 7")
    notes.get_by_role("button", name="Show 2 more").click()
    expect(notes.locator(".home-row")).to_have_count(8)
    expect(notes.locator(".home-row", has_text="Pier 1")).to_be_focused()
    notes.get_by_role("button", name="Clear all").click()
    expect(notes).to_contain_text("Nothing new.")
    expect(notes).to_be_focused()


def test_visitors_and_sign_in(server, someone, roles_admin):  # noqa: F811
    """Files that came in through a file request, a guessed link password and a password set by an administrator."""
    api, page, user = someone("Ann ")
    root = api.root_id()
    link = api.ok("POST", "/api/v1/shares", {"node_id": root, "kind": "request", "title": "Party photos"})
    guarded = api.ok("POST", "/api/v1/shares", {"node_id": api.ok("POST", f"/api/v1/nodes/{root}/folders", {"name": "Quay"})["id"],
                                                "kind": "link", "password": "violet kettle 47"})
    page.goto("/home")
    notes = block(page, "notifications")
    expect(notes).to_contain_text("Nothing new.")
    visitor = server.client()
    path = "/s/" + guarded["url"].rsplit("/s/", 1)[1]
    for _ in range(2):
        assert visitor.request("POST", f"{path}/api/password", {"password": "wrong"}).status == 401
    # the page hears of it by itself
    expect(notes.locator(".home-row", has_text="Somebody entered a wrong password (2 times) for your link to “Quay”")).to_be_visible()
    assert link["url"]
    roles_admin.call("POST", f"/api/v1/admin/users/{user['id']}/password", {"password": user["password"], "must_change": False})
    api.login(user["username"], user["password"])
    page.context.clear_cookies()
    page.context.add_cookies(cookie_state(server, api)["cookies"])
    page.goto("/home")
    expect(notes.locator(".home-row", has_text="An administrator set a new password for your account")).to_be_visible()


def test_customize(server, someone, roles_admin, new_page, settings, request):  # noqa: F811
    """An administrator chooses title, text, blocks, their order and the functions; open pages follow."""
    api, page, user = someone("Ann ")
    api.upload_small(api.root_id(), "sunset.png", png_bytes())
    page.goto("/home")
    expect(block(page, "functions")).to_be_visible()

    admin, watch = new_page(storage_state=roles_admin.elevated_state())
    admin.goto("/home")
    admin.get_by_role("link", name="Customize").click()
    admin.wait_for_url(re.compile(r"/admin/settings/home$"))
    admin.get_by_label("Title", exact=True).fill("The harbour office")
    admin.get_by_label("Text under the title").fill("Ask Mel in room 4.\nPlans: https://example.org/plans.")
    sections = admin.get_by_role("group", name="Blocks")
    sections.get_by_label("Announcements", exact=True).uncheck()
    sections.get_by_label("Recent files", exact=True).check()
    sections.get_by_label("Storage", exact=True).check()
    up = sections.get_by_role("button", name="Move Functions up")
    up.focus()
    admin.keyboard.press("Enter")
    expect(up).to_be_focused()
    admin.keyboard.press("Enter")
    expect(up).to_be_disabled()
    expect(sections.get_by_role("button", name="Move Functions down")).to_be_focused()
    fns = admin.get_by_role("group", name="Functions")
    for name in ("Trash", "Activity", "Recent", "Starred"):
        fns.get_by_label(name, exact=True).uncheck()
    shot(admin, request, "settings")
    admin.locator("form", has=sections).get_by_role("button", name="Save changes").click()
    expect(admin.get_by_text("Settings saved")).to_be_visible()

    # no reload
    expect(page.get_by_role("heading", level=1)).to_have_text("The harbour office")
    expect(page.locator(".home-message")).to_have_text("Ask Mel in room 4.\nPlans: https://example.org/plans.")
    assert page.locator(".home-message a").get_attribute("href") == "https://example.org/plans"
    expect(block(page, "storage")).to_contain_text("used")
    assert blocks(page) == ["functions", "notifications", "recent", "storage"]
    assert not {"trash", "activity", "recent", "starred"} & set(tiles(page)), tiles(page)
    block(page, "recent").get_by_role("button", name="sunset.png").click()
    expect(page.get_by_role("dialog")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.get_by_role("dialog")).to_have_count(0)
    shot(page, request, "customized")

    # and back
    row = admin.locator("[data-key='home.sections']")
    row.get_by_role("button", name="Reset").click()
    dlg = admin.get_by_role("dialog")
    expect(dlg).to_contain_text("Announcements, Notifications, Functions")
    dlg.get_by_role("button", name="Reset").click()
    expect(block(page, "announcements")).to_be_visible()
    assert blocks(page) == ["announcements", "notifications", "functions"]
    watch.assert_clean()


def test_messages_switch(server, someone, roles_admin, new_page, settings, request):  # noqa: F811
    """Messages off: they leave everybody's navigation and home screen, and a page that shows them says so."""
    api, page, user = someone("Ann ")
    _, chat, _ = someone("Ben ")
    page.goto("/home")
    chat.goto("/messages")
    chat.locator(".chat-item", has_text="Everyone").click()
    expect(chat.get_by_role("textbox", name="Message", exact=True)).to_be_enabled()
    expect(page.locator("[data-fn=messages]")).to_be_visible()

    admin, watch = new_page(storage_state=roles_admin.elevated_state())
    admin.goto("/admin/settings/home")
    switch = admin.locator("[data-key='messages.enabled']").get_by_role("switch", name="Messages")
    admin.get_by_label("Title", exact=True).fill("Not saved yet")
    switch.uncheck()
    admin.locator("form", has=switch).get_by_role("button", name="Save changes").click()
    expect(admin.get_by_text("Settings saved")).to_be_visible()
    # the other form keeps what was typed into it
    expect(admin.get_by_label("Title", exact=True)).to_have_value("Not saved yet")
    for p in (page, chat, admin):
        expect(p.locator(".sidebar-nav [data-nav=messages]")).to_have_count(0)
        expect(p.locator(".sidebar-nav [data-nav=announcements]")).to_have_count(1)
    expect(page.locator("[data-fn=messages]")).to_have_count(0)
    expect(chat.get_by_text("Messages are switched off")).to_be_visible()
    expect(chat.locator(".chat-compose")).to_have_count(0)
    shot(chat, request, "off")
    page.keyboard.press("g")
    page.keyboard.press("m")
    page.wait_for_timeout(300)
    assert page.url.endswith("/home")
    assert api.request("GET", "/api/v1/chat").status == 403

    settings(messages__enabled=True)
    expect(page.locator("[data-fn=messages]")).to_be_visible()
    expect(chat.get_by_role("textbox", name="Message", exact=True)).to_be_enabled()
    expect(admin.locator(".sidebar-nav [data-nav=messages]")).to_have_count(1)
    watch.assert_clean()


def test_home_off(server, someone, settings):
    """Without a home screen everybody starts in their files, and an open one gives way."""
    _, page, _ = someone("Ann ")
    _, guest, _ = someone("Gus ", role="guest")
    page.goto("/")
    page.wait_for_url(re.compile(r"/home$"))
    guest.goto("/")
    guest.wait_for_url(re.compile(r"/home$"))
    expect(block(guest, "functions")).to_be_visible()
    assert not {"upload", "files", "trash", "admin"} & set(tiles(guest)), tiles(guest)
    settings(home__enabled=False)
    page.wait_for_url(re.compile(r"/files$"))
    guest.wait_for_url(re.compile(r"/shared$"))
    expect(page.locator(".sidebar-nav [data-nav=home]")).to_have_count(0)
    expect(page.locator(".brand")).to_have_attribute("href", "/files")
    expect(guest.locator(".brand")).to_have_attribute("href", "/shared")
    page.wait_for_load_state("networkidle")  # Firefox logs the scripts that leaving the page breaks off
    page.goto("/home")
    page.wait_for_url(re.compile(r"/files$"))
    guest.goto("/")
    guest.wait_for_url(re.compile(r"/shared$"))
    settings(home__enabled=True)
    expect(page.locator(".sidebar-nav [data-nav=home]")).to_have_count(1)


def test_first_sign_in(server, someone, roles_admin, new_page):  # noqa: F811
    """A password that has to be changed comes first, then the home screen."""
    _, _, user = someone("Ann ")
    roles_admin.call("POST", f"/api/v1/admin/users/{user['id']}/password", {"password": user["password"], "must_change": True})
    page, _ = new_page(storage_state=api_storage_state(server, user["username"], user["password"]))
    page.goto("/")
    page.wait_for_url(re.compile(r"/settings/security\?must_change=1$"))
    form = page.locator("form", has=page.locator("input[name=new_password]"))
    form.locator("input[name=current_password]").fill(user["password"])
    for name in ("new_password", "confirm"):
        form.locator(f"input[name={name}]").fill("copper lantern 58 meadow")
    form.get_by_role("button", name=re.compile("change password", re.I)).click()
    expect(page.get_by_text("Please choose a new password")).to_have_count(0)
    page.locator(".brand").click()
    page.wait_for_url(re.compile(r"/home$"))
    expect(block(page, "functions")).to_be_visible()


def test_admin_home(roles_admin, new_page, request):  # noqa: F811
    """The administrator gets the Admin tile and what the dashboard warns about."""
    admin, watch = new_page(storage_state=roles_admin.fresh_state())
    admin.route("**/api/v1/admin/dashboard", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps(
        {"warnings": ["No backup has been made yet"]})))
    admin.goto("/home")
    row = block(admin, "notifications").locator(".home-row", has_text="No backup has been made yet")
    expect(row).to_have_attribute("href", "/admin/backups")
    assert tiles(admin)[-1] == "admin"
    shot(admin, request, "admin")
    admin.locator("[data-fn=admin]").click()
    admin.wait_for_url(re.compile(r"/admin$"))
    watch.assert_clean()


def test_load_error(someone):
    """A server that does not answer: said so, with a way to try again."""
    _, page, _ = someone("Ann ", expected=["503"])
    page.route("**/api/v1/home", lambda r: r.fulfill(status=503, content_type="application/json", body=json.dumps(
        {"error": {"code": "unavailable", "message": "back in a moment"}})))
    page.goto("/home")
    expect(page.get_by_text("The home screen could not be loaded")).to_be_visible()
    page.unroute("**/api/v1/home")
    page.get_by_role("button", name="Retry").click()
    expect(block(page, "functions")).to_be_visible()
    expect(page.get_by_text("The home screen could not be loaded")).to_have_count(0)


def test_part_error(someone, settings):
    """One block that cannot be loaded says so, and the others are there."""
    _, page, _ = someone("Ann ", expected=["503"])
    settings(home__sections=["functions", "recent", "storage"])
    page.route(re.compile(r"/api/v1/(me/usage|recent)"), lambda r: r.fulfill(status=503, content_type="application/json", body=json.dumps(
        {"error": {"code": "unavailable", "message": "back in a moment"}})))
    page.goto("/home")
    for name in ("recent", "storage"):
        expect(block(page, name)).to_contain_text("This could not be loaded.")
    expect(block(page, "functions").locator(".home-tile").first).to_be_visible()


@pytest.mark.parametrize("device", MOBILE_DEVICES)
@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_phone(server, someone, roles_admin, settings, request, device, scheme):  # noqa: F811
    """Two tiles in a row, a tab of its own, everything large enough to hit."""
    api, page, user = someone("Ann ", profile=device, scheme=scheme)
    ben_api, _, _ = someone("Ben with a rather long name that has to break ")
    folder = ben_api.ok("POST", f"/api/v1/nodes/{ben_api.root_id()}/folders", {"name": "Averylongfoldernamewithoutanyspaces" * 3})
    share(ben_api, folder["id"], user)
    settings(home__sections=["announcements", "notifications", "functions", "recent", "starred", "storage"])
    page.goto("/home")
    expect(block(page, "notifications").locator(".home-row")).to_have_count(1)
    expect(block(page, "storage")).to_contain_text("used")
    tab = page.locator(".app-tabbar [data-nav=home]")
    expect(tab).to_have_attribute("aria-current", "page")
    expect(page.get_by_role("button", name="Back", exact=True)).to_be_hidden()
    expect(page.locator(".topbar-title-text")).to_have_css("opacity", "0")  # the heading is in view
    shot(page, request, "home")
    assert_no_overflow(page)
    assert_tap_targets(page)
    page.set_viewport_size({"width": 320, "height": 640})
    assert_no_overflow(page)


def test_two_devices(server, someone, new_page):
    """What one device clears, or chooses for the looks, a page that was open on another one does not undo."""
    api, first, user = someone("Ida ")
    second, watch = new_page(storage_state=cookie_state(server, api))
    api.ok("POST", "/api/v1/me/tokens", {"name": "Laptop", "scopes": ["files:read"]})
    first.goto("/home")
    expect(block(first, "notifications")).to_contain_text("Laptop")
    then = api.ok("GET", "/api/v1/home")
    second.route("**/api/v1/home", lambda route: route.fulfill(json=then))  # it does not read them again
    second.goto("/home")
    expect(block(second, "notifications")).to_contain_text("Laptop")
    api.ok("POST", "/api/v1/me/tokens", {"name": "Phone", "scopes": ["files:read"]})
    first.reload()
    expect(block(first, "notifications")).to_contain_text("Phone")
    first.get_by_role("button", name="Clear all").click()
    expect(block(first, "notifications")).to_contain_text("Nothing new.")
    # the other one knows only of the older one: clearing that does not bring back the newer one
    expect(block(second, "notifications")).not_to_contain_text("Phone")
    second.unroute("**/api/v1/home")
    second.get_by_role("button", name="Clear all").click()
    expect(block(second, "notifications")).to_contain_text("Nothing new.")
    first.reload()
    expect(block(first, "notifications")).to_contain_text("Nothing new.")
    # the looks chosen there, without having heard of the density chosen here
    api.ok("PATCH", "/api/v1/me/profile", {"prefs": {"density": "compact"}})
    with second.expect_response(lambda r: r.url.endswith("/me/profile")) as saved:
        second.evaluate("import(document.querySelector('script[type=module][src*=\"/js/\"]').src.replace(/\\/js\\/.*/, '/js/nav.js')).then((m) => m.setTheme('dark'))")
    assert saved.value.ok
    prefs = api.ok("GET", "/api/v1/me")["prefs"]
    assert prefs["density"] == "compact" and prefs["theme"] == "dark" and prefs["home_cleared_at"], prefs
    watch.assert_clean()
