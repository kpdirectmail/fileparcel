"""Findings of the review of v13 that only show in a browser."""

from __future__ import annotations

import json
import re

import pytest
from conftest import ApiClient, cookie_state, png_bytes
from playwright.sync_api import Page, expect
from test_qa_webui import app_module_eval


@pytest.fixture
def someone(server, fresh_user, new_page):
    """someone(profile) -> (api, page, watch): a member with a signed-in browser."""
    def make(profile: str = "desktop") -> tuple[ApiClient, Page, object]:
        user, password = fresh_user("rev")
        api = server.client()
        api.login(user, password)
        api.credentials = (user, password)
        page, watch = new_page(profile, storage_state=cookie_state(server, api))
        return api, page, watch

    return make


def test_double_tap_zooms_once(someone):
    """The viewer answered a double tap itself and again with the browser's dblclick, which took the zoom back."""
    api, page, watch = someone("Pixel 7")
    api.upload_small(api.root_id(), "photo.png", png_bytes(640, 480))
    page.goto("/files")
    page.get_by_text("photo.png", exact=True).first.tap()
    img = page.locator(".pv-stage img").first
    expect(img).to_be_visible()
    page.wait_for_timeout(400)  # the tap that opened it is no part of the double tap
    box = img.bounding_box()
    x, y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2

    def double_tap() -> float:
        page.touchscreen.tap(x, y)
        page.wait_for_timeout(80)
        page.touchscreen.tap(x, y)
        page.wait_for_timeout(600)
        return img.bounding_box()["width"] / box["width"]

    assert double_tap() > 1.5, "the double tap did not zoom in"
    assert double_tap() < 1.1, "the second double tap did not zoom out"
    watch.assert_clean()


def test_a_session_ended_elsewhere_leaves_the_page(server, someone):
    """A browser signed out from another device kept its live stream, and its page, for up to half an hour."""
    api, page, watch = someone()
    with page.expect_response(re.compile(r"/api/v1/events$")):
        page.goto("/files")
    other = server.client()
    other.login(*api.credentials)
    mine = next(s["id"] for s in api.ok("GET", "/api/v1/me/sessions")["items"] if s["current"])
    other.ok("DELETE", f"/api/v1/me/sessions/{mine}")
    page.wait_for_url(re.compile(r"/login\?next=%2Ffiles"), timeout=40_000)
    watch.errors = [e for e in watch.errors if "401" not in e]  # the refusals themselves
    watch.assert_clean()


def test_home_shows_changes_to_the_sign_in(server, someone):
    """Somebody at a signed-in browser could turn off the second step or change the password, and nothing told the owner."""
    api, page, watch = someone()
    user, password = api.credentials
    assert api.elevate(password)
    secret = api.ok("POST", "/api/v1/me/totp/begin")["secret"]
    api.ok("POST", "/api/v1/me/totp/confirm", {"code": server.clock.code(secret)})
    api.refresh_csrf()
    api.ok("POST", "/api/v1/me/recovery-codes")
    api.ok("DELETE", "/api/v1/me/totp")
    api.credentials = (user, password + "-new")
    api.ok("POST", "/api/v1/me/password", {"current_password": password, "new_password": password + "-new"})
    page.context.clear_cookies()
    page.context.add_cookies(cookie_state(server, api)["cookies"])
    page.goto("/home")
    notes = page.locator("[data-block=notifications] .home-row")
    for text in ("An authenticator app was set up for your account", "New recovery codes were made for your account",
                 "The authenticator app was turned off for your account", "The password of your account was changed"):
        expect(notes.filter(has_text=text)).to_have_count(1)
    watch.assert_clean()


def test_requests_of_an_unused_page_say_so(someone):
    """What a page asks for by itself must not keep the session alive (auth.session_idle_min)."""
    _, page, watch = someone()
    page.clock.install()
    page.goto("/files")
    page.wait_for_load_state("networkidle")

    def idle_header() -> str | None:
        with page.expect_request(re.compile(r"/api/v1/me$")) as info:
            app_module_eval(page, "core/api.js", "await m.api.get('/me');")
        return info.value.headers.get("x-fp-idle")

    assert idle_header() is None
    page.clock.run_for(61_000)
    assert idle_header() == "1"
    page.keyboard.press("Shift")
    assert idle_header() is None
    watch.assert_clean()


def test_public_upload_waits_for_the_rate_limit(someone, new_page, tmp_path):
    """A visitor's file failed after six refusals, although the server had said when to go on."""
    api, _, _ = someone()
    share = api.ok("POST", "/api/v1/shares", {"kind": "request", "node_id": api.root_id(), "title": "Photos"})
    page, watch = new_page()
    refused = []

    def limit(route) -> None:
        if len(refused) < 7:
            refused.append(1)
            route.fulfill(status=429, headers={"Retry-After": "1", "Content-Type": "application/json"},
                          body=json.dumps({"error": {"code": "rate_limited", "message": "too many requests"}}))
        else:
            route.continue_()

    page.route(re.compile(r"/api/upload-batches/[^/]+/small"), limit)
    page.goto(re.sub(r"^https://[^/]+", "", share["url"]))
    (tmp_path / "note.txt").write_text("hello")
    page.locator("input[type=file]").first.set_input_files(str(tmp_path / "note.txt"))
    page.get_by_role("button", name=re.compile(r"^(Upload|Send)")).first.click()
    expect(page.get_by_text(re.compile(r"^(Thank you|All done|Upload complete|1 file)", re.I)).first).to_be_visible(timeout=40_000)
    assert len(refused) == 7
    assert [n["name"] for n in api.ok("GET", f"/api/v1/nodes/{api.root_id()}/children")["items"]] == ["note.txt"]
    watch.errors = [e for e in watch.errors if "429" not in e]
    watch.assert_clean()
