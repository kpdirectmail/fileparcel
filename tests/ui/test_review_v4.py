"""Fixes of the v4 review of the web interface (DESIGN §8.1, §13).

  · a large upload gave up about 8 seconds after the connection was lost; it waits now and continues by itself
  · resuming with a changed file of the same size stored a mix of both versions
  · one network error while resuming threw the saved record away
  · a second tab offered to discard an upload that was running in the first
  · holding Delete trashed one file after another; a range started at a row number, not at an item
  · "Show in folder" stayed at the top of a long folder, and loading took the scroll position and the focus
  · bulk actions on more than 1,000 items, and stars on some hundred, failed
  · a move with "Skip" said the file was moved
  · saving or resetting one thing on a form threw away what was typed into another
  · the list of users mixed two filters; "null" was printed on My links
"""

from __future__ import annotations

import os
import re
import secrets
import time

import pytest
from conftest import SEL, cookie_state, pick_files, start_upload
from playwright.sync_api import expect
from test_upload_fixes import children, goto_files, toasts, upload_button

PART = 8 * 1024 * 1024


@pytest.fixture(scope="module")
def admin_api(server):
    api = server.client()
    api.login(server.admin, server.admin_password, server.admin_totp, server.clock)
    return api


@pytest.fixture
def member(server, admin_api):
    """A throw-away member with an empty space: (api, storage state)."""
    name = "rev" + secrets.token_hex(4)
    pw = "Ui-" + secrets.token_hex(12)
    uid = admin_api.ok("POST", "/api/v1/admin/users", {"username": name, "password": pw, "role": "member",
                                                       "display_name": name.title()})["user"]["id"]
    api = server.client()
    api.login(name, pw)
    yield api, cookie_state(server, api)
    if admin_api.elevate(server.admin_password):
        admin_api.request("DELETE", f"/api/v1/admin/users/{uid}")


def add_folders(api, parent: str, names: list[str]) -> None:
    """Creates empty folders in one batch (1,000 entries a request)."""
    entries = [{"client_ref": f"d{i}", "rel_path": n, "size": 0, "kind": "dir"} for i, n in enumerate(names)]
    b = api.ok("POST", "/api/v1/upload-batches", {"folder_id": parent, "mode": "files", "conflict": "rename", "files": entries[:1000]})
    for i in range(1000, len(entries), 1000):
        api.ok("POST", f"/api/v1/upload-batches/{b['id']}/files", entries[i:i + 1000])
    api.ok("POST", f"/api/v1/upload-batches/{b['id']}/complete")


_cdp: dict = {}


def throttle(page, up: int, offline: bool = False) -> None:
    """Limits the upload speed of a page (bytes per second; -1: no limit), or takes its connection away."""
    if page not in _cdp:
        _cdp[page] = page.context.new_cdp_session(page)
        _cdp[page].send("Network.enable")
    _cdp[page].send("Network.emulateNetworkConditions", {"offline": offline, "latency": 0, "downloadThroughput": -1, "uploadThroughput": up})


def names_selected(page) -> list[str]:
    return page.locator(".fv-row[aria-selected=true] .fv-name-label").all_inner_texts()


def row(page, name: str):
    return page.locator(".fv-name-label", has_text=name).first


def content(api, node_id: str) -> bytes:
    r = api.request("GET", f"/api/v1/nodes/{node_id}/content")
    assert r.status == 200, r.status
    return r.body


def start_slow_upload(page, path) -> None:
    """Uploads path (more than the 4 parts sent at a time) until its first part has arrived, then slows down."""
    throttle(page, 6_000_000)
    with page.expect_response(lambda r: "/parts/" in r.url and r.status == 204, timeout=30000):
        pick_files(page, upload_button(page), [path])
        start_upload(page)
    throttle(page, 400_000)


def resume_with(page, path) -> None:
    throttle(page, -1)
    pick_files(page, lambda: page.get_by_role("button", name="Select files", exact=True).first.click(), [path])


# ---------------------------------------------------------------- uploads
def test_upload_outlives_a_lost_connection(new_page, member, tmp_path):
    """12 seconds without a connection: longer than six tries of four parts took before, which failed the file."""
    api, state = member
    page, _ = new_page(storage_state=state)
    goto_files(page)
    data = os.urandom(7 * PART)
    big = tmp_path / "video.bin"
    big.write_bytes(data)
    start_slow_upload(page, big)
    throttle(page, -1, offline=True)
    expect(page.get_by_text(re.compile("No connection")).first).to_be_visible(timeout=10000)
    page.wait_for_timeout(12000)
    expect(page.get_by_text(re.compile(r"need(s)? attention"))).to_have_count(0)
    throttle(page, -1)
    expect(toasts(page, re.compile("Uploaded “video.bin”"))).to_be_visible(timeout=40000)
    node = children(api, api.root_id())["video.bin"]
    assert content(api, node["id"]) == data


def test_upload_waits_behind_a_proxy(new_page, member, tmp_path):
    """While the server restarts, a proxy (Tailscale Serve, nginx) answers 502 for it: that is no failure of a file."""
    api, state = member
    page, _ = new_page(storage_state=state)
    goto_files(page)
    down = {"until": time.monotonic() + 9, "sent": 0}

    def gate(route):
        if time.monotonic() < down["until"]:
            down["sent"] += "/healthz" not in route.request.url
            route.fulfill(status=502, content_type="text/html", body="Bad Gateway")
        else:
            route.continue_()

    page.route(re.compile(r"/healthz|/small\?|/upload-batches/[^/]+/complete"), gate)
    for i in range(3):
        (tmp_path / f"s{i}.txt").write_text(f"file {i}")
    pick_files(page, upload_button(page), [tmp_path / f"s{i}.txt" for i in range(3)])
    start_upload(page)
    expect(toasts(page, re.compile("Uploaded 3 files"))).to_be_visible(timeout=40000)
    assert down["sent"] <= 4, f"{down['sent']} sends while nothing answered"
    assert set(children(api, api.root_id())) == {"s0.txt", "s1.txt", "s2.txt"}


def test_resume_refuses_a_changed_file(new_page, member, tmp_path):
    """Same path and size, other content: the finished parts of the old version must not be joined with the new one."""
    api, state = member
    page, _ = new_page(storage_state=state)
    page.on("dialog", lambda d: d.accept())
    goto_files(page)
    disk = tmp_path / "disk.img"
    disk.write_bytes(b"A" * (7 * PART))
    start_slow_upload(page, disk)
    page.wait_for_timeout(1700)  # the saved record is written 1.5 s after a change
    page.reload()
    expect(page.get_by_text("Interrupted upload")).to_be_visible()
    disk.write_bytes(b"B" * (7 * PART))
    os.utime(disk, (time.time() + 100, time.time() + 100))
    resume_with(page, disk)
    expect(page.get_by_text("This file has changed since the upload started")).to_be_visible(timeout=30000)
    assert "disk.img" not in children(api, api.root_id())


def test_resume_after_a_copy_with_another_date(new_page, member, tmp_path):
    """The same content with another date (a copied file) resumes: every part is sent again and accepted."""
    api, state = member
    page, _ = new_page(storage_state=state)
    page.on("dialog", lambda d: d.accept())
    goto_files(page)
    data = os.urandom(6 * PART + 5)
    f = tmp_path / "copy.bin"
    f.write_bytes(data)
    start_slow_upload(page, f)
    page.wait_for_timeout(1700)
    page.reload()
    os.utime(f, (time.time() + 100, time.time() + 100))
    resume_with(page, f)
    expect(toasts(page, re.compile("Uploaded “copy.bin”"))).to_be_visible(timeout=30000)
    assert content(api, children(api, api.root_id())["copy.bin"]["id"]) == data


def test_resume_survives_an_error(new_page, member, tmp_path):
    """A refusal that says nothing about the upload itself, while it is resumed: it can be tried again."""
    api, state = member
    page, _ = new_page(storage_state=state)
    page.on("dialog", lambda d: d.accept())
    goto_files(page)
    data = os.urandom(7 * PART)
    f = tmp_path / "keep.bin"
    f.write_bytes(data)
    start_slow_upload(page, f)
    page.wait_for_timeout(1700)
    page.reload()
    one = re.compile(r"/api/v1/upload-batches/upb_[^/]+$")
    page.route(one, lambda r: r.fulfill(status=403, content_type="application/json", body='{"error":{"code":"forbidden","message":"not now"}}'))
    resume_with(page, f)
    retry = page.get_by_role("button", name="Retry this upload")
    expect(retry).to_be_visible(timeout=15000)
    assert "keep.bin" in (page.evaluate("localStorage.getItem('fp:uploads')") or ""), "the saved record is gone"
    page.unroute(one)
    retry.click()
    expect(toasts(page, re.compile("Uploaded “keep.bin”"))).to_be_visible(timeout=30000)
    assert content(api, children(api, api.root_id())["keep.bin"]["id"]) == data


def test_other_tab_leaves_a_running_upload_alone(new_page, member, tmp_path):
    api, state = member
    page, _ = new_page(storage_state=state)
    page.on("dialog", lambda d: d.accept())
    goto_files(page)
    f = tmp_path / "busy.bin"
    f.write_bytes(os.urandom(8 * PART))
    start_slow_upload(page, f)
    page.wait_for_timeout(1700)
    assert "busy.bin" in (page.evaluate("localStorage.getItem('fp:uploads')") or "")
    tab2 = page.context.new_page()
    goto_files(tab2)
    tab2.wait_for_timeout(1000)
    expect(tab2.get_by_text("Interrupted upload")).to_have_count(0)
    tab2.close()
    page.reload()  # now it is interrupted: this tab offers it
    expect(page.get_by_text("Interrupted upload")).to_be_visible()
    page.get_by_role("button", name="Discard", exact=True).click()
    expect(page.get_by_text("Interrupted upload")).to_have_count(0)


# ---------------------------------------------------------------- file list
def test_held_delete_and_ranges(new_page, member):
    api, state = member
    root = api.root_id()
    add_folders(api, root, [f"m{i:03d}" for i in range(20)])
    page, watch = new_page(storage_state=state)
    page.goto("/files")
    row(page, "m005").click()
    page.keyboard.down("Delete")
    for _ in range(6):
        page.wait_for_timeout(100)
        page.keyboard.down("Delete")  # a repeat of the held key
    page.keyboard.up("Delete")
    page.wait_for_timeout(800)
    left = children(api, root)
    assert len(left) == 19 and "m005" not in left, sorted(left)

    # a range starts at the item clicked first, also when others were added above it
    row(page, "m007").click()
    add_folders(api, root, ["a001", "a002", "a003"])
    expect(row(page, "a003")).to_be_visible(timeout=10000)
    page.wait_for_timeout(300)
    row(page, "m009").click(modifiers=["Shift"])
    assert names_selected(page) == ["m007", "m008", "m009"]
    watch.assert_clean()


def test_show_in_folder_scrolls_to_the_item(new_page, member):
    api, state = member
    root = api.root_id()
    add_folders(api, root, [f"n{i:03d}" for i in range(120)])
    api.upload_small(root, "needle.txt", b"hello")
    page, watch = new_page(storage_state=state)
    page.goto("/recent")
    row(page, "needle.txt").click(button="right")
    page.get_by_role("menuitem", name="Show in folder").click()
    page.wait_for_url("**/files/**")
    page.wait_for_timeout(1500)
    expect(row(page, "needle.txt")).to_be_in_viewport()
    assert names_selected(page) == ["needle.txt"]
    watch.assert_clean()


def test_more_than_a_thousand_items(new_page, member):
    api, state = member
    root = api.root_id()
    add_folders(api, root, [f"b{i:04d}" for i in range(1200)])
    page, _ = new_page(storage_state=state)
    page.goto("/files")
    row(page, "b0000").click()
    page.wait_for_timeout(2500)  # the whole folder is there
    page.keyboard.press("ControlOrMeta+a")
    expect(page.get_by_text("1,200 selected").first).to_be_visible()
    page.keyboard.press("Delete")
    expect(toasts(page, "Moved 1,200 items to the trash")).to_be_visible(timeout=30000)
    assert not children(api, root)
    page.locator("[aria-label='Notifications']").get_by_role("button", name="Undo").click()
    expect(toasts(page, "Restored")).to_be_visible(timeout=30000)
    assert api.ok("GET", f"/api/v1/nodes/{root}/children?limit=500").get("next_cursor")


def test_star_many_and_skip_on_move(new_page, member):
    api, state = member
    root = api.root_id()
    add_folders(api, root, ["Dest"] + [f"c{i:03d}" for i in range(60)])
    dest = children(api, root)["Dest"]["id"]
    api.upload_small(dest, "same.txt", b"old")
    same = api.upload_small(root, "same.txt", b"new")
    page, _ = new_page(storage_state=state)
    page.goto("/files")
    row(page, "c000").wait_for()
    limited = {"n": 0}

    def limit(route):
        limited["n"] += 1
        if limited["n"] % 9 == 0:
            route.fulfill(status=429, headers={"Retry-After": "1"}, content_type="application/json",
                          body='{"error":{"code":"rate_limited","message":"too many requests, slow down"}}')
        else:
            route.continue_()

    page.route(re.compile(r"/star$"), limit)
    row(page, "c000").click()
    page.keyboard.press("ControlOrMeta+a")
    row(page, "c001").click(button="right")
    page.get_by_role("menuitem", name=re.compile("star", re.I)).first.click()
    expect(toasts(page, re.compile("Starred 62 items"))).to_be_visible(timeout=40000)
    assert limited["n"] > 62

    page.keyboard.press("Escape")
    page.goto(f"/files/{root}?select={same}")
    row(page, "same.txt").click(button="right")
    page.get_by_role("menuitem", name="Move to…", exact=True).click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_text("Dest").first.click()
    dialog.get_by_role("button", name=re.compile("^Move here")).click()
    page.get_by_role("dialog").get_by_role("button", name="Skip", exact=True).click()
    expect(toasts(page, "“same.txt” already exists in “Dest”, so it was skipped.")).to_be_visible(timeout=10000)
    assert "same.txt" in children(api, root)


# ---------------------------------------------------------------- forms and lists
def test_no_null_on_my_links(new_page, member):
    _, state = member
    page, watch = new_page(storage_state=state)
    for path in ("/links", "/requests"):
        page.goto(path)
        page.locator(SEL["page_title"]).first.wait_for()
        page.wait_for_timeout(400)
        text = page.locator("#fp-main, main").first.inner_text()
        assert not re.search(r"^null$", text, re.M), text[:200]
    watch.assert_clean()


def test_reset_keeps_what_was_typed(new_page, server, admin_api, admin_state):
    admin_api.ok("PATCH", "/api/v1/admin/settings", {"ui.login_message": "hello"})
    page, watch = new_page(storage_state=admin_state)
    page.goto("/admin/settings/general")
    name = page.locator('.setting-row[data-key="ui.instance_name"] input')
    name.fill("My typed name")
    message = page.locator('.setting-row[data-key="ui.login_message"]')
    message.get_by_role("button", name="Reset").click()
    page.get_by_role("dialog").get_by_role("button", name="Reset").click()
    expect(toasts(page, "Setting reset")).to_be_visible()
    expect(message.locator("textarea")).to_have_value("")
    expect(name).to_have_value("My typed name")

    page.goto("/admin/settings/storage")
    number = page.locator(".setting-row input[type=number]").first
    number.fill("")
    page.get_by_role("button", name="Save changes").click()
    expect(page.get_by_text("Enter a whole number.")).to_be_visible()
    watch.assert_clean()


def test_user_page_and_list(new_page, server, admin_api, admin_state):
    """Saving the profile card keeps the other card; a late "Load more" does not end up in a filtered list."""
    made = []
    prefix = "lst" + secrets.token_hex(3)
    for i in range(105):
        made.append(admin_api.ok("POST", "/api/v1/admin/users", {
            "username": f"{prefix}{i:03d}", "password": "Ui-" + secrets.token_hex(12), "role": "member"})["user"]["id"])
    page, watch = new_page(storage_state=admin_state)
    try:
        page.goto(f"/admin/users/{made[0]}")
        must = page.get_by_label("Require a new password at next sign-in")
        must.wait_for(state="attached")
        before = must.is_checked()
        must.evaluate("e => e.click()")
        page.get_by_label("Display name").fill("Typed Name")
        page.get_by_role("button", name="Save", exact=True).click()
        expect(toasts(page, "Profile saved")).to_be_visible()
        expect(page.locator(SEL["page_title"]).first).to_contain_text("Typed Name")
        assert must.is_checked() is not before, "the unsaved switch went back"

        page.goto("/admin/users")
        page.locator("tbody tr[data-key]").first.wait_for()
        page.evaluate("""() => { const f = window.fetch; window.fetch = async (u, o) => { const r = await f(u, o);
          if (String((u && u.url) || u).includes('cursor=')) await new Promise((z) => setTimeout(z, 1500)); return r; }; }""")
        page.get_by_role("button", name="Load more").click()
        page.locator(".admin-toolbar input").first.fill(f"{prefix}007")
        page.wait_for_timeout(3000)
        expect(page.locator("tbody tr[data-key]")).to_have_count(1)
        watch.assert_clean()
    finally:
        if admin_api.elevate(server.admin_password):
            for uid in made:
                admin_api.request("DELETE", f"/api/v1/admin/users/{uid}")
