"""Password locks (DESIGN §7.9), the administrators' access to all files, the public workspace (§6c) and the
people/group/role drop-downs, in the browser."""

from __future__ import annotations

import re
import secrets
import time

import pytest
from conftest import ApiClient, assert_no_overflow, assert_tap_targets, cookie_state, png_bytes, shot
from helpers_roles import roles_admin, unique  # noqa: F401 - roles_admin is a pytest fixture
from playwright.sync_api import Page, expect

PASSWORD = "violet kettle 47 harbour"


def row(page: Page, name: str):
    return page.locator(f"[role=option][data-id][aria-label^='{name},']").first


def item_menu(page: Page, name: str, entry: str) -> None:
    row(page, name).click(button="right")
    page.get_by_role("menuitem", name=re.compile(entry, re.I)).first.click()


@pytest.fixture
def member(server, roles_admin):
    """A member of their own with a folder "Private" that holds secret.txt and photo.png."""
    user, pw = roles_admin.new_user("lock", display_name=unique("Lea "))
    api: ApiClient = server.client()
    api.login(user["username"], pw)
    folder = api.ok("POST", f"/api/v1/nodes/{api.root_id()}/folders", {"name": "Private"})
    api.upload_small(folder["id"], "secret.txt", b"the plans\n")
    api.upload_small(folder["id"], "photo.png", png_bytes())
    api.user, api.folder = user, folder
    return api


def lock_folder(api: ApiClient, node_id: str, hint: str = "") -> None:
    api.ok("POST", f"/api/v1/nodes/{node_id}/lock", {"password": PASSWORD, "hint": hint})


def test_lock_open_and_remove_a_folder(new_page, server, member, request):
    page, watch = new_page(storage_state=cookie_state(server, member))
    page.goto("/files")
    item_menu(page, "Private", r"Lock with a password")
    dlg = page.get_by_role("dialog", name=re.compile("Lock “Private”"))
    expect(dlg).to_contain_text("can’t be reset or recovered")
    pw = dlg.locator("input[name=password]")
    pw.fill(PASSWORD)
    dlg.locator("input[name=again]").fill("something else 12")
    dlg.locator("input[name=hint]").fill("the kitchen thing")
    shot(page, request, "set")
    dlg.get_by_role("button", name="Lock folder").click()
    expect(dlg.get_by_text("The passwords don’t match.")).to_be_visible()
    dlg.locator("input[name=again]").fill(PASSWORD)
    dlg.get_by_role("button", name="Lock folder").click()
    expect(dlg).to_be_hidden()
    expect(page.get_by_text(re.compile("“Private” is locked"))).to_be_visible()
    # open for whoever set it, and marked as protected in the list
    expect(row(page, "Private")).to_have_attribute("aria-label", re.compile("Password-protected, open for you now"))

    row(page, "Private").dblclick()
    expect(row(page, "secret.txt")).to_be_visible()
    page.get_by_role("button", name="Lock now").click()
    panel = page.locator(".lock-panel")
    expect(panel.get_by_role("heading")).to_have_text("“Private” is locked with a password")
    expect(panel).to_contain_text("the kitchen thing")
    expect(page.locator("[role=option][data-id]")).to_have_count(0)
    shot(page, request, "closed")
    watch.assert_clean()

    # wrong, then right
    panel.locator("input[type=password]").fill("not the password")
    panel.get_by_role("button", name="Open", exact=True).click()
    expect(panel.get_by_text(re.compile("password is not correct"))).to_be_visible()
    panel.locator("input[type=password]").fill(PASSWORD)
    panel.get_by_role("button", name="Open", exact=True).click()
    expect(row(page, "secret.txt")).to_be_visible()

    # and an ordinary folder again
    page.get_by_role("button", name="Folder actions").click()
    page.get_by_role("menuitem", name="Remove password…").click()
    dlg = page.get_by_role("dialog", name=re.compile("Remove the password"))
    dlg.locator("input[type=password]").fill(PASSWORD)
    dlg.get_by_role("button", name="Remove password").click()
    expect(dlg).to_be_hidden()
    expect(page.get_by_role("button", name="Lock now")).to_have_count(0)
    expect(row(page, "secret.txt")).to_be_visible()
    assert member.ok("GET", f"/api/v1/nodes/{member.folder['id']}").get("locked") is not True


def test_a_locked_file_asks_before_preview_and_download(new_page, server, member, request):
    api = member
    nid = api.upload_small(api.root_id(), "diary.txt", b"dear diary\n")
    lock_folder(api, nid, "cat")
    api.ok("POST", f"/api/v1/nodes/{nid}/lock/close")
    page, watch = new_page(storage_state=cookie_state(server, api))
    page.goto("/files")
    expect(row(page, "diary.txt")).to_have_attribute("aria-label", re.compile("Locked with a password"))
    row(page, "diary.txt").dblclick()
    ask = page.get_by_role("dialog", name="Open “diary.txt”")
    expect(ask).to_contain_text("cat")
    ask.locator("input[type=password]").fill(PASSWORD)
    ask.get_by_role("button", name="Open", exact=True).click()
    expect(page.locator("dialog.pv")).to_contain_text("dear diary")
    page.keyboard.press("Escape")

    api.ok("POST", f"/api/v1/nodes/{nid}/lock/close")
    page.reload()
    item_menu(page, "diary.txt", "^Download$")
    ask.locator("input[type=password]").fill(PASSWORD)
    with page.expect_download() as got:
        ask.get_by_role("button", name="Open", exact=True).click()
    assert open(got.value.path(), "rb").read() == b"dear diary\n"
    watch.assert_clean()


def test_a_folder_that_closes_while_open_hides_its_content(new_page, server, member):
    api = member
    lock_folder(api, api.folder["id"])
    page, _ = new_page(storage_state=cookie_state(server, api))
    page.goto(f"/files/{api.folder['id']}")
    expect(row(page, "secret.txt")).to_be_visible()
    api.ok("POST", f"/api/v1/nodes/{api.folder['id']}/lock/close")  # the same session, e.g. another tab
    page.locator(".sort-btn").click()
    page.get_by_role("menuitem", name=re.compile("Descending")).click()
    expect(page.locator(".lock-panel")).to_be_visible()
    expect(page.get_by_text("secret.txt")).to_have_count(0)
    # a link to something inside it asks as well
    page.goto(f"/files/{api.folder['id']}")
    expect(page.locator(".lock-panel")).to_be_visible()


def test_admin_opens_everyones_files_except_locked_ones(new_page, server, member, roles_admin, admin_state, request):
    api = member
    api.upload_small(api.root_id(), "plain.txt", b"not a secret\n")
    lock_folder(api, api.folder["id"])
    group = roles_admin.api.ok("POST", "/api/v1/admin/groups", {"name": unique("Crew "), "description": ""})
    roles_admin.api.ok("PUT", f"/api/v1/admin/groups/{group['id']}/members/{api.user['id']}", {"role": "member"})
    gspace = next(s for s in api.ok("GET", "/api/v1/spaces") if s.get("group_id") == group["id"])
    api.upload_small(gspace["root_id"], "crew.txt", b"for the crew\n")

    page, watch = new_page(storage_state=admin_state)
    page.goto("/admin/files")
    who = api.user["display_name"]
    page.get_by_placeholder("Filter by name").fill(who)
    expect(page.locator("tbody tr")).to_have_count(1)
    shot(page, request, "all-files")
    page.get_by_role("link", name=re.compile(re.escape(who))).first.click()
    expect(page.get_by_role("heading", level=1)).to_have_text(f"{who}’s files")
    expect(page.get_by_text(re.compile("as an administrator"))).to_be_visible()
    expect(row(page, "plain.txt")).to_be_visible()
    shot(page, request, "someones-files")
    # the owner has it open, the administrator does not
    row(page, "Private").dblclick()
    expect(page.locator(".lock-panel")).to_be_visible()
    expect(page.get_by_text("secret.txt")).to_have_count(0)
    shot(page, request, "locked-for-admin")

    # the group is in the sidebar and on its page, though the administrator is not in it
    page.goto(f"/admin/groups/{group['id']}")
    page.get_by_role("link", name="Open files").click()
    expect(row(page, "crew.txt")).to_be_visible()
    watch.assert_clean()


def test_only_those_who_may_lock_are_offered_it(new_page, server, member, roles_admin, admin_state):
    """In personal files that is their owner: not someone who manages a shared folder, and not an administrator. In a
    group's files its managers and the administrators."""
    api = member
    other, pw = roles_admin.new_user("mgr", display_name=unique("Mia "))
    api.ok("POST", f"/api/v1/nodes/{api.folder['id']}/grants",
           {"subject_type": "user", "subject_id": other["id"], "role": "manager"})
    group = roles_admin.api.ok("POST", "/api/v1/admin/groups", {"name": unique("Crew "), "description": ""})
    roles_admin.api.ok("PUT", f"/api/v1/admin/groups/{group['id']}/members/{api.user['id']}", {"role": "member"})
    roles_admin.api.ok("PUT", f"/api/v1/admin/groups/{group['id']}/members/{other['id']}", {"role": "manager"})
    gspace = next(s for s in api.ok("GET", "/api/v1/spaces") if s.get("group_id") == group["id"])
    api.ok("POST", f"/api/v1/nodes/{gspace['root_id']}/folders", {"name": "Plans"})
    mgr = server.client()
    mgr.login(other["username"], pw)
    entry = "Lock with a password…"
    for state, own, crew in ((cookie_state(server, api), True, False), (cookie_state(server, mgr), False, True),
                             (admin_state, False, True)):
        page, watch = new_page(storage_state=state)
        for folder, name, offered in ((api.folder["parent_id"], "Private", own), (gspace["root_id"], "Plans", crew)):
            if state is not admin_state and not own and name == "Private":
                page.goto("/shared")
            else:
                page.goto(f"/files/{folder}")
            row(page, name).click(button="right")
            expect(page.get_by_role("menuitem").first).to_be_visible()
            expect(page.get_by_role("menuitem", name=entry)).to_have_count(1 if offered else 0)
            page.keyboard.press("Escape")
        watch.assert_clean()


def test_share_dialog_lists_people_groups_and_roles(new_page, server, member, roles_admin, request):
    other, _ = roles_admin.new_user("dd", display_name=unique("Aaron "))
    page, watch = new_page(storage_state=cookie_state(server, member))
    page.goto("/files")
    item_menu(page, "Private", "^Share")
    dlg = page.get_by_role("dialog", name=re.compile("^Share"))
    box = dlg.get_by_role("combobox", name="Add people, groups or roles")
    listbox = dlg.get_by_role("listbox", name="Suggestions")
    expect(listbox).to_be_hidden()
    dlg.get_by_role("button", name="Show everyone").click()
    expect(listbox).to_be_visible()
    expect(listbox).to_contain_text("People")
    expect(listbox).to_contain_text("Groups")
    expect(listbox.get_by_role("option", name=re.compile("Public workspace"))).to_have_count(1)
    assert listbox.get_by_role("option").count() >= 3, "nothing to choose from before typing"
    shot(page, request, "open")
    page.keyboard.press("Escape")
    expect(listbox).to_be_hidden()
    expect(dlg).to_be_visible()
    # one letter is enough, and the keyboard picks
    box.fill(other["display_name"])
    expect(listbox.get_by_role("option")).to_have_count(1)
    page.keyboard.press("Enter")
    expect(page.get_by_text(f"Shared with {other['display_name']}")).to_be_visible()
    watch.assert_clean()


def test_add_group_member_from_the_list(new_page, roles_admin, admin_state, request):
    user, _ = roles_admin.new_user("pick", display_name=unique("Aaliyah "))
    group = roles_admin.api.ok("POST", "/api/v1/admin/groups", {"name": unique("Pick "), "description": ""})
    page, watch = new_page(storage_state=admin_state)
    page.goto(f"/admin/groups/{group['id']}")
    page.get_by_role("button", name="Add members").first.click()
    dlg = page.get_by_role("dialog", name=re.compile("^Add people"))
    dlg.get_by_role("combobox", name=re.compile("Person")).click()
    options = dlg.get_by_role("listbox").get_by_role("option")
    expect(options.first).to_be_visible()
    shot(page, request, "open")
    dlg.get_by_role("combobox", name=re.compile("Person")).fill(user["display_name"])
    expect(options).to_have_count(1)
    options.first.click()
    dlg.get_by_role("button", name="Add", exact=True).click()
    expect(page.get_by_text(f"{user['display_name']} added")).to_be_visible()
    watch.assert_clean()


def test_public_workspace(new_page, server, member, roles_admin, admin_state, request):
    adm = roles_admin.api
    ws = adm.ok("GET", "/api/v1/admin/workspace")
    was = next(a["access"] for a in ws["access"] if a["role"] == "member")
    try:
        page, watch = new_page(storage_state=cookie_state(server, member))
        page.goto("/files")
        page.locator("#fp-sidebar").get_by_role("link", name=ws["group"]["name"]).click()
        expect(page.get_by_role("heading", level=1)).to_have_text(ws["group"]["name"])
        name = "note-" + secrets.token_hex(3)
        page.get_by_role("button", name="New folder").first.click()
        page.get_by_role("dialog").get_by_label("Folder name").fill(name)
        page.get_by_role("dialog").get_by_role("button", name="Create").click()
        expect(row(page, name)).to_be_visible()
        watch.assert_clean()

        # the administrator makes it read-only for members
        apage, awatch = new_page(storage_state=admin_state)
        apage.goto(f"/admin/groups/{ws['group']['id']}")
        expect(apage.get_by_role("combobox", name="Access of the role Member")).to_be_visible()
        apage.wait_for_load_state("networkidle")
        shot(apage, request, "access")
        expect(apage.get_by_role("button", name="Delete group")).to_have_count(0)
        apage.get_by_role("combobox", name="Access of the role Member").select_option("view")
        expect(apage.get_by_text("Access of the role Member saved")).to_be_visible()
        expect(apage.get_by_role("combobox", name="Access of the role Owner")).to_be_disabled()
        awatch.assert_clean()

        page.reload()
        expect(page.get_by_text("View only")).to_be_visible()
        expect(page.get_by_role("button", name="New folder")).to_have_count(0)
        expect(row(page, name)).to_be_visible()
    finally:
        adm.ok("PUT", "/api/v1/admin/workspace", {"access": {"member": was}})


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_new_screens_fit_a_phone(new_page, server, member, admin_state, request, scheme):
    api = member
    lock_folder(api, api.folder["id"], "a longer hint that has to wrap on the narrow screen of a phone")
    api.ok("POST", f"/api/v1/nodes/{api.folder['id']}/lock/close")
    page, watch = new_page(profile="Pixel 7", scheme=scheme, storage_state=cookie_state(server, api))
    page.goto(f"/files/{api.folder['id']}")
    expect(page.locator(".lock-panel")).to_be_visible()
    assert_no_overflow(page)
    assert_tap_targets(page)
    shot(page, request, "panel")
    watch.assert_clean()
    apage, awatch = new_page(profile="Pixel 7", scheme=scheme, storage_state=admin_state)
    apage.goto("/admin/files")
    expect(apage.locator("tbody tr").first).to_be_visible()
    apage.wait_for_load_state("networkidle")
    assert_no_overflow(apage)
    assert_tap_targets(apage)
    shot(apage, request, "all-files")
    awatch.assert_clean()


def test_names_in_a_locked_folder_are_hidden_in_the_records(new_page, server, member, admin_state, request):
    """The activity list, the audit log and the lists of links say that something is in a locked folder, not what."""
    api = member
    name = unique("zebra") + ".txt"
    nid = api.upload_small(api.folder["id"], name, b"stripes\n")
    api.ok("POST", "/api/v1/shares", {"kind": "link", "node_id": nid})
    page, watch = new_page(storage_state=cookie_state(server, api))
    page.goto("/activity")
    expect(page.get_by_text(re.compile(re.escape(name))).first).to_be_visible()
    lock_folder(api, api.folder["id"])

    page.reload()
    expect(page.get_by_text(re.compile("something in a locked folder")).first).to_be_visible()
    expect(page.get_by_text(re.compile(re.escape(name)))).to_have_count(0)
    shot(page, request, "activity")
    page.goto("/links")
    expect(page.get_by_text("In a locked folder").first).to_be_visible()
    expect(page.get_by_text(re.compile(re.escape(name)))).to_have_count(0)
    shot(page, request, "links")
    watch.assert_clean()

    page, watch = new_page(storage_state=admin_state)
    page.goto("/admin/audit")
    entry = page.locator(".audit-row").filter(has_text="(in a locked folder)").first
    expect(entry).to_be_visible()
    expect(page.get_by_text(re.compile(re.escape(name)))).to_have_count(0)
    entry.get_by_role("button").first.click()
    dlg = page.get_by_role("dialog")
    expect(dlg).to_contain_text("in a locked folder")
    expect(dlg).not_to_contain_text(name)
    shot(page, request, "audit")
    page.goto("/admin")
    expect(page.locator(".activity-row").first).to_be_visible()
    expect(page.get_by_text(re.compile(re.escape(name)))).to_have_count(0)
    watch.assert_clean()


def test_older_backups_that_open_a_locked_file_are_shown(new_page, server, member, roles_admin, request):
    admin = roles_admin.api
    roles_admin.call("POST", "/api/v1/admin/backups", {"scope": "metadata", "note": unique("before ")})
    deadline = time.monotonic() + 60
    while not any(b["state"] == "ready" for b in admin.ok("GET", "/api/v1/admin/backups")["items"]):
        assert time.monotonic() < deadline, "the backup did not finish"
        time.sleep(0.2)
    page, watch = new_page(storage_state=cookie_state(server, member))
    page.goto("/files")
    item_menu(page, "Private", r"Lock with a password")
    dlg = page.get_by_role("dialog", name=re.compile("Lock “Private”"))
    dlg.locator("input[name=password]").fill(PASSWORD)
    dlg.locator("input[name=again]").fill(PASSWORD)
    dlg.get_by_role("button", name="Lock folder").click()
    expect(page.get_by_text(re.compile(r"older backups? of this server can still open it"))).to_be_visible()
    shot(page, request, "warning")
    watch.assert_clean()

    page, watch = new_page(storage_state=roles_admin.elevated_state())
    page.goto("/admin/backups")
    expect(page.get_by_text("Opens locked files").first).to_be_visible()
    expect(page.get_by_text("Some backups can open files that are locked now")).to_be_visible()
    field = page.get_by_label("Full backups at most")
    field.fill("2")
    shot(page, request, "backups")
    page.get_by_role("button", name="Save schedule").click()
    try:
        expect(page.get_by_text("Backup schedule saved")).to_be_visible()
        assert admin.ok("GET", "/api/v1/admin/backups/config")["keep_full"] == 2
    finally:
        cfg = admin.ok("GET", "/api/v1/admin/backups/config")
        roles_admin.call("PUT", "/api/v1/admin/backups/config", {**cfg, "keep_full": 0})
    watch.assert_clean()


def test_password_change_offers_to_cancel_api_tokens(new_page, server, fresh_user, request):
    name, pw = fresh_user("tok")
    api: ApiClient = server.client()
    api.login(name, pw)
    page, watch = new_page(storage_state=cookie_state(server, api))

    def change(old: str, cancel: bool | None) -> str:
        new = "Ui-" + secrets.token_hex(12)
        page.goto("/settings/profile")
        box = page.get_by_role("switch", name="Also cancel my API tokens")
        if cancel is None:
            expect(page.locator("input[type=password]").first).to_be_visible()
            page.wait_for_load_state("networkidle")
            expect(box).to_be_hidden()
        else:
            expect(box).to_be_visible()
            expect(box).to_be_checked()
            if not cancel:
                box.uncheck()
        for i, v in enumerate((old, new, new)):
            page.locator("input[type=password]").nth(i).fill(v)
        if cancel:
            shot(page, request, "form")
        page.get_by_role("button", name="Change password", exact=True).last.click()
        expect(page.get_by_text(re.compile("Password changed"))).to_be_visible()
        return new

    def live() -> int:
        c = server.client()
        c.login(name, pw)
        return sum(1 for t in c.ok("GET", "/api/v1/me/tokens")["items"] if not t.get("revoked_at"))

    pw = change(pw, None)  # no tokens: nothing is offered
    c = server.client()
    c.login(name, pw)
    c.ok("POST", "/api/v1/me/tokens", {"name": "script", "scopes": ["files:read"]})
    pw = change(pw, False)
    assert live() == 1
    pw = change(pw, True)
    expect(page.get_by_text(re.compile("your API tokens cancelled"))).to_be_visible()
    assert live() == 0
    watch.assert_clean()
