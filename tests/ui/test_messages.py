"""Messages and announcements in the browser (DESIGN §7.10, §8b): setting up private messages, writing between two
people and in a group, the public chat, security codes, locking, and announcements."""

from __future__ import annotations

import re
import time

import pytest
from conftest import (MOBILE_DEVICES, ApiClient, assert_no_overflow, assert_tap_targets, confirm_identity, cookie_state,
                      shot)
from helpers_roles import roles_admin, unique  # noqa: F401 - roles_admin is a pytest fixture
from playwright.sync_api import Page, expect

MESSAGE_PASSWORD = "copper lantern 58 meadow"


class Person:
    """An account with a browser of its own."""

    def __init__(self, server, roles_admin, new_page, name: str, profile: str = "desktop", scheme: str = "light") -> None:
        self.user, self.password = roles_admin.new_user("msg", display_name=unique(name))
        self.api: ApiClient = server.client()
        self.api.login(self.user["username"], self.password)
        self.name = self.user["display_name"]
        self.server, self.new_page = server, new_page
        self.page, self.watch = new_page(profile, scheme, storage_state=cookie_state(server, self.api))

    def set_up(self, password: str = MESSAGE_PASSWORD) -> str:
        """Chooses a message password in the browser; returns the recovery key."""
        p = self.page
        p.goto("/messages")
        p.get_by_role("button", name="Set up private messages").locator("visible=true").click()
        dlg = p.get_by_role("dialog", name="Set up private messages")
        dlg.locator("input[name=next]").fill(password)
        dlg.locator("input[name=again]").fill(password)
        dlg.get_by_role("button", name="Set up", exact=True).click()
        return self.save_recovery("Save your recovery key")

    def save_recovery(self, title: str) -> str:
        dlg = self.page.get_by_role("dialog", name=title)
        key = dlg.locator("input[readonly]").input_value()
        assert re.fullmatch(r"FPMK(-[0-9A-Z]{4}){8}", key), key
        dlg.get_by_text("I copied or downloaded this").click()
        dlg.get_by_role("button", name="I have stored it safely").click()
        expect(dlg).to_be_hidden()
        return key

    def write(self, text: str) -> None:
        box = self.page.get_by_role("textbox", name="Message", exact=True)
        box.fill(text)
        self.page.get_by_role("button", name="Send", exact=True).click()
        expect(self.bubble(text)).to_be_visible()
        expect(self.page.locator("[data-state=sending]")).to_have_count(0)

    def bubble(self, text: str):
        return self.page.locator(".chat-msg", has_text=text)

    def open_chat(self, name: str) -> None:
        if not self.page.url.endswith("/messages"):
            self.page.goto("/messages")
        self.page.locator(".chat-item", has_text=name).click()
        expect(self.page.locator(".chat-title")).to_have_text(name)


@pytest.fixture
def person(server, roles_admin, new_page):  # noqa: F811
    made = []

    def make(name: str, **kw) -> Person:
        made.append(Person(server, roles_admin, new_page, name, **kw))
        return made[-1]

    yield make
    for p in made:
        p.watch.assert_clean()


def test_two_people(person, server, request):
    """Set up, write to each other, unread counts, delete, compare the security code, lock and unlock."""
    ann, ben = person("Ann "), person("Ben ")
    ann.page.goto("/messages")
    shot(ann.page, request, "first-visit")
    ann.set_up()
    expect(ann.page.get_by_text("Choose a conversation")).to_be_visible()

    # Ben has no message password yet: Ann can open a conversation, and Ben sees that she wants to
    ann.page.get_by_role("button", name="New message").first.click()
    dlg = ann.page.get_by_role("dialog", name="New message")
    dlg.get_by_role("searchbox").fill(ben.user["username"])
    dlg.get_by_role("button", name=re.compile(re.escape(ben.name))).click()
    expect(ann.page.get_by_text(f"{ben.name} has not set up private messages yet")).to_be_visible()
    expect(ann.page.get_by_role("textbox", name="Message", exact=True)).to_be_disabled()
    shot(ann.page, request, "waiting")
    ben.page.goto("/files")
    expect(ben.page.locator(".sidebar-nav [data-nav=messages] .nav-badge")).to_have_text("1")

    recovery = ben.set_up()
    # Ann's page notices by itself
    expect(ann.page.get_by_role("textbox", name="Message", exact=True)).to_be_enabled()
    ben.open_chat(ann.name)
    ann.write("Hello Ben, the plans are at https://example.org/plans?x=1.")
    got = ben.bubble("Hello Ben")
    expect(got).to_be_visible()
    link = got.get_by_role("link")
    assert link.get_attribute("href") == "https://example.org/plans?x=1"
    assert link.get_attribute("rel") == "noopener noreferrer nofollow"
    ben.write("Thanks <b>Ann</b>\nsee you")
    expect(ann.bubble("Thanks <b>Ann</b>")).to_be_visible()

    # not one word of it reaches the server in the clear
    conv = ann.page.url.rsplit("/", 1)[1]
    raw = ann.api.ok("GET", f"/api/v1/chat/conversations/{conv}/messages")
    assert len(raw["items"]) == 2 and all("text" not in m and m["ciphertext"] for m in raw["items"])

    # unread while Ben is elsewhere, read when he comes back
    ben.page.locator(".sidebar-nav [data-nav=files]").click()
    ann.write("one more")
    expect(ben.page.locator(".sidebar-nav [data-nav=messages] .nav-badge")).to_have_text("1")
    ben.page.locator(".sidebar-nav [data-nav=messages]").click()
    ben.open_chat(ann.name)
    expect(ben.bubble("one more")).to_be_visible()
    expect(ben.page.locator(".chat-new")).to_be_visible()
    expect(ben.page.locator(".sidebar-nav [data-nav=messages] .nav-badge")).to_be_hidden()
    shot(ben.page, request, "conversation")

    # delete for everybody
    ann.bubble("one more").hover()
    ann.bubble("one more").get_by_role("button", name="Message options").click()
    ann.page.get_by_role("menuitem", name="Delete for everybody").click()
    ann.page.get_by_role("dialog").get_by_role("button", name="Delete").click()
    for who in (ann, ben):
        expect(who.page.get_by_text("This message was deleted")).to_be_visible()
        expect(who.bubble("one more")).to_have_count(0)

    # both see the same security code
    codes = []
    for who in (ann, ben):
        who.page.get_by_role("button", name="Conversation options").click()
        who.page.get_by_role("menuitem", name="Security code").click()
        codes.append(who.page.locator(".chat-code").inner_text().split())
    assert codes[0] == codes[1] and len(codes[0]) == 12
    shot(ann.page, request, "security-code")
    ann.page.get_by_role("button", name="The codes match").click()
    ben.page.get_by_role("button", name="Not now").click()

    # lock, a wrong password, unlock after a reload
    ben.page.get_by_role("button", name="Message settings").click()
    ben.page.get_by_role("menuitem", name="Lock my messages on this device").click()
    card = ben.page.locator(".chat-main .chat-card")
    expect(card).to_be_visible()
    expect(ben.page.locator(".chat-msg")).to_have_count(0)
    ben.page.reload()
    card.locator("input[type=password]").fill("something else 99")
    card.get_by_role("button", name="Open my messages").click()
    expect(card.get_by_text("this is not your message password")).to_be_visible()
    shot(ben.page, request, "locked")
    ben.watch.errors[:] = [e for e in ben.watch.errors if "422" not in e and "400" not in e]
    card.locator("input[type=password]").fill(MESSAGE_PASSWORD)
    card.get_by_role("button", name="Open my messages").click()
    expect(ben.bubble("Hello Ben")).to_be_visible()
    ben.page.reload()  # kept until sign-out
    expect(ben.bubble("Hello Ben")).to_be_visible()

    # the recovery key opens them too, with a new password
    ben.page.get_by_role("button", name="Message settings").click()
    ben.page.get_by_role("menuitem", name="Lock my messages on this device").click()
    card.get_by_role("button", name="Use my recovery key").click()
    dlg = ben.page.get_by_role("dialog", name="Use your recovery key")
    dlg.locator("input[name=recovery]").fill(recovery.lower())
    dlg.locator("input[name=next]").fill("quiet harbour 71 violin")
    dlg.locator("input[name=again]").fill("quiet harbour 71 violin")
    dlg.get_by_role("button", name="Open my messages").click()
    expect(ben.bubble("Hello Ben")).to_be_visible()

    # starting over: Ben loses the old messages, and Ann, who compared the code, has to look again
    ben.page.get_by_role("button", name="Message settings").click()
    ben.page.get_by_role("menuitem", name="Start over with new keys").click()
    ben.page.get_by_role("dialog").get_by_role("button", name="Continue").click()
    dlg = ben.page.get_by_role("dialog", name="Start over with new message keys")
    dlg.locator("input[name=next]").fill(MESSAGE_PASSWORD)
    dlg.locator("input[name=again]").fill(MESSAGE_PASSWORD)
    dlg.get_by_role("button", name="Start over").click()
    confirm_identity(ben.page, ben.password)
    ben.save_recovery("Save your recovery key")
    ben.watch.errors[:] = [e for e in ben.watch.errors if "403" not in e]
    expect(ann.page.get_by_text(f"The security code of {ben.name} changed")).to_be_visible()
    expect(ann.page.get_by_role("textbox", name="Message", exact=True)).to_be_disabled()
    shot(ann.page, request, "code-changed")
    ann.page.get_by_role("button", name="Write anyway").click()
    ann.write("new keys, new message")
    expect(ben.bubble("new keys, new message")).to_be_visible()
    expect(ben.bubble("Hello Ben")).to_have_count(0)
    expect(ann.page.get_by_text(f"{ben.name} set up new message keys")).to_be_visible()


def test_sign_out_forgets_the_keys(person):
    ann = person("Ann ")
    ann.set_up()
    count = """() => new Promise((ok, no) => { const r = indexedDB.open('fp-chat'); r.onerror = () => no(r.error);
      r.onsuccess = () => { const q = r.result.transaction('keys').objectStore('keys').getAll(); q.onsuccess = () => { r.result.close(); ok(q.result.map((k) => k.dh.extractable)); }; }; })"""
    assert ann.page.evaluate(count) == [False]
    ann.page.get_by_role("button", name="Account menu").click()
    ann.page.get_by_role("menuitem", name="Sign out").click()
    ann.page.wait_for_url("**/login*")
    assert ann.page.evaluate(count) == []


def test_group(person, roles_admin, request):  # noqa: F811
    """A group: who joins later reads from then on, who leaves nothing more; managers delete; announcements."""
    ann, ben, cat = person("Ann "), person("Ben "), person("Cat ")
    for p in (ann, ben, cat):
        p.set_up()
    g = roles_admin.create_group("Crew")
    member = lambda p, role: roles_admin.call("PUT", f"/api/v1/admin/groups/{g['id']}/members/{p.user['id']}", {"role": role})  # noqa: E731
    member(ann, "manager"), member(ben, "member")
    expect(ann.page.locator(".chat-item", has_text=g["name"])).to_be_visible()  # by itself, and the team folder too
    expect(ann.page.locator(".sidebar-nav .nav-item", has_text=g["name"])).to_be_visible()
    ann.open_chat(g["name"])
    expect(ann.page.get_by_text("End-to-end encrypted · 2 members")).to_be_visible()
    ann.write("only the two of us")
    ben.open_chat(g["name"])
    expect(ben.bubble("only the two of us")).to_be_visible()

    member(cat, "member")
    expect(ben.page.get_by_text(f"{cat.name} can read from here on")).to_be_visible()  # before he writes anything
    ben.write("welcome Cat")
    cat.open_chat(g["name"])
    expect(cat.bubble("welcome Cat")).to_be_visible()
    expect(cat.bubble("only the two of us")).to_have_count(0)
    expect(ann.page.get_by_text(f"{cat.name} can read from here on")).to_be_visible()

    roles_admin.call("DELETE", f"/api/v1/admin/groups/{g['id']}/members/{cat.user['id']}")
    ann.write("without Cat again")
    expect(ben.bubble("without Cat again")).to_be_visible()
    expect(cat.page.get_by_text("This conversation is not available")).to_be_visible()
    expect(cat.page.locator(".chat-item", has_text=g["name"])).to_have_count(0)
    expect(ann.page.get_by_text("can no longer read new messages")).to_be_visible()

    # Cat comes back while Ann's page cannot learn of it: her message waits until she has seen who reads along
    there = re.compile(r"/api/v1/chat/conversations/[^/]+$")
    ann.page.route(there, lambda r: r.abort())
    with ann.page.expect_event("requestfailed", lambda r: bool(there.search(r.url))):
        member(cat, "member")
    ann.page.unroute(there)
    ann.page.get_by_role("textbox", name="Message", exact=True).fill("a surprise for Cat")
    ann.page.get_by_role("button", name="Send", exact=True).click()
    failed = ann.page.locator(".chat-failed")
    expect(failed).to_contain_text(f"Not sent, because this changed meanwhile: {cat.name}")
    expect(ann.page.get_by_text("End-to-end encrypted · 3 members")).to_be_visible()
    shot(ann.page, request, "held-back")
    cat.open_chat(g["name"])
    expect(cat.bubble("a surprise for Cat")).to_have_count(0)
    failed.get_by_role("button", name="Try again").click()
    expect(cat.bubble("a surprise for Cat")).to_be_visible()
    expect(failed).to_have_count(0)
    roles_admin.call("DELETE", f"/api/v1/admin/groups/{g['id']}/members/{cat.user['id']}")
    expect(cat.page.get_by_text("This conversation is not available")).to_be_visible()
    ann.page.reload()  # the page does not have to remember who somebody was who left
    expect(ann.page.get_by_text(f"{cat.name} can no longer read new messages")).to_have_count(2)

    # Ann manages the group: she may delete Ben's message, Ben not hers
    ben.bubble("without Cat again").hover()
    ben.bubble("without Cat again").get_by_role("button", name="Message options").click()
    expect(ben.page.get_by_role("menuitem", name="Copy text")).to_be_visible()
    expect(ben.page.get_by_role("menuitem", name="Delete for everybody")).to_have_count(0)
    ben.page.keyboard.press("Escape")
    ann.page.get_by_role("button", name="Who can read this").click()
    expect(ann.page.get_by_role("dialog", name=f"Members of {g['name']}")).to_contain_text(ben.name)
    shot(ann.page, request, "members")
    ann.page.keyboard.press("Escape")

    # and she may announce something in it
    ann.page.locator(".sidebar-nav [data-nav=announcements]").click()
    ann.page.get_by_role("button", name="New announcement").click()
    dlg = ann.page.get_by_role("dialog", name="New announcement")
    assert dlg.locator("select[name=group_id] option").all_inner_texts() == [g["name"]]
    dlg.locator("input[name=title]").fill("Meeting on Friday")
    dlg.locator("textarea[name=body]").fill("At ten.\nhttps://example.org/room")
    dlg.get_by_text("Important", exact=True).click()
    shot(ann.page, request, "announce")
    dlg.get_by_role("button", name="Publish").click()
    expect(ann.page.locator(".news-item", has_text="Meeting on Friday")).to_be_visible()
    banner = ben.page.locator(".app-banners", has_text="Meeting on Friday")
    expect(banner).to_be_visible()
    shot(ben.page, request, "banner")
    banner.get_by_role("link", name="Read").click()
    item = ben.page.locator(".news-item", has_text="Meeting on Friday")
    expect(item).to_contain_text("Important")
    expect(item.get_by_role("link")).to_have_attribute("href", "https://example.org/room")
    expect(item.get_by_role("button")).to_have_count(0)
    shot(ben.page, request, "announcements")
    ben.page.locator(".sidebar-nav [data-nav=files]").click()
    expect(banner).to_be_hidden()
    expect(ben.page.locator(".sidebar-nav [data-nav=announcements] .nav-badge")).to_be_hidden()
    for p in (ann, ben):  # the server refuses a message for the members of before; the page then makes a new key
        p.watch.errors[:] = [e for e in p.watch.errors if "409" not in e and "ERR_FAILED" not in e]
    cat.watch.errors[:] = [e for e in cat.watch.errors if "404" not in e]  # her page asked for the group's chat again
    assert all(a["title"] != "Meeting on Friday" for a in cat.api.ok("GET", "/api/v1/announcements")["items"])

    # change and delete
    item = ann.page.locator(".news-item", has_text="Meeting on Friday")
    item.get_by_role("button", name=re.compile("^Edit")).click()
    dlg = ann.page.get_by_role("dialog", name="Edit announcement")
    dlg.locator("input[name=title]").fill("Meeting on Monday")
    dlg.get_by_role("button", name="Save").click()
    item = ann.page.locator(".news-item", has_text="Meeting on Monday")
    expect(item).to_contain_text("edited")
    item.get_by_role("button", name=re.compile("^Delete")).click()
    ann.page.get_by_role("dialog").get_by_role("button", name="Delete").click()
    expect(item).to_have_count(0)


def test_public_chat_needs_no_password(person, request):
    ann, ben = person("Ann "), person("Ben ")
    text = unique("hello everybody")
    for p in (ann, ben):
        p.page.goto("/messages")
        p.page.locator(".chat-item", has_text="Everyone").click()
        expect(p.page.locator(".chat-sub")).to_have_text("Public chat")
    ann.write(text)
    expect(ben.bubble(text)).to_be_visible()
    expect(ben.bubble(text)).to_contain_text(ann.name)
    shot(ben.page, request, "public")
    ben.page.get_by_role("button", name="About the public chat").click()
    expect(ben.page.get_by_role("dialog", name="Public chat")).to_contain_text("the server itself can read it")


def test_not_sent_is_kept(person):
    """A message that could not be sent stays with the reason, and goes out on the next try."""
    ann = person("Ann ")
    ann.page.goto("/messages")
    ann.page.locator(".chat-item", has_text="Everyone").click()
    expect(ann.page.get_by_role("textbox", name="Message", exact=True)).to_be_enabled()
    ann.page.route("**/api/v1/chat/conversations/*/messages", lambda r: r.abort() if r.request.method == "POST" else r.continue_())
    text = unique("lost on the way")
    ann.page.get_by_role("textbox", name="Message", exact=True).fill(text)
    ann.page.get_by_role("button", name="Send", exact=True).click()
    expect(ann.page.locator(".chat-failed")).to_be_visible()
    ann.page.unroute("**/api/v1/chat/conversations/*/messages")
    ann.page.get_by_role("button", name="Try again").click()
    expect(ann.page.locator(".chat-failed")).to_have_count(0)
    expect(ann.bubble(text)).to_have_count(1)
    ann.watch.errors[:] = [e for e in ann.watch.errors if "ERR_FAILED" not in e]


def test_earlier_messages(person, roles_admin):  # noqa: F811
    """A long conversation is loaded in pages, and stays where it was when earlier ones come in."""
    ann = person("Ann ")
    ann.page.goto("/messages")
    conv = next(c for c in ann.api.ok("GET", "/api/v1/chat")["conversations"] if c["kind"] == "public")["id"]
    owners = [ann.api, roles_admin.api]
    for i in range(56):  # 30 at once and then one a second and account
        r = owners[i % 2].request("POST", f"/api/v1/chat/conversations/{conv}/messages", {"client_id": f"{i:032x}", "text": f"line {i:03}"})
        assert r.status in (201, 409), r.status
    ann.page.locator(".chat-item", has_text="Everyone").click()
    expect(ann.bubble("line 055")).to_be_in_viewport()
    ann.page.locator(".chat-scroll").evaluate("el => { el.scrollTop = 0; }")
    before = ann.page.locator(".chat-msg").count()
    top = ann.page.locator(".chat-msg").first
    top_id = top.get_attribute("data-id")
    ann.page.get_by_role("button", name="Show earlier messages").click()
    expect(ann.page.locator(".chat-msg")).not_to_have_count(before)
    expect(ann.page.locator(f"[data-id={top_id}]")).to_be_in_viewport()


@pytest.mark.parametrize("device", MOBILE_DEVICES)
@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_phone(person, request, device, scheme):
    """The list, then the conversation; the tab bar, the setup, and everything large enough to hit."""
    ann, ben = person("Ann ", profile=device, scheme=scheme), person("Ben ")
    ann.page.goto("/messages")
    expect(ann.page.locator(".chat-side-keys .chat-card")).to_be_visible()
    shot(ann.page, request, "list")
    assert_no_overflow(ann.page)
    assert_tap_targets(ann.page)
    ann.set_up()
    ben.set_up()
    c = ben.api.ok("POST", "/api/v1/chat/direct", {"user_id": ann.user["id"]})
    ben.page.goto(f"/messages/{c['id']}")
    ben.write("Hello from the desk. This is a longer text so that the line has to break on a small screen.")
    expect(ann.page.locator(".app-tabbar [data-nav=messages] .nav-badge")).to_have_text("1")
    ann.page.locator(".chat-item", has_text=ben.name).tap()
    expect(ann.bubble("Hello from the desk")).to_be_visible()
    ann.write("Hello from the phone")
    expect(ben.bubble("Hello from the phone")).to_be_visible()
    shot(ann.page, request, "conversation")
    assert_no_overflow(ann.page)
    assert_tap_targets(ann.page)
    # the composer is above the tab bar
    box, bar = ann.page.locator(".chat-compose").bounding_box(), ann.page.locator(".app-tabbar").bounding_box()
    assert box["y"] + box["height"] <= bar["y"] + 1
    ann.page.get_by_role("button", name="Back", exact=True).click()
    expect(ann.page.locator(".chat-item", has_text=ben.name)).to_be_visible()
    ann.page.goto("/announcements")
    expect(ann.page.get_by_role("heading", name="Announcements", exact=True)).to_be_visible()
    assert_no_overflow(ann.page)
    time.sleep(0.1)
