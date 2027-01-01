"""Messages and announcements when something goes wrong or somebody cheats (docs/ENCRYPTION.md §12, DESIGN §8b): answers
that get lost or were changed on the way, events that were missed, several tabs, and pages that are left and opened again."""

from __future__ import annotations

import re
import time
import urllib.parse

from conftest import confirm_identity, shot
from helpers_roles import roles_admin, unique  # noqa: F401 - roles_admin is a pytest fixture
from playwright.sync_api import Page, expect
from test_messages import MESSAGE_PASSWORD, Person, person  # noqa: F401 - person is a pytest fixture

CRYPTO = "await import(new URL('./chat/crypto.js', document.querySelector('script[type=module][src*=\"app.js\"]').src).href)"
STATE = re.compile(r"/api/v1/chat$")
DETAIL = re.compile(r"/api/v1/chat/conversations/[^/?]+$")
MESSAGES = re.compile(r"/api/v1/chat/conversations/[^/]+/messages(\?|$)")


def settings_menu(p: Page, item: str) -> None:
    p.get_by_role("button", name="Message settings").click()
    p.get_by_role("menuitem", name=item).click()


def ignore(who: Person, *parts: str) -> None:
    """Takes what a test provoked out of the console errors."""
    who.watch.errors[:] = [e for e in who.watch.errors if not any(x in e for x in parts)]


def pair(person) -> tuple[Person, Person, str]:  # noqa: F811
    """Two people with an open conversation; its id."""
    ann, ben = person("Ann "), person("Ben ")
    ann.set_up(), ben.set_up()
    conv = ann.api.ok("POST", "/api/v1/chat/direct", {"user_id": ben.user["id"]})["id"]
    for who, text in ((ann, "hello Ben"), (ben, "hello Ann")):
        who.page.goto(f"/messages/{conv}")
        who.write(text)
    return ann, ben, conv


def answer(who: Person, route, change=None) -> None:
    """Answers a request of who's page with what the server says, changed by change(body)."""
    u = urllib.parse.urlsplit(route.request.url)
    body = who.api.ok("GET", u.path + (f"?{u.query}" if u.query else ""))
    if change:
        change(body)
    route.fulfill(json=body)


def wait_until(p: Page, js: str, seconds: float = 15) -> None:
    """Waits for a condition without eval, which the pages forbid."""
    end = time.monotonic() + seconds
    while not p.evaluate(f"() => !!({js})"):
        assert time.monotonic() < end, js
        p.wait_for_timeout(100)


def compare(who: Person) -> None:
    who.page.get_by_role("button", name="Conversation options").click()
    who.page.get_by_role("menuitem", name="Security code").click()


def test_new_password_opens_without_a_reload(person):  # noqa: F811
    """The new password has another salt: a page that was open before must not use the old one."""
    ann = person("Ann ")
    ann.set_up()
    other = ann.page.context.new_page()
    other.goto("/messages")
    settings_menu(ann.page, "Change message password")
    dlg = ann.page.get_by_role("dialog", name="Change your message password")
    dlg.locator("input[name=password]").fill(MESSAGE_PASSWORD)
    for name in ("next", "again"):
        dlg.locator(f"input[name={name}]").fill("quiet harbour 71 violin")
    dlg.get_by_role("button", name="Change password").click()
    expect(dlg).to_be_hidden()
    settings_menu(ann.page, "Lock my messages on this device")
    for p in (ann.page, other):
        card = p.locator(".chat-main .chat-card")
        card.locator("input[type=password]").fill("quiet harbour 71 violin")
        card.get_by_role("button", name="Open my messages").click()
        expect(p.get_by_text("Choose a conversation")).to_be_visible()


def test_lock_and_sign_out_reach_every_tab(person):  # noqa: F811
    ann, _, conv = pair(person)
    other = ann.page.context.new_page()
    other.goto(f"/messages/{conv}")
    expect(other.locator(".chat-msg")).to_have_count(2)
    settings_menu(ann.page, "Lock my messages on this device")
    expect(other.locator(".chat-msg")).to_have_count(0)
    card = other.locator(".chat-main .chat-card")
    card.locator("input[type=password]").fill(MESSAGE_PASSWORD)
    card.get_by_role("button", name="Open my messages").click()
    expect(other.locator(".chat-msg")).to_have_count(2)
    ann.page.get_by_role("button", name="Account menu").click()
    ann.page.get_by_role("menuitem", name="Sign out").click()
    ann.page.wait_for_url("**/login*")
    expect(other.locator(".chat-msg")).to_have_count(0)


def test_security_code_is_about_the_keys_in_use(person):  # noqa: F811
    """A server that exchanged the keys of both could make the codes match by lying about one's own as well."""
    ann, _, conv = pair(person)
    fake = ann.page.evaluate(f"async (u) => {{ const c = {CRYPTO}; return (await c.createIdentity(u)).publicIdentity; }}", ann.user["id"])

    ann.page.route(STATE, lambda r: answer(ann, r, lambda b: b["identity"].update(dh=fake["dh"], sig=fake["sig"])))
    ann.page.goto(f"/messages/{conv}")
    ann.page.wait_for_timeout(1500)
    if ann.page.get_by_role("button", name="Conversation options").count():
        compare(ann)
        ann.page.wait_for_timeout(800)
    expect(ann.page.locator(".chat-code")).to_have_count(0)


def test_nobody_else_in_a_conversation_of_two(person):  # noqa: F811
    """A third person the server adds to a conversation of two reads nothing."""
    ann, ben, cat = person("Ann "), person("Ben "), person("Cat ")
    for p in (ann, ben, cat):
        p.set_up()
    conv = ann.api.ok("POST", "/api/v1/chat/direct", {"user_id": ben.user["id"]})["id"]
    third = cat.api.ok("GET", "/api/v1/chat")["identity"]

    more = {"id": cat.user["id"], "username": "x", "display_name": "x", "role": "write", "identity": third}
    ann.page.route(DETAIL, lambda r: answer(ann, r, lambda b: b["members"].append(more)))
    ann.page.goto(f"/messages/{conv}")
    expect(ann.page.get_by_text("This conversation could not be loaded")).to_be_visible()
    expect(ann.page.get_by_role("textbox", name="Message", exact=True)).to_be_disabled()


def test_other_keys_than_the_compared_ones_show(person, request):  # noqa: F811
    """After the codes were compared, a message signed with other keys in the same name is marked."""
    ann, ben, conv = pair(person)
    compare(ann)
    ann.page.get_by_role("button", name="The codes match").click()
    mine = ann.api.ok("GET", "/api/v1/chat")["identity"]
    forged = ann.page.evaluate(f"""async ([me, ben, conv]) => {{
      const c = {CRYPTO};
      const f = await c.createIdentity(ben);
      const made = await c.createEpoch(f.identity, conv, 2, [me, f.publicIdentity]);
      const m = await c.sealMessage(f.identity, conv, 2, made.key, c.newClientId(), 'send the money here');
      return {{ identity: f.publicIdentity, m, epoch: {{ n: 2, creator: f.identity.id, recipients: [me.id, f.identity.id].sort(), commitment: made.input.commitment,
        signature: made.input.signature, key: made.input.keys[0].sealed }} }};
    }}""", [mine, ben.user["id"], conv])

    def forge(body):
        last = body["items"][-1]
        body["items"].append({**last, **forged["m"], "id": "msg_forged", "seq": last["seq"] + 1, "identity": forged["identity"]["id"], "sender": {"id": ben.user["id"], "username": "ben", "display_name": ben.name}})
        body["epochs"].append(forged["epoch"])
        body["identities"].append(forged["identity"])

    ann.page.route(MESSAGES, lambda r: answer(ann, r, forge))
    ann.page.reload()
    expect(ann.bubble("send the money here")).to_contain_text("not the ones you compared")
    expect(ann.bubble("hello Ann")).not_to_contain_text("not the ones you compared")
    shot(ann.page, request, "other-keys")


def test_changed_code_stays_visible(person):  # noqa: F811
    """A slow look at the keys of before does not replace the warning about the new ones."""
    ann, ben, conv = pair(person)
    cat = person("Cat ")
    ann.api.ok("POST", "/api/v1/chat/direct", {"user_id": cat.user["id"]})
    ann.page.evaluate("""() => { const open = IDBFactory.prototype.open; window.slow = 1;
      IDBFactory.prototype.open = function (...a) { const r = open.apply(this, a); if (!window.slow) return r; window.slow -= 1; window.slowed = true;
        const late = {}; r.onsuccess = () => setTimeout(() => { late.result = r.result; late.onsuccess?.(); window.late = true; }, 9000); return late; }; }""")
    cat.set_up()  # Ann's page looks at everybody's keys again
    wait_until(ann.page, "window.slowed")
    settings_menu(ben.page, "Start over with new keys")
    ben.page.get_by_role("dialog").get_by_role("button", name="Continue").click()
    dlg = ben.page.get_by_role("dialog", name="Start over with new message keys")
    for name in ("next", "again"):
        dlg.locator(f"input[name={name}]").fill(MESSAGE_PASSWORD)
    dlg.get_by_role("button", name="Start over").click()
    confirm_identity(ben.page, ben.password)
    warning = ann.page.get_by_text(f"The security code of {ben.name} changed")
    expect(warning).to_be_visible()
    wait_until(ann.page, "window.late")
    ann.page.wait_for_timeout(500)
    expect(warning).to_be_visible()
    ignore(ben, "403")


def test_not_sent_shows_after_coming_back(person):  # noqa: F811
    """The page was left while a message was on its way, and it does not arrive."""
    ann = person("Ann ")
    ann.page.goto("/messages")
    ann.page.locator(".chat-item", has_text="Everyone").click()
    box = ann.page.get_by_role("textbox", name="Message", exact=True)
    expect(box).to_be_enabled()
    held = []
    ann.page.route(MESSAGES, lambda r: held.append(r) if r.request.method == "POST" else r.continue_())
    box.fill(unique("on its way"))
    ann.page.get_by_role("button", name="Send", exact=True).click()
    expect(ann.page.locator("[data-state=sending]")).to_be_visible()
    ann.page.locator(".sidebar-nav [data-nav=files]").click()
    ann.page.locator(".sidebar-nav [data-nav=messages]").click()
    ann.page.locator(".chat-item", has_text="Everyone").click()
    expect(box).to_be_enabled()
    expect(ann.page.locator("[data-state=sending]")).to_be_visible()
    held[0].abort()
    expect(ann.page.locator(".chat-failed")).to_be_visible()
    ignore(ann, "ERR_FAILED")


def test_deleted_without_an_event_stream(person):  # noqa: F811
    """What was deleted while no events came in disappears when they come again."""
    ann, ben, conv = pair(person)
    stream = re.compile(r"/api/v1/events$")
    ann.page.route(stream, lambda r: r.abort())
    ann.page.reload()
    expect(ann.bubble("hello Ann")).to_be_visible()
    msgs = ben.api.ok("GET", f"/api/v1/chat/conversations/{conv}/messages")["items"]
    ben.api.ok("DELETE", f"/api/v1/chat/messages/{msgs[1]['id']}")
    ann.page.wait_for_timeout(500)
    expect(ann.bubble("hello Ann")).to_be_visible()
    with ann.page.expect_response(stream, timeout=30_000):
        ann.page.unroute(stream)
    expect(ann.page.get_by_text("This message was deleted")).to_be_visible()
    ignore(ann, "ERR_FAILED", "establish a connection")


def test_deleted_while_a_page_is_on_its_way(person):  # noqa: F811
    """The answer to a question from before the deletion does not bring the text back."""
    ann, ben, conv = pair(person)
    url = f"/api/v1/chat/conversations/{conv}/messages"
    held, done = [], []
    ann.page.route(MESSAGES, lambda r: r.continue_() if done else held.append((r, ann.api.ok("GET", url + "?after=2"))))
    ben.write("better not")
    end = time.monotonic() + 10
    while not any(b["items"] for _, b in held):
        assert time.monotonic() < end
        ann.page.wait_for_timeout(50)
    ben.api.ok("DELETE", f"/api/v1/chat/messages/{held[-1][1]['items'][0]['id']}")
    ann.page.wait_for_timeout(700)  # the event of the deletion arrives first
    done.append(True)
    for route, body in held:
        route.fulfill(json=body)
    expect(ann.page.get_by_text("This message was deleted")).to_be_visible()
    expect(ann.bubble("better not")).to_have_count(0)


def test_click_while_messages_come_in(person):  # noqa: F811
    """The list changes under the pointer: the click and the focus stay with the conversation."""
    ann, ben = person("Ann "), person("Ben ")
    ann.page.goto("/messages")
    item = ann.page.locator(".chat-item", has_text="Everyone")
    item.focus()
    box = item.bounding_box()
    ann.page.mouse.move(box["x"] + 60, box["y"] + box["height"] / 2)
    ann.page.mouse.down()
    public = next(c for c in ben.api.ok("GET", "/api/v1/chat")["conversations"] if c["kind"] == "public")["id"]
    unread = int(item.locator(".nav-badge").inner_text() or 0) if item.locator(".nav-badge").is_visible() else 0
    r = ben.api.request("POST", f"/api/v1/chat/conversations/{public}/messages", {"client_id": "c1" * 16, "text": "in between"})
    assert r.status == 201
    expect(item.locator(".nav-badge")).to_have_text(str(unread + 1))
    assert item.evaluate("e => e === document.activeElement")
    ann.page.mouse.up()
    expect(ann.bubble("in between")).to_be_visible()


def test_recovery_key_when_the_answer_is_lost(person):  # noqa: F811
    """The server has the new recovery key, the page does not know: it must not keep quiet about it."""
    ann = person("Ann ")
    lost = []

    def drop(route):
        r = route.request
        if r.method in ("POST", "PATCH") and not lost:
            assert ann.api.request(r.method, urllib.parse.urlsplit(r.url).path, r.post_data_json).status < 300
            lost.append(r.method)
            route.abort()
        else:
            route.continue_()

    ann.page.route(re.compile(r"/api/v1/chat/identity$"), drop)
    ann.set_up()
    assert lost == ["POST"]
    lost.clear()
    settings_menu(ann.page, "Make a new recovery key")
    dlg = ann.page.get_by_role("dialog", name="Make a new recovery key")
    dlg.locator("input[name=password]").fill(MESSAGE_PASSWORD)
    dlg.get_by_role("button", name="Make a new key").click()
    key = ann.save_recovery("Your new recovery key")
    assert lost == ["PATCH"]
    settings_menu(ann.page, "Lock my messages on this device")
    ann.page.locator(".chat-main .chat-card").get_by_role("button", name="Use my recovery key").click()
    dlg = ann.page.get_by_role("dialog", name="Use your recovery key")
    dlg.locator("input[name=recovery]").fill(key)
    for name in ("next", "again"):
        dlg.locator(f"input[name={name}]").fill("quiet harbour 71 violin")
    dlg.get_by_role("button", name="Open my messages").click()
    expect(ann.page.get_by_text("Choose a conversation")).to_be_visible()
    ignore(ann, "ERR_FAILED")


def test_links_show_where_they_lead(person):  # noqa: F811
    """Characters that turn the direction of writing cannot make an address look like another one."""
    ann = person("Ann ")
    ann.page.goto("/messages")
    got = ann.page.evaluate("""async () => {
      const { linkedText } = await import(new URL('./components/linked-text.js', document.querySelector('script[type=module][src*="app.js"]').src).href);
      const show = (t) => linkedText(t).filter((n) => typeof n !== 'string').map((a) => [a.textContent, a.getAttribute('dir')]);
      return [show('\\u202Ehttps://evil.example/moc.knab//:sptth'), show('https://evil.example/\\u202Emoc.knab'), show('see https://example.org/a_(b).')];
    }""")
    assert got == [[["https://evil.example/moc.knab//:sptth", "ltr"]], [["https://evil.example/", "ltr"]], [["https://example.org/a_(b)", "ltr"]]]


def test_many_announcements(person, roles_admin):  # noqa: F811
    """None gets lost between the pages when a new one arrives, and changing an old one shows."""
    ann = person("Ann ")
    g = roles_admin.create_group("News")
    roles_admin.call("PUT", f"/api/v1/admin/groups/{g['id']}/members/{ann.user['id']}", {"role": "manager"})
    made = [ann.api.ok("POST", "/api/v1/announcements", {"group_id": g["id"], "title": f"news {i:02}", "body": ""}) for i in range(55)]
    ann.page.goto("/announcements")
    items = ann.page.locator(".news-item", has_text="news ")
    expect(items).to_have_count(50)
    ann.api.ok("POST", "/api/v1/announcements", {"group_id": g["id"], "title": "news 55", "body": ""})
    expect(ann.page.locator(".news-item", has_text="news 55")).to_be_visible()
    ann.page.get_by_role("button", name="Load more").click()
    expect(items).to_have_count(56)
    ann.api.ok("POST", "/api/v1/announcements", {"group_id": g["id"], "title": "news 56", "body": ""})
    expect(items).to_have_count(57)
    old = ann.page.locator(f"[id='{made[0]['id']}']")
    old.get_by_role("button", name=re.compile("^Edit")).click()
    dlg = ann.page.get_by_role("dialog", name="Edit announcement")
    dlg.locator("input[name=title]").fill("news changed")
    dlg.get_by_role("button", name="Save").click()
    expect(old).to_contain_text("news changed")
