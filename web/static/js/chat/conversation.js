// @ts-check
/**
 * One open conversation: header, messages, composer.
 *
 *   const c = conversation({id, userId, identity, own, onLoaded});  parent.append(c.el);  c.destroy();
 *
 * Messages are loaded in pages and kept by id; the server's events only say that something happened, and the page then
 * asks for what came after the last message it has. What was written but not sent yet stays at the end, with the
 * reason and a way to try again.
 * @module chat/conversation
 */
import { h, icon, announce } from '../core/dom.js';
import { api, ApiError, errorMessage } from '../core/api.js';
import { events } from '../core/store.js';
import { dayLabel, time, dateTime, toDate, plural } from '../core/format.js';
import { button, iconButton } from '../components/button.js';
import { menu, contextMenu } from '../components/menu.js';
import { confirm } from '../components/dialog.js';
import { copyText } from '../components/copy-field.js';
import { linkedText } from '../components/linked-text.js';
import { spinner } from '../components/progress.js';
import { toast } from '../components/toast.js';
import { alertEl } from '../pages/admin/common.js';
import { Channel, MAX_TEXT, NewReaderError, accept, newClientId, trust } from './client.js';
import { refreshChat } from './state.js';
import { avatar, membersDialog, nameOf, securityCodeDialog } from './people-ui.js';

/** @typedef {import('./client.js').Message} Message */
/** @typedef {{clientId: string, text: string, readers: string[], state: 'sending' | 'failed', error: string}} Unsent readers: the message keys shown as readers when it was written or tried again */

/** Messages of one person within this time form a block. */
const BLOCK_MS = 5 * 60_000;
/** How close to the end counts as reading the newest messages (px). */
const NEAR = 80;
/** The on-screen keyboard takes at least this much height (see components/dialog.js). */
const KEYBOARD_MIN = 200;

/** What was typed but not sent, by conversation. In memory only: nothing private is stored in the clear. @type {Map<string, string>} */
const drafts = new Map();
/** What could not be sent, by conversation: a visit to another page must not lose it. @type {Map<string, Unsent[]>} */
const unsent = new Map();
/** Draws the open conversation again, by its id: what is on its way may have been written on a visit before. @type {Map<string, () => void>} */
const views = new Map();

/** Somebody signed out or locked their messages: nothing of theirs stays in this page. */
export function dropDrafts() {
  drafts.clear();
  unsent.clear();
}

/** Make the children of parent exactly nodes, touching as few as possible (selection and focus survive). @param {HTMLElement} parent @param {Node[]} nodes */
export function reconcile(parent, nodes) {
  /** @type {ChildNode | null} */
  let at = parent.firstChild;
  for (const n of nodes) {
    if (n === at) at = at.nextSibling;
    else parent.insertBefore(n, at);
  }
  while (at) {
    const next = at.nextSibling;
    at.remove();
    at = next;
  }
}

/**
 * @param {{id: string, userId: string, identity: import('./crypto.js').Identity | null, own: import('./crypto.js').PublicIdentity | null, encrypted: boolean, onGone: () => void}} o
 *   identity: null for the public chat; onGone: the conversation is not there any more
 */
export function conversation(o) {
  const channel = new Channel(o.id, o.userId, o.identity);
  /** One's own public keys, when they are the ones this browser uses: for the security code. */
  const own = o.identity && o.own?.id === o.identity.id ? o.own : null;
  const abort = new AbortController();
  /** @type {Map<string, Message>} */
  const messages = new Map();
  /** Deleted ones: a page that was on its way at that moment may still have their text. @type {Set<string>} */
  const deleted = new Set();
  /** @param {Message} m */
  const keep = (m) => messages.set(m.id, deleted.has(m.id) ? { ...m, text: '', error: '', deleted: true } : m);
  const outbox = unsent.get(o.id) || [];
  unsent.set(o.id, outbox);
  /** The last message that was fetched in order; what I sent myself does not count, others may have been faster. */
  let cursor = 0;
  let oldest = 0;
  let older = false;
  let readUpTo = 0;
  /** Where "New messages" goes: the reading position when the conversation was opened. */
  let newFrom = 0;
  let blocked = '';
  /** The message keys of everybody the page shows as readers now. @type {string[]} */
  let shownReaders = [];
  let destroyed = false;

  // ---- elements ----
  const titleEl = h('h2', { class: 'chat-title', attrs: { dir: 'auto' } });
  const subEl = h('p', { class: 'chat-sub' });
  const faceEl = h('span', { class: 'chat-face' });
  const head = h('header', { class: 'chat-head' }, faceEl, h('div', { class: 'chat-head-text' }, titleEl, subEl),
    iconButton({ icon: o.encrypted ? 'shield-check' : 'info', label: o.encrypted ? 'Who can read this' : 'About the public chat', onClick: () => { showMembers(); } }),
    iconButton({ icon: 'more-vertical', label: 'Conversation options', onClick: (e) => openMenu(/** @type {HTMLElement} */ (e.currentTarget)) }));
  const notices = h('div', { class: 'chat-notices' });
  const olderBtn = button({ label: 'Show earlier messages', size: 'sm', variant: 'ghost', onClick: () => loadOlder() });
  const list = h('ol', { class: 'chat-log', attrs: { role: 'log', 'aria-label': 'Messages', 'aria-busy': 'true' } });
  const scroller = h('div', { class: 'chat-scroll', attrs: { tabindex: '0', role: 'region', 'aria-label': 'Conversation' } }, h('div', { class: 'chat-older', hidden: true }, olderBtn), list);
  const olderRow = /** @type {HTMLElement} */ (scroller.firstElementChild);
  const toEnd = button({ label: 'New messages', icon: 'arrow-down', size: 'sm', variant: 'primary', class: 'chat-to-end', onClick: () => scrollToEnd() });
  toEnd.hidden = true;
  const input = h('textarea', {
    class: 'chat-input',
    value: drafts.get(o.id) || '',
    // autocomplete: browsers write what is typed into other fields to the disk, to restore the page
    attrs: { rows: 1, maxlength: MAX_TEXT, placeholder: 'Write a message', 'aria-label': 'Message', dir: 'auto', enterkeyhint: 'enter', autocomplete: 'off' },
    on: { input: onInput, keydown: onKey, focus: fitKeyboard, blur: () => window.setTimeout(fitKeyboard, 0) },
  });
  const sendBtn = iconButton({ icon: 'send', label: 'Send', variant: 'primary', onClick: () => { submit(); } });
  const composer = h('div', { class: 'chat-compose' }, input, sendBtn);
  const el = h('section', { class: 'chat-pane', attrs: { 'aria-label': 'Conversation' } }, head, notices, h('div', { class: 'chat-body' }, scroller, toEnd), composer);

  // ---- rendering ----
  /** @type {Map<string, {sig: string, el: HTMLElement}>} */
  let nodes = new Map();
  /** @param {string} key @param {string} sig what the element shows @param {() => HTMLElement} make */
  const keyed = (/** @type {Map<string, {sig: string, el: HTMLElement}>} */ next, key, sig, make) => {
    const had = nodes.get(key);
    const entry = had && had.sig === sig ? had : { sig, el: make() };
    next.set(key, entry);
    return entry.el;
  };

  /** @param {string} id of a user */
  const memberName = (id) => {
    if (id === o.userId) return 'You';
    const m = (channel.detail?.members || []).find((x) => x.id === id) || [...messages.values()].find((x) => x.sender?.id === id)?.sender;
    return m ? nameOf(m) : [...channel.identities.values()].find((x) => x.user_id === id && x.name)?.name || '';
  };

  /**
   * Who can read along from a new key on, and who no longer.
   * @param {string[] | undefined} a the readers before @param {string[] | undefined} b and after
   * @returns {string[]}
   */
  function keyChange(a, b) {
    if (!a || !b) return [];
    const user = (/** @type {string} */ id) => channel.identities.get(id)?.user_id || '';
    const came = b.filter((id) => !a.includes(id)).map(user);
    const left = a.filter((id) => !b.includes(id)).map(user);
    const out = [];
    for (const u of came) {
      const name = memberName(u) || 'Somebody';
      if (left.includes(u) && u) out.push(u === o.userId ? 'You set up new message keys' : `${name} set up new message keys`);
      else out.push(`${name} can read from here on`);
    }
    for (const u of left) if (!u || !came.includes(u)) out.push(`${memberName(u) || 'Somebody who left'} can no longer read new messages`);
    return out;
  }

  /** @param {string} text */
  const line = (text) => h('li', { class: 'chat-line' }, h('span', { text }));

  /** @param {Message} m */
  const mayDelete = (m) => !m.deleted && (m.sender?.id === o.userId || channel.detail?.access === 'moderate');

  /** @param {Message} m @param {boolean} first of its block */
  function messageEl(m, first) {
    const own = m.sender?.id === o.userId;
    const body = m.deleted
      ? h('p', { class: 'chat-text muted', text: 'This message was deleted' })
      : m.error
        ? h('p', { class: 'chat-text chat-text--bad' }, icon('alert-triangle', { size: 16 }), h('span', { text: `This message could not be checked: ${m.error}.` }))
        : h('p', { class: 'chat-text', attrs: { dir: 'auto' } }, linkedText(m.text.length > MAX_TEXT ? `${m.text.slice(0, MAX_TEXT)}…` : m.text));
    const doubt = m.otherKeys && !m.deleted ? h('p', { class: 'chat-text chat-text--bad' }, icon('alert-triangle', { size: 16 }), h('span', { text: 'Signed with message keys that are not the ones you compared.' })) : null;
    const bubble = h('div', { class: 'chat-bubble' }, body, doubt, h('time', { class: 'chat-time', attrs: { datetime: m.at, title: dateTime(m.at) }, text: time(m.at) }));
    const items = () => [
      m.text ? { label: 'Copy text', icon: 'copy', onClick: () => copyText(m.text, 'Message') } : null,
      mayDelete(m) ? { label: 'Delete for everybody', icon: 'trash', danger: true, onClick: () => remove(m) } : null,
    ].filter((i) => i !== null);
    const more = items().length ? iconButton({ icon: 'more-horizontal', label: 'Message options', size: 'sm', class: 'chat-more', onClick: (e) => { menu({ anchor: /** @type {HTMLElement} */ (e.currentTarget), items: items(), title: 'Message' }); } }) : null;
    if (more) contextMenu(bubble, (e) => (e.target instanceof Element && e.target.closest('a') ? null : items()), { title: () => 'Message' });
    return h('li', { class: 'chat-msg', dataset: { own: own || null, first: first || null, id: m.id } },
      first && !own && channel.detail?.kind !== 'direct' ? h('div', { class: 'chat-from' }, avatar(nameOf(m.sender)), h('span', { attrs: { dir: 'auto' }, text: nameOf(m.sender) })) : null,
      first && own ? h('span', { class: 'sr-only', text: 'You' }) : null,
      first && !own && channel.detail?.kind === 'direct' ? h('span', { class: 'sr-only', text: nameOf(m.sender) }) : null,
      h('div', { class: 'chat-row' }, bubble, more));
  }

  /** @param {Unsent} u */
  function unsentEl(u) {
    return h('li', { class: 'chat-msg', dataset: { own: true, first: true, state: u.state } },
      h('div', { class: 'chat-row' }, h('div', { class: 'chat-bubble' },
        h('p', { class: 'chat-text', attrs: { dir: 'auto' }, text: u.text }),
        h('span', { class: 'chat-time', text: u.state === 'sending' ? 'Sending…' : 'Not sent' }))),
      u.state === 'failed' ? h('div', { class: 'chat-failed', attrs: { role: 'alert' } },
        h('span', { text: u.error }),
        button({
          label: 'Try again', size: 'sm', variant: 'ghost',
          onClick: () => {
            if (blocked) return;
            u.readers = shownReaders;
            deliver(u);
          },
        }),
        button({
          label: 'Discard', size: 'sm', variant: 'ghost',
          onClick: () => {
            outbox.splice(outbox.indexOf(u), 1);
            draw();
          },
        })) : null);
  }

  function draw() {
    const atEnd = nearEnd();
    /** @type {Map<string, {sig: string, el: HTMLElement}>} */
    const next = new Map();
    const out = [];
    /** @type {Message | null} */
    let prev = null;
    let day = '';
    let marked = false;
    for (const m of [...messages.values()].sort((a, b) => a.seq - b.seq)) {
      const at = toDate(m.at) || new Date();
      const label = dayLabel(at);
      let split = false;
      if (label !== day) {
        day = label;
        split = true;
        out.push(keyed(next, `day-${at.toDateString()}`, label, () => h('li', { class: 'chat-day' }, h('span', { text: label }))));
      }
      if (prev && prev.epoch !== m.epoch) {
        for (const [i, text] of keyChange(channel.recipients.get(prev.epoch), channel.recipients.get(m.epoch)).entries()) {
          split = true;
          out.push(keyed(next, `key-${m.epoch}-${i}`, text, () => line(text)));
        }
      }
      if (!marked && newFrom && m.seq > newFrom && m.sender?.id !== o.userId) {
        marked = true;
        if (prev) {
          split = true;
          out.push(keyed(next, 'new', '', () => h('li', { class: 'chat-new' }, h('span', { text: 'New messages' }))));
        }
      }
      const first = split || !prev || prev.sender?.id !== m.sender?.id || at.getTime() - (toDate(prev.at)?.getTime() || 0) > BLOCK_MS;
      out.push(keyed(next, m.id, `${first}|${m.deleted}|${m.error}|${m.otherKeys}|${nameOf(m.sender)}|${channel.detail?.access}`, () => messageEl(m, first)));
      prev = m;
    }
    // who will read the next message shows before it is written
    if (prev && o.encrypted && channel.detail) {
      for (const text of keyChange(channel.recipients.get(prev.epoch), channel.readers().map((p) => p.id))) out.push(keyed(next, `next-${text}`, text, () => line(text)));
    }
    for (const u of outbox) out.push(keyed(next, `out-${u.clientId}`, `${u.state}|${u.error}`, () => unsentEl(u)));
    if (!out.length) out.push(keyed(next, 'empty', '', () => h('li', { class: 'chat-empty' }, h('p', { text: 'No messages yet' }), h('p', { class: 'muted text-sm', text: o.encrypted ? 'What you write here is encrypted before it leaves your browser.' : 'Everybody in the public workspace can read what is written here.' }))));
    nodes = next;
    reconcile(list, out);
    olderRow.hidden = !older;
    if (atEnd) scrollToEnd();
  }

  // ---- scrolling and reading ----
  const nearEnd = () => scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < NEAR;
  function scrollToEnd() {
    scroller.scrollTop = scroller.scrollHeight;
    toEnd.hidden = true;
  }
  function markRead() {
    if (destroyed || cursor <= readUpTo || document.visibilityState !== 'visible' || !nearEnd()) return;
    const seq = cursor;
    readUpTo = seq;
    api.patch(channel.path, { read_seq: seq }, { handle: false }).catch(() => { if (readUpTo === seq) readUpTo = seq - 1; });
  }
  scroller.addEventListener('scroll', () => {
    if (!nearEnd()) return;
    toEnd.hidden = true;
    markRead();
  }, { passive: true });

  // ---- loading ----
  /** @param {{items: Message[]}} page */
  const add = (page) => {
    for (const m of page.items) keep(m);
    for (const u of [...outbox]) if (page.items.some((m) => m.clientId === u.clientId)) outbox.splice(outbox.indexOf(u), 1);
  };

  async function start() {
    try {
      const d = await channel.load(abort.signal);
      const page = await channel.messages({ signal: abort.signal });
      if (destroyed) return;
      readUpTo = d.read_seq;
      newFrom = d.unread ? d.read_seq : 0;
      add(page);
      older = page.more;
      oldest = page.items[0]?.seq || 0;
      cursor = Math.max(d.last_seq, page.items.at(-1)?.seq || 0);
      await drawHead();
      draw();
      scrollToEnd();
      (/** @type {HTMLElement | null} */ (list.querySelector('.chat-new')))?.scrollIntoView({ block: 'center' });
      markRead();
      if (!blocked && matchMedia('(pointer: fine)').matches) input.focus({ preventScroll: true });
    } catch (err) {
      if (destroyed || (err instanceof ApiError && err.aborted)) return;
      if (err instanceof ApiError && err.status === 404) {
        o.onGone();
        return;
      }
      list.replaceChildren(h('li', null, alertEl('danger', 'This conversation could not be loaded', errorMessage(err), button({ label: 'Retry', size: 'sm', onClick: () => start() }))));
      setBlocked('The conversation is not loaded.');
    } finally {
      list.removeAttribute('aria-busy');
    }
  }

  async function loadOlder() {
    const page = await channel.messages({ before: oldest, signal: abort.signal });
    if (destroyed) return;
    const from = scroller.scrollHeight - scroller.scrollTop;
    add(page);
    older = page.more;
    oldest = page.items[0]?.seq || oldest;
    draw();
    scroller.scrollTop = scroller.scrollHeight - from;
  }

  /** @type {Promise<void> | null} */
  let syncing = null;
  let syncAgain = false;
  /** Fetches what came after the last message. */
  function sync() {
    syncAgain = true;
    syncing ??= (async () => {
      try {
        while (syncAgain && !destroyed) {
          syncAgain = false;
          const page = await channel.messages({ after: cursor, limit: 200, signal: abort.signal });
          if (destroyed) return;
          const fresh = page.items.filter((m) => !messages.has(m.id) && m.sender?.id !== o.userId);
          const atEnd = nearEnd();
          add(page);
          cursor = Math.max(cursor, page.items.at(-1)?.seq || 0);
          draw();
          if (fresh.length) {
            toEnd.hidden = atEnd;
            const m = fresh[fresh.length - 1];
            announce(`${nameOf(m.sender)}: ${m.text.slice(0, 200)}`);
          }
          if (page.more) syncAgain = true;
          markRead();
        }
      } catch (err) {
        if (err instanceof ApiError && err.status === 404) o.onGone();
        // otherwise the next event, or the stream coming back, tries again
      } finally {
        syncing = null;
      }
    })();
    return syncing;
  }

  /** After a time without events: who is here now, what was written, and which messages were deleted. */
  async function catchUp() {
    reload();
    await sync();
    const from = Math.min(...[...messages.values()].map((m) => m.seq));
    try {
      let before = 0;
      for (let more = true; more;) {
        const page = await channel.messages({ limit: 200, ...(before ? { before } : {}), signal: abort.signal });
        if (destroyed) return;
        for (const m of page.items) if (messages.has(m.id)) keep(m);
        before = page.items[0]?.seq || 0;
        more = page.more && before > from;
      }
      draw();
    } catch { /* the next time the stream opens */ }
  }

  // ---- header, notices ----
  /** @param {string} why nothing can be written, '' when it can */
  function setBlocked(why) {
    blocked = why;
    input.disabled = !!why;
    input.placeholder = why || 'Write a message';
    sendBtn.disabled = !!why || !input.value.trim();
  }

  let heads = 0;
  async function drawHead() {
    const d = channel.detail;
    if (!d) return;
    const my = ++heads;
    titleEl.textContent = d.name || 'Former account';
    faceEl.replaceChildren(d.kind === 'direct' ? avatar(d.name || '?') : h('span', { class: 'avatar', attrs: { 'aria-hidden': 'true' } }, icon(d.kind === 'group' ? 'users' : 'globe', { size: 18 })));
    const members = d.members || [];
    subEl.replaceChildren(icon(d.encrypted ? 'lock' : 'globe', { size: 12 }),
      h('span', { text: !d.encrypted ? 'Public chat' : d.kind === 'direct' ? 'End-to-end encrypted' : `End-to-end encrypted · ${plural(members.length, 'member')}` }));
    const box = [];
    let why = d.access === 'read' ? 'You can read here, but not write.' : '';
    const others = members.filter((m) => m.id !== o.userId);
    const missing = others.filter((m) => !m.identity);
    if (d.kind === 'direct' && !d.partner) why = 'This account does not exist any more.';
    else if (d.kind === 'direct' && !others.length) why = 'This account is not active at the moment.';
    else if (d.kind === 'direct' && missing.length) {
      why = `Waiting for ${nameOf(missing[0])}`;
      box.push(alertEl('info', `${nameOf(missing[0])} has not set up private messages yet`, 'You can write as soon as they have chosen a message password. They see in their messages that you want to write to them.'));
    } else if (missing.length) {
      const names = missing.slice(0, 3).map(nameOf).join(', ') + (missing.length > 3 ? ` and ${missing.length - 3} more` : '');
      box.push(h('p', { class: 'chat-note' }, icon('info', { size: 16 }), h('span', { text: `${names} cannot read along yet: no message password. They can read what is written after they chose one.` })));
    }
    for (const m of others) {
      if (!m.identity) continue;
      const state = await trust(o.userId, m.identity);
      if (!state.startsWith('changed')) continue;
      const compared = state === 'changed-verified';
      if (compared && !why) why = `Check the security code of ${nameOf(m)} first`;
      const { identity } = m;
      box.push(alertEl(compared ? 'danger' : 'warning', `The security code of ${nameOf(m)} changed`,
        compared ? 'You compared the old one. Most likely they started over after losing their message password, but it could also be somebody reading along. Ask them, and compare the new code.' : 'Most likely they started over after losing their message password. If you want to be sure, compare the code.',
        h('div', { class: 'cluster' },
          button({ label: 'Compare', size: 'sm', onClick: async () => { if (own && (await securityCodeDialog(o.userId, own, m))) await drawHead(); } }),
          button({ label: compared ? 'Write anyway' : 'OK', size: 'sm', variant: 'ghost', onClick: async () => { await accept(o.userId, identity, false); await drawHead(); } }))));
    }
    if (destroyed || my !== heads) return; // somebody's keys changed meanwhile: that is drawn by who came later
    notices.replaceChildren(...box);
    shownReaders = members.flatMap((m) => (m.identity ? [m.identity.id] : []));
    setBlocked(why);
    composer.hidden = d.access === 'read';
    if (d.access === 'read') notices.append(h('p', { class: 'chat-note' }, icon('info', { size: 16 }), h('span', { text: why })));
  }

  async function reload() {
    try {
      await channel.load(abort.signal);
      if (destroyed) return;
      await drawHead();
      draw();
    } catch (err) {
      if (!destroyed && err instanceof ApiError && err.status === 404) o.onGone();
    }
  }

  async function showMembers() {
    await reload();
    if (channel.detail && !destroyed) await membersDialog({ me: o.userId, own, detail: channel.detail, onVerified: () => { drawHead(); } });
  }

  /** @param {HTMLElement} anchor */
  function openMenu(anchor) {
    const d = channel.detail;
    if (!d) return;
    const partner = d.kind === 'direct' ? (d.members || []).find((m) => m.id !== o.userId && m.identity) : null;
    menu({
      anchor,
      align: 'end',
      title: d.name,
      items: [
        partner && own ? { label: 'Security code', icon: 'shield-check', onClick: async () => { if (await securityCodeDialog(o.userId, own, partner)) drawHead(); } } : null,
        {
          label: d.muted ? 'Count unread messages again' : 'Mute',
          icon: d.muted ? 'bell' : 'bell-off',
          onClick: async () => {
            try {
              d.muted = (await api.patch(channel.path, { muted: !d.muted })).muted;
              toast.success(d.muted ? 'Muted: new messages here are not counted any more' : 'New messages here are counted again');
            } catch (err) {
              toast.error(err);
            }
          },
        },
      ].filter((i) => i !== null),
    });
  }

  /** @param {Message} m */
  async function remove(m) {
    const own = m.sender?.id === o.userId;
    const ok = await confirm({ title: 'Delete this message?', message: own ? 'It is removed for everybody in this conversation.' : `The message of ${nameOf(m.sender)} is removed for everybody. This is recorded in the audit log.`, danger: true });
    if (!ok) return;
    try {
      await api.del(`/chat/messages/${encodeURIComponent(m.id)}`);
      gone(m.id);
    } catch (err) {
      toast.error(err);
    }
  }

  /** @param {string} id of a deleted message */
  function gone(id) {
    deleted.add(id);
    const m = messages.get(id);
    if (!m || m.deleted) return;
    keep(m);
    draw();
  }

  // ---- writing ----
  function onInput() {
    drafts.set(o.id, input.value);
    sendBtn.disabled = !!blocked || !input.value.trim();
    input.style.setProperty('height', 'auto');
    input.style.setProperty('height', `${input.scrollHeight + 2}px`);
  }

  /** @param {KeyboardEvent} e */
  function onKey(e) {
    // on a phone the key makes a new line, and the button sends
    if (e.key !== 'Enter' || e.shiftKey || e.isComposing || !matchMedia('(pointer: fine)').matches) return;
    e.preventDefault();
    submit();
  }

  function submit() {
    const text = input.value.trim();
    if (!text || blocked) return;
    input.value = '';
    onInput();
    /** @type {Unsent} */
    const u = { clientId: newClientId(), text, readers: shownReaders, state: 'sending', error: '' };
    outbox.push(u);
    newFrom = 0;
    draw();
    scrollToEnd();
    input.focus({ preventScroll: true });
    deliver(u);
  }

  /** One after the other, so that messages arrive in the order they were written. @type {Promise<void>} */
  let queue = Promise.resolve();
  /** @param {Unsent} u */
  function deliver(u) {
    u.state = 'sending';
    draw();
    queue = queue.then(async () => {
      try {
        const m = await channel.send(u.text, u.clientId, u.readers);
        const i = outbox.indexOf(u);
        if (i >= 0) outbox.splice(i, 1);
        if (destroyed) {
          views.get(o.id)?.();
          return;
        }
        if (!messages.has(m.id)) keep(m);
        draw();
        scrollToEnd();
        sync(); // in case the event stream is down, and for what others wrote in between
      } catch (err) {
        u.state = 'failed';
        u.error = errorMessage(err);
        if (destroyed) {
          views.get(o.id)?.();
          return;
        }
        if (err instanceof NewReaderError) await drawHead();
        draw();
        if (nearEnd()) scrollToEnd();
      }
    });
    return queue;
  }

  // ---- on-screen keyboard ----
  /** While the keyboard is up, the conversation fits into what is left, and the tab bar makes room. */
  function fitKeyboard() {
    const vv = window.visualViewport;
    if (!vv || !matchMedia('(pointer: coarse)').matches) return;
    const loss = Math.round(window.innerHeight - vv.height);
    const up = document.activeElement === input && loss >= KEYBOARD_MIN && vv.scale < 1.05;
    if (up === el.hasAttribute('data-kb') && el.style.getPropertyValue('--chat-kb') === `${up ? loss : 0}px`) return;
    const atEnd = nearEnd();
    el.toggleAttribute('data-kb', up);
    el.style.setProperty('--chat-kb', `${up ? loss : 0}px`);
    if (up) window.scrollTo(0, 0);
    if (atEnd) scrollToEnd();
  }

  // ---- events ----
  const mine = (/** @type {any} */ d) => d?.conversation === o.id;
  const off = [
    events.on('chat.message', (d) => { if (mine(d)) sync(); }),
    events.on('chat.deleted', (d) => { if (mine(d)) gone(d.message); }),
    events.on('chat.changed', (d) => { if (mine(d) || d?.kind === 'keys') reload(); }),
    events.on('authz.changed', () => { reload(); }),
    events.on('sse.open', () => { if (channel.detail) catchUp(); }),
  ];
  const onVisible = () => markRead();
  document.addEventListener('visibilitychange', onVisible);
  window.visualViewport?.addEventListener('resize', fitKeyboard);

  const redraw = () => { if (channel.detail) draw(); };
  views.set(o.id, redraw);

  setBlocked('Loading…');
  list.append(h('li', { class: 'chat-empty' }, spinner()));
  start().then(() => { if (!destroyed) onInput(); });

  return {
    el,
    destroy() {
      destroyed = true;
      abort.abort();
      for (const f of off) f();
      document.removeEventListener('visibilitychange', onVisible);
      window.visualViewport?.removeEventListener('resize', fitKeyboard);
      if (!outbox.length) unsent.delete(o.id);
      if (views.get(o.id) === redraw) views.delete(o.id);
      refreshChat().catch(() => {});
    },
  };
}
