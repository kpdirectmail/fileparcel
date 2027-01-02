// @ts-check
/**
 * Home — /home (§13.2): the first page after signing in. An administrator chooses its blocks, their order, the title,
 * a text and the functions (settings home.*, Admin → Settings → Home screen); everybody sees their own things in
 * them. GET /home has the choice and the notifications the server knows of; unread messages, storage and warnings for
 * the staff are added here, from what the app reads anyway.
 * @module pages/home
 */
import { announce, h, icon } from '../core/dom.js';
import { api, ApiError, errorMessage, itemsOf } from '../core/api.js';
import { navigate } from '../core/router.js';
import { can, effect, events, session, untracked } from '../core/store.js';
import { bytes, dateTime, fileIcon, number, pct, plural, relTime } from '../core/format.js';
import { badge } from '../components/badge.js';
import { button } from '../components/button.js';
import { card } from '../components/card.js';
import { fileActions } from '../components/file-actions.js';
import { FUNCTIONS, SECTIONS } from '../components/home-parts.js';
import { linkedText } from '../components/linked-text.js';
import { pageHeader } from '../components/page-header.js';
import { skeleton } from '../components/progress.js';
import { toast } from '../components/toast.js';
import { alertEl, debounce, linkFor, onEvents } from './admin/common.js';
import { currentPrefs, refreshMe, savePrefs } from './settings/common.js';
import { announcements, chatState, messagesOn, newsOnPage, unreadAnnouncements, unreadMessages } from '../chat/state.js';
import { nameOf } from '../chat/people-ui.js';
import { adminItems, canUpload, navItem, startHref, teamFolders, triggerUpload } from '../nav.js';
import { pathAllowed } from '../routes.js';

export const title = 'Home';

/** How much of a list is shown. */
const MAX_NEWS = 3;
const MAX_FILES = 6;
const MAX_CHATS = 5;
const MAX_NOTICES = 6;
/** Storage above this share of the quota is worth a notification. */
const NEARLY_FULL = 0.9;
/** A page that comes back into view reads again what is older than this (ms). */
const STALE = 60_000;

/** GET /home as it was last: coming back shows it at once. @type {{user: string, page: any} | null} */
let last = null;

/** @typedef {{key: string, icon: string, text: import('../core/dom.js').Child, href?: string, at?: string, tone?: 'warning'}} Notice */

/** A name in a sentence: in quotes, with its own direction of writing. @param {string} s */
const named = (s) => h('bdi', { text: `“${s}”` });

/**
 * A notification of the server (core.HomeNotice) in words.
 * @param {any} n
 * @returns {Notice}
 */
function notice(n) {
  const at = String(n.at);
  const key = JSON.stringify(n);
  const where = n.share_title ? named(n.share_title) : n.name_hidden ? 'a locked folder' : n.node_name ? named(n.node_name) : `a ${n.node_kind === 'folder' ? 'folder' : 'file'} you can no longer open`;
  const times = n.count > 1 ? ` (${number(n.count)} times)` : '';
  switch (n.kind) {
    case 'upload':
      return { key, at, icon: 'inbox', href: n.node_id && n.node_kind === 'folder' ? `/files/${encodeURIComponent(n.node_id)}` : n.share_kind === 'request' ? '/requests' : '/links',
        text: [`${plural(n.files, 'file')} (${bytes(n.bytes)}) came in through ${n.share_kind === 'request' ? 'your file request' : 'your link'} ${typeof where === 'string' ? 'to ' : ''}`, where, n.who ? [' from ', h('bdi', { text: n.who })] : null] };
    case 'link_password':
      return { key, at, icon: 'alert-triangle', tone: 'warning', href: n.share_kind === 'request' ? '/requests' : '/links',
        text: [`Somebody entered a wrong password${times} for your ${n.share_kind === 'request' ? 'file request' : 'link'} to `, where] };
    case 'shared':
      return { key, at, icon: n.node_kind === 'folder' ? 'folder-shared' : 'share', href: n.node_kind === 'folder' ? `/files/${encodeURIComponent(n.node_id)}` : '/shared',
        text: [n.who ? h('bdi', { text: n.who }) : 'Somebody', ' shared ', named(n.node_name), ' with you'] };
    case 'lockout':
      return { key, at, icon: 'lock', tone: 'warning', href: '/settings/security', text: `Your account was locked for a while after failed sign-ins${times}` };
    case 'password_reset':
      return { key, at, icon: 'key', tone: 'warning', href: '/settings/security', text: 'An administrator set a new password for your account' };
    case 'mfa_reset':
      return { key, at, icon: 'shield', tone: 'warning', href: '/settings/security', text: 'An administrator removed your second sign-in step' };
    case 'passkey':
      return { key, at, icon: 'passkey', href: '/settings/security', text: ['The passkey ', named(n.name || 'Passkey'), ' was added to your account'] };
    case 'passkey_removed':
      return { key, at, icon: 'passkey', tone: 'warning', href: '/settings/security', text: [n.name ? ['The passkey ', named(n.name)] : 'A passkey', ' was removed from your account'] };
    case 'password_changed':
      return { key, at, icon: 'key', href: '/settings/security', text: `The password of your account was changed${times}` };
    case 'totp_added':
      return { key, at, icon: 'shield', href: '/settings/security', text: 'An authenticator app was set up for your account' };
    case 'totp_removed':
      return { key, at, icon: 'shield', tone: 'warning', href: '/settings/security', text: 'The authenticator app was turned off for your account' };
    case 'recovery_codes':
      return { key, at, icon: 'key', href: '/settings/security', text: 'New recovery codes were made for your account' };
    case 'message_keys':
      return { key, at, icon: 'lock', href: '/messages', text: 'New keys for private messages were made for your account' };
    case 'token':
      return { key, at, icon: 'terminal', href: '/settings/tokens', text: ['The API token ', named(n.name || 'Token'), ' was made for your account'] };
    default:
      return { key, at, icon: 'bell', text: 'Something happened in your account' };
  }
}

/** Unread messages, a line per conversation. They show no content: it is encrypted. @returns {Notice[]} */
function messageNotices() {
  const list = (messagesOn() && chatState.value?.conversations || []).filter((/** @type {any} */ c) => c.unread > 0 && !c.muted);
  /** @type {Notice[]} */
  const out = list.slice(0, MAX_CHATS).map((/** @type {any} */ c) => ({
    key: `chat-${c.id}-${c.unread}-${c.name}`, icon: 'message', href: `/messages/${encodeURIComponent(c.id)}`, at: c.last_at,
    text: [`${plural(c.unread, 'new message')} ${c.kind === 'direct' ? 'from' : 'in'} `, h('bdi', { text: c.name || 'Former account' })],
  }));
  if (list.length > MAX_CHATS) out.push({ key: `chats-${list.length}`, icon: 'message', href: '/messages', text: `New messages in ${plural(list.length - MAX_CHATS, 'more conversation')}` });
  return out;
}

/** @param {any} u GET /me/usage @returns {Notice[]} */
function storageNotices(u) {
  if (!u || !u.quota_bytes || u.used_bytes < NEARLY_FULL * u.quota_bytes) return [];
  const trash = u.trash_bytes > 0 && navItem('trash');
  return [{ key: `storage-${pct(u.used_bytes, u.quota_bytes)}`, icon: 'hard-drive', tone: 'warning', href: trash ? '/trash' : startFiles(),
    text: `Your storage is ${u.used_bytes >= u.quota_bytes ? 'full' : 'nearly full'}: ${bytes(u.used_bytes)} of ${bytes(u.quota_bytes)}${trash ? `. Emptying the trash frees ${bytes(u.trash_bytes)}` : ''}` }];
}

const startFiles = () => navItem('files')?.href || '/shared';

/** What the staff should look at. @param {string[]} warnings core.Dashboard.warnings @returns {Notice[]} */
const serverNotices = (warnings) => warnings.map((w) => {
  const link = linkFor(w);
  return { key: `server-${w}`, icon: 'server', tone: 'warning', text: w, href: link && pathAllowed(link.href) ? link.href : '/admin' };
});

/** @param {Notice} n */
const noticeRow = (n) => {
  const inner = [
    h('span', { class: 'home-row-icon', dataset: { tone: n.tone || null }, attrs: { 'aria-hidden': 'true' } }, icon(n.icon, { size: 18 })),
    h('span', { class: 'home-row-text' }, n.text),
    n.at ? h('time', { class: 'home-row-time', attrs: { datetime: n.at, title: dateTime(n.at) }, text: relTime(n.at) }) : null,
  ];
  return h('li', null, n.href ? h('a', { class: 'home-row', href: n.href }, inner) : h('div', { class: 'home-row' }, inner));
};

/** The tiles of the functions block that this account gets, in the chosen order. @param {string[]} ids */
function functions(ids) {
  /** @type {{key: string, label: string, icon: string, hint?: string, href?: string, run?: () => void, count?: number}[]} */
  const out = [];
  for (const id of ids) {
    const part = FUNCTIONS[id];
    if (!part) continue; // of a newer server
    if (id === 'upload') {
      if (canUpload.value) out.push({ key: id, ...part, run: () => triggerUpload('files') });
    } else if (id === 'teams') {
      for (const t of teamFolders.value) out.push({ key: `team-${t.id}`, label: t.name, icon: t.icon, hint: t.icon === 'globe' ? 'Open to everyone here' : part.hint, href: t.href });
    } else if (id === 'settings') out.push({ key: id, ...part, href: '/settings/profile' });
    else if (id === 'admin') {
      const first = adminItems()[0];
      if (first) out.push({ key: id, ...part, href: first.href });
    } else {
      const it = navItem(id);
      if (it) out.push({ key: id, ...part, href: it.href, count: id === 'messages' ? unreadMessages.value : id === 'announcements' ? unreadAnnouncements.value : 0 });
    }
  }
  return out;
}

/** @param {ReturnType<typeof functions>[number]} f */
function tile(f) {
  const inner = [
    h('span', { class: 'home-tile-icon', attrs: { 'aria-hidden': 'true' } }, icon(f.icon)),
    h('span', { class: 'home-tile-text' },
      h('span', { class: 'home-tile-label', attrs: { dir: 'auto' }, text: f.label }),
      f.hint ? h('span', { class: 'home-tile-hint', text: f.hint }) : null),
    f.count ? h('span', { class: 'nav-badge', attrs: { 'aria-label': `${f.count} unread` }, text: f.count > 99 ? '99+' : String(f.count) }) : null,
  ];
  return h('li', null, f.run
    ? h('button', { class: 'home-tile', attrs: { type: 'button' }, dataset: { fn: f.key }, on: { click: f.run } }, inner)
    : h('a', { class: 'home-tile', href: f.href, dataset: { fn: f.key } }, inner));
}

/** @param {any} a core.Announcement */
const newsRow = (a) => h('li', null, h('a', { class: 'home-news', href: `/announcements#${a.id}`, dataset: { important: a.important || null } },
  h('span', { class: 'home-news-head' },
    a.read ? null : badge({ text: 'New', kind: 'primary' }),
    a.important ? badge({ text: 'Important', kind: 'warning', icon: 'alert-triangle' }) : null,
    h('strong', { attrs: { dir: 'auto' }, text: a.title })),
  a.body ? h('span', { class: 'home-news-body', attrs: { dir: 'auto' }, text: a.body }) : null,
  h('span', { class: 'home-news-meta', attrs: { title: dateTime(a.created_at) }, text: `${a.group_name || 'Everyone'} · ${a.author ? nameOf(a.author) : 'The server'} · ${relTime(a.created_at)}` })));

/** Which announcements are shown: unread important ones, then unread ones, then the newest. @param {any[]} items */
export function pickNews(items) {
  const rank = (/** @type {any} */ a) => (a.read ? 2 : a.important ? 0 : 1);
  return items.map((a, i) => ({ a, i })).sort((x, y) => rank(x.a) - rank(y.a) || x.i - y.i).slice(0, MAX_NEWS).map((x) => x.a);
}

/** @param {string} href @param {string} label */
const more = (href, label) => h('a', { class: 'btn btn--ghost btn--sm', href }, h('span', { text: label }), icon('chevron-right'));

/** @param {string} text */
const nothing = (text) => h('p', { class: 'muted text-sm', text });

/**
 * @param {HTMLElement} root
 * @param {import('../core/router.js').PageContext} ctx
 */
export function mount(root, ctx) {
  if (!navItem('home')) {
    navigate(startHref(), { replace: true });
    return undefined;
  }
  const userId = () => String(session.peek()?.user?.id || '');
  /** @type {any} */
  let page = last?.user === userId() ? last.page : null;
  /** What else the blocks show; `failed` names what was asked for and did not come. @type {{usage: any, warnings: string[], recent: any[] | null, starred: any[] | null, failed: string[]}} */
  const data = { usage: null, warnings: [], recent: null, starred: null, failed: [] };
  let readAt = 0;
  /** Counts load(): an answer that comes after that of a later call is not used. */
  let calls = 0;
  /** All notifications, not only the first MAX_NOTICES. */
  let allNotices = false;
  /** The warnings take the server more than the rest: not with every file that changes. */
  let warnedAt = 0;

  const greeting = () => {
    const u = session.peek()?.user;
    return `Welcome, ${u?.display_name || u?.username || 'friend'}`;
  };
  const head = pageHeader({
    title: page?.title || greeting(),
    actions: can('settings.manage') ? h('a', { class: 'btn btn--secondary', href: '/admin/settings/home' }, icon('sliders'), h('span', { text: 'Customize' })) : null,
  });
  const heading = /** @type {HTMLElement} */ (head.querySelector('h1'));
  heading.setAttribute('dir', 'auto');
  const message = h('div', { class: 'home-message', hidden: true, attrs: { dir: 'auto' } });
  const problem = h('div');
  const blocks = h('div', { class: 'home-blocks' }, page ? null : skeleton(6));
  root.append(head, message, problem, blocks);

  /** The blocks on the page with the lists in them, so that the focus survives what does not change. @type {Map<string, {el: HTMLElement, body: HTMLElement, sig: string}>} */
  const made = new Map();

  const clear = button({
    label: 'Clear all', // also those behind "Show … more"
    size: 'sm',
    variant: 'ghost',
    icon: 'check',
    onClick: async () => {
      const newest = page?.notices?.[0]?.at;
      if (!newest) return;
      try {
        // Another device may have cleared later ones, which this page has not heard of: never back.
        await refreshMe();
        const before = String(currentPrefs().home_cleared_at || '');
        if (!(Date.parse(before) > Date.parse(newest))) await savePrefs({ home_cleared_at: newest });
        page = { ...page, notices: [] };
        draw();
        announce('Notifications cleared');
        made.get('notifications')?.el.focus({ preventScroll: true }); // the button is gone
        await load();
      } catch (err) {
        toast.error(err);
      }
    },
  });

  /** @type {Record<string, () => {el: HTMLElement, body: HTMLElement}>} */
  const frames = {
    announcements: () => frame('announcements', more('/announcements', 'All')),
    notifications: () => frame('notifications', clear),
    functions: () => frame('functions'),
    recent: () => frame('recent', more('/recent', 'All')),
    starred: () => frame('starred', more('/starred', 'All')),
    storage: () => frame('storage'),
  };
  /** @param {string} id @param {Node} [action] */
  function frame(id, action) {
    const body = h('div');
    const el = card({ title: SECTIONS[id].label, class: 'home-block', body, headerActions: action || undefined });
    el.dataset.block = id;
    el.tabIndex = -1;
    return { el, body };
  }

  /** @param {string} cls @param {Node[]} rows */
  const ul = (cls, rows) => h('ul', { class: cls, attrs: { role: 'list' } }, rows);

  /** Instead of what is not there (yet). @param {string} what @param {number} rows */
  const missing = (what, rows) => (data.failed.includes(what) ? nothing('This could not be loaded.') : skeleton(rows));

  /** @param {'recent' | 'starred'} what */
  const files = (what) => {
    const list = data[what];
    if (!list) return [missing(what, 3)];
    const act = fileActions({ context: 'recent', items: () => list, refresh: () => load() });
    return [list.length
      ? ul('home-rows', list.map((n) => h('li', null, h('button', { class: 'home-row', attrs: { type: 'button' }, on: { click: () => act.open(n) } },
        h('span', { class: 'home-row-icon', attrs: { 'aria-hidden': 'true' } }, icon(fileIcon(n), { size: 18 })),
        h('span', { class: 'home-row-text', attrs: { dir: 'auto' }, text: n.name }),
        h('time', { class: 'home-row-time', attrs: { datetime: n.updated_at, title: dateTime(n.updated_at) }, text: relTime(n.updated_at) })))))
      : nothing('Nothing here yet.')];
  };

  /** What each block holds: something that changes when the block must be built again, and how to build it. @type {Record<string, () => [any, () => Node[]]>} */
  const content = {
    announcements() {
      const st = announcements.value;
      const items = pickNews(st?.items || []);
      return [[!!st, items.map((a) => [a.id, a.title, a.body, a.read, a.important, a.group_name, a.updated_at, relTime(a.created_at)])], () => [!st ? skeleton(2) : items.length ? ul('home-rows', items.map(newsRow)) : nothing('No announcements.')]];
    },
    notifications() {
      const list = [...serverNotices(data.warnings), ...storageNotices(data.usage), ...messageNotices(), ...(page?.notices || []).map(notice)];
      clear.hidden = !page?.notices?.length;
      const shown = allNotices ? list : list.slice(0, MAX_NOTICES);
      return [[list.length, ...shown.map((n) => [n.key, n.at && relTime(n.at)])], () => [
        list.length ? ul('home-rows', shown.map(noticeRow)) : nothing('Nothing new.'),
        ...(shown.length < list.length ? [button({ label: `Show ${list.length - shown.length} more`, size: 'sm', variant: 'ghost', icon: 'chevron-down', onClick: () => showAll(shown.length) })] : []),
      ]];
    },
    functions() {
      const list = functions(page?.functions || []);
      return [list.map((f) => [f.key, f.label, f.href, f.count]), () => [list.length ? ul('home-tiles', list.map(tile)) : nothing('There is nothing here for your account.')]];
    },
    recent: () => [data.recent?.map((n) => [n.id, n.name, n.version_id, relTime(n.updated_at)]) || data.failed.includes('recent'), () => files('recent')],
    starred: () => [data.starred?.map((n) => [n.id, n.name, n.version_id, relTime(n.updated_at)]) || data.failed.includes('starred'), () => files('starred')],
    storage() {
      const u = data.usage;
      return [u ? [u.used_bytes, u.quota_bytes, u.trash_bytes] : data.failed.includes('usage'), () => [!u ? missing('usage', 2) : h('div', { class: 'stack-sm' },
        h('p', { text: u.quota_bytes ? `${bytes(u.used_bytes)} of ${bytes(u.quota_bytes)} used (${pct(u.used_bytes, u.quota_bytes)})` : `${bytes(u.used_bytes)} used` }),
        u.quota_bytes ? h('div', { class: 'progress', dataset: { kind: u.used_bytes >= NEARLY_FULL * u.quota_bytes ? 'danger' : null } },
          h('progress', { attrs: { max: u.quota_bytes, 'aria-label': 'Storage used' }, value: Math.min(u.used_bytes, u.quota_bytes) })) : null,
        u.trash_bytes ? h('p', { class: 'muted text-sm', text: `${bytes(u.trash_bytes)} of it in the trash` }) : null)]];
    },
  };

  /** @param {number} first the first of the rows that were not shown gets the focus */
  function showAll(first) {
    allNotices = true;
    draw();
    /** @type {HTMLElement | undefined} */ (made.get('notifications')?.body.querySelectorAll('li')[first]?.firstElementChild)?.focus();
  }

  /** Shows what is known. */
  function draw() {
    if (!page) return;
    const name = page.title || greeting();
    if (heading.textContent !== name) heading.textContent = name;
    if (message.dataset.text !== page.message) {
      message.dataset.text = page.message;
      message.replaceChildren(...linkedText(page.message));
      message.hidden = !page.message;
    }
    const wanted = page.sections.filter((/** @type {string} */ id) => content[id]);
    newsOnPage.value = wanted.includes('announcements');
    for (const id of wanted) {
      let b = made.get(id);
      if (!b) made.set(id, b = { ...frames[id](), sig: '' });
      const [what, build] = content[id]();
      const sig = JSON.stringify(what ?? null);
      if (b.sig !== sig) {
        b.sig = sig;
        b.body.replaceChildren(...build());
      }
    }
    const els = wanted.map((/** @type {string} */ id) => made.get(id)?.el);
    if (els.length !== blocks.children.length || els.some((/** @type {Element} */ el, /** @type {number} */ i) => el !== blocks.children[i])) blocks.replaceChildren(...els);
  }

  /** @param {string} path @param {Record<string, any>} [query] a part of the page that may fail without the rest */
  const part = (path, query) => api.get(path, { query, signal: ctx.signal, handle: false }).catch(() => null);

  async function load() {
    readAt = Date.now();
    const call = ++calls;
    try {
      const now = await api.get('/home', { signal: ctx.signal, handle: false });
      if (call !== calls) return;
      page = now;
      last = { user: userId(), page: now };
      problem.replaceChildren();
      untracked(draw);
      const has = (/** @type {string} */ id) => now.sections.includes(id);
      const warn = has('notifications') && can('system.view') && Date.now() - warnedAt > STALE;
      if (warn) warnedAt = Date.now();
      const [usage, dash, recent, starred] = await Promise.all([
        has('storage') || has('notifications') ? part('/me/usage') : null,
        warn ? part('/admin/dashboard') : null,
        has('recent') ? part('/recent', { limit: MAX_FILES }) : null,
        has('starred') ? part('/starred', { limit: MAX_FILES, sort: 'updated', desc: 1 }) : null,
      ]);
      if (ctx.signal.aborted || call !== calls) return;
      data.usage = usage || data.usage;
      if (!can('system.view')) data.warnings = [];
      else if (dash) data.warnings = (dash.warnings || []).filter(Boolean);
      data.recent = recent ? itemsOf(recent) : data.recent;
      data.starred = starred ? itemsOf(starred) : data.starred;
      data.failed = [!usage && has('storage') && 'usage', !recent && has('recent') && 'recent', !starred && has('starred') && 'starred'].filter((x) => typeof x === 'string');
      untracked(draw);
    } catch (err) {
      if (call !== calls || ctx.signal.aborted || (err instanceof ApiError && err.aborted)) return;
      if (!page) blocks.replaceChildren();
      problem.replaceChildren(alertEl('danger', 'The home screen could not be loaded', errorMessage(err), button({ label: 'Retry', size: 'sm', onClick: () => load() })));
    }
  }

  // What the blocks are made of besides GET /home; the session decides what is shown, like in the navigation.
  const stop = effect(() => {
    for (const s of [session, announcements, chatState, teamFolders, canUpload]) s.value;
    untracked(draw);
  });
  const again = debounce(load, 400);
  const off = onEvents(['files.changed', 'share.accessed', 'authz.changed', 'spaces.changed', 'sse.open'], again);
  const offSettings = events.on('settings.changed', (d) => {
    // switched off: app.js leaves the page
    if (Array.isArray(d?.keys) && !d.keys.includes('home.enabled') && d.keys.some((/** @type {string} */ k) => k.startsWith('home.'))) again();
  });
  const onVisible = () => { if (document.visibilityState === 'visible' && Date.now() - readAt > STALE) again(); };
  document.addEventListener('visibilitychange', onVisible);
  load();
  return () => {
    stop();
    newsOnPage.value = false;
    off();
    offSettings();
    again.cancel();
    document.removeEventListener('visibilitychange', onVisible);
  };
}
