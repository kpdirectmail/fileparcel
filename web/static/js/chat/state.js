// @ts-check
/**
 * What the whole app knows about messages and announcements: the list of conversations, the unread counts of the
 * navigation, and the important announcements shown as a banner. Loaded with the shell; the encryption (client.js,
 * crypto.js) only comes with the messages page. Server events carry no content, only what to read again.
 * @module chat/state
 */
import { h, icon, boot } from '../core/dom.js';
import { api, ApiError } from '../core/api.js';
import { session, signal, computed, effect, events } from '../core/store.js';
import { route } from '../core/router.js';

/** GET /chat (core.ChatState), null until it was read. @type {import('../core/store.js').Signal<any>} */
export const chatState = signal(null);
/** GET /announcements (core.AnnouncementList, the first page). @type {import('../core/store.js').Signal<any>} */
export const announcements = signal(null);

/** The page shows the unread important announcements itself (the home screen): no banner then. */
export const newsOnPage = signal(false);

/** Unread messages, without muted conversations. */
export const unreadMessages = computed(() => Number(chatState.value?.unread) || 0);
/** Unread announcements. */
export const unreadAnnouncements = computed(() => Number(announcements.value?.unread) || 0);

/** Whether people may write to each other on this server (messages.enabled). */
export const messagesOn = () => /** @type {any} */ ({ ...boot().features, ...session.peek()?.features }).messages !== false;

/**
 * One request at a time, and one more when something happened meanwhile.
 * @param {() => Promise<void>} run
 * @returns {() => Promise<void>}
 */
function coalesce(run) {
  /** @type {Promise<void> | null} */
  let active = null;
  let again = false;
  const go = () => {
    if (active) {
      again = true;
      return active;
    }
    active = (async () => {
      do {
        again = false;
        await run();
      } while (again);
    })().finally(() => { active = null; });
    return active;
  };
  return go;
}

/** Reads the conversations again. Rejects when that fails (the messages page shows why). */
export const refreshChat = coalesce(async () => {
  chatState.value = messagesOn() ? await api.get('/chat', { handle: false }) : null;
});

/** Reads the announcements again. */
export const refreshAnnouncements = coalesce(async () => {
  announcements.value = await api.get('/announcements', { query: { limit: 50 }, handle: false });
});

/** @param {Promise<void>} p a refresh nobody waits for: the next event or visit tries again */
const quietly = (p) => { p.catch((err) => { if (!(err instanceof ApiError)) console.error(err); }); };

/**
 * Marks announcements as read, here and on the server.
 * @param {string[]} ids
 */
export async function readAnnouncements(ids) {
  const list = announcements.peek();
  if (!ids.length || !list) return;
  const fresh = list.items.filter((/** @type {any} */ a) => ids.includes(a.id) && !a.read).length;
  announcements.value = { ...list, unread: Math.max(0, list.unread - fresh), items: list.items.map((/** @type {any} */ a) => (ids.includes(a.id) ? { ...a, read: true } : a)) };
  await api.post('/announcements/read', { ids }, { handle: false });
}

/**
 * Keeps both up to date and shows unread important announcements above the page (not where the page shows them).
 * @param {HTMLElement} banners
 */
export function startInbox(banners) {
  quietly(refreshChat());
  quietly(refreshAnnouncements());
  for (const topic of ['chat.message', 'chat.deleted', 'chat.read', 'chat.changed']) events.on(topic, () => quietly(refreshChat()));
  events.on('announcement.changed', () => quietly(refreshAnnouncements()));
  // events were missed while there was no stream; groups and rights come and go without an event of their own
  for (const topic of ['sse.open', 'authz.changed', 'spaces.changed']) {
    events.on(topic, () => {
      quietly(refreshChat());
      quietly(refreshAnnouncements());
    });
  }
  // messages.enabled reaches the app with GET /me (app.js), which the session then holds
  let on = messagesOn();
  effect(() => {
    session.value;
    if (messagesOn() === on) return;
    on = !on;
    quietly(refreshChat());
  });
  events.on('settings.changed', (d) => {
    if (Array.isArray(d?.keys) && d.keys.includes('messages.public_chat')) quietly(refreshChat());
  });

  const box = h('div', { class: 'stack-sm', hidden: true });
  banners.appendChild(box);
  effect(() => {
    const list = (announcements.value?.items || []).filter((/** @type {any} */ a) => a.important && !a.read);
    box.hidden = !list.length || route.value.path === '/announcements' || newsOnPage.value;
    box.replaceChildren(...list.slice(0, 2).map((/** @type {any} */ a) => h('div', { class: 'alert alert--warning', attrs: { role: 'status' } },
      icon('megaphone'),
      h('div', { class: 'alert-body' }, h('strong', { attrs: { dir: 'auto' }, text: a.title }), h('span', { text: a.group_name ? `Announcement in ${a.group_name}` : 'Announcement for everyone' })),
      h('a', { class: 'btn btn--secondary btn--sm', href: `/announcements#${a.id}`, text: 'Read' }))));
  });
}
