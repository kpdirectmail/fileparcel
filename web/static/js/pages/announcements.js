// @ts-check
/**
 * Announcements — /announcements (§13.2): notices for everybody or for one's groups, newest first. Seeing them here
 * marks them as read. Who may announce something somewhere (GET /announcements `targets`) gets a button for it.
 * @module pages/announcements
 */
import { h, icon } from '../core/dom.js';
import { api, ApiError, errorMessage } from '../core/api.js';
import { dateTime, relTime, date, toDate } from '../core/format.js';
import { effect } from '../core/store.js';
import { pageHeader } from '../components/page-header.js';
import { badge } from '../components/badge.js';
import { button, iconButton } from '../components/button.js';
import { confirm, dialog } from '../components/dialog.js';
import { field, select, toggle } from '../components/field.js';
import { form } from '../components/form.js';
import { emptyState } from '../components/empty-state.js';
import { linkedText } from '../components/linked-text.js';
import { skeleton } from '../components/progress.js';
import { toast } from '../components/toast.js';
import { alertEl } from './admin/common.js';
import { announcements, readAnnouncements, refreshAnnouncements } from '../chat/state.js';
import { nameOf } from '../chat/people-ui.js';
import { reconcile } from '../chat/conversation.js';

export const title = 'Announcements';

/** The last moment of a day picked in a date field, as the server wants it. @param {string} day yyyy-mm-dd */
const endOfDay = (day) => new Date(`${day}T23:59:59`).toISOString();

/** The value of a date field for a moment. @param {string} at */
function dayValue(at) {
  const d = toDate(at);
  return d ? [d.getFullYear(), d.getMonth() + 1, d.getDate()].map((n) => String(n).padStart(2, '0')).join('-') : '';
}

/**
 * Writes an announcement, or changes one.
 * @param {{group_id: string, name: string}[]} targets
 * @param {any} [a] core.Announcement to change
 * @param {(a: any) => void} [changed] gets it as it is now
 */
function editor(targets, a, changed) {
  const to = a ? null : select({ label: 'For', name: 'group_id', options: targets.map((t) => ({ value: t.group_id, label: t.name })), value: targets[0]?.group_id || '' });
  const f = form({
    fields: [
      to,
      field({ label: 'Title', name: 'title', required: true, maxlength: 120, value: a?.title || '', attrs: { dir: 'auto' } }),
      field({ label: 'Text', name: 'body', type: 'textarea', rows: 6, maxlength: 5000, value: a?.body || '', attrs: { dir: 'auto' } }),
      toggle({ label: 'Important', name: 'important', checked: !!a?.important, help: 'Shown at the top of every page until it was read.' }),
      field({ label: 'Show until', name: 'until', type: 'date', value: a?.expires_at ? dayValue(a.expires_at) : '', min: dayValue(new Date().toISOString()), help: 'Leave empty to keep it.' }),
    ].filter((x) => x !== null),
    submitLabel: a ? 'Save' : 'Publish',
    cancel: () => d.close(),
    onSubmit: async (v) => {
      /** @type {Record<string, any>} */
      const body = { title: v.title, body: v.body, important: v.important };
      if (v.until && !(a?.expires_at && dayValue(a.expires_at) === v.until)) body.expires_at = endOfDay(v.until);
      else if (!v.until && a?.expires_at) body.clear_expiry = true;
      try {
        if (a) changed?.(await api.patch(`/announcements/${encodeURIComponent(a.id)}`, body));
        else await api.post('/announcements', { ...body, group_id: v.group_id });
      } catch (err) {
        if (err instanceof ApiError && err.field === 'expires_at') f.controls.until.setError(err.message);
        else throw err;
        return;
      }
      toast.success(a ? 'Announcement changed' : 'Announcement published');
      d.close();
      refreshAnnouncements().catch(() => {});
    },
  });
  const d = dialog({ title: a ? 'Edit announcement' : 'New announcement', size: 'md', body: f.el });
  d.open();
}

/**
 * @param {HTMLElement} root
 * @param {import('../core/router.js').PageContext} ctx
 */
export function mount(root, ctx) {
  const create = button({ label: 'New announcement', icon: 'megaphone', variant: 'primary', onClick: () => editor(announcements.peek()?.targets || []) });
  create.hidden = true;
  const list = h('div', { class: 'news' }, skeleton(4, { rows: true }));
  const more = button({ label: 'Load more', size: 'sm', onClick: () => loadMore() });
  more.hidden = true;
  root.append(pageHeader({ title, subtitle: 'News for everybody here and for your groups.', actions: create }), list, h('div', { class: 'cluster load-more' }, more));

  /** Older ones, which the shared list does not hold. @type {any[]} */
  let rest = [];
  /** The first page as it was last. @type {any[]} */
  let first = [];
  /** Where "Load more" goes on. @type {string | null} null: after the first page */
  let cursor = null;
  /** What is shown, by id. @type {Map<string, {sig: string, el: HTMLElement}>} */
  let cards = new Map();
  /** Unread when the page was opened: they keep their mark until it is left. @type {Set<string>} */
  const fresh = new Set();

  /** @param {any} a */
  const card = (a) => h('article', { class: 'news-item', id: a.id, dataset: { important: a.important || null }, attrs: { 'aria-labelledby': `${a.id}-t` } },
    h('header', { class: 'news-head' },
      h('h2', { class: 'news-title', id: `${a.id}-t`, attrs: { dir: 'auto' }, text: a.title }),
      a.can_edit ? h('div', { class: 'news-tools' },
        iconButton({ icon: 'edit', label: `Edit “${a.title}”`, onClick: () => editor([], a, (now) => { rest = rest.map((x) => (x.id === now.id ? now : x)); draw(); }) }),
        iconButton({ icon: 'trash', label: `Delete “${a.title}”`, variant: 'danger', onClick: () => remove(a) })) : null),
    h('p', { class: 'news-meta' },
      fresh.has(a.id) ? badge({ text: 'New', kind: 'primary' }) : null,
      a.important ? badge({ text: 'Important', kind: 'warning', icon: 'alert-triangle' }) : null,
      badge({ text: a.group_name || 'Everyone', icon: a.group_id ? 'users' : 'globe' }),
      h('span', { attrs: { title: dateTime(a.created_at) }, text: `${a.author ? nameOf(a.author) : 'The server'} · ${relTime(a.created_at)}${a.updated_at ? ' · edited' : ''}` }),
      a.expires_at ? h('span', { text: `until ${date(a.expires_at)}` }) : null),
    a.body ? h('div', { class: 'news-body', attrs: { dir: 'auto' } }, linkedText(a.body)) : null);

  /** @param {any} a */
  async function remove(a) {
    if (!(await confirm({ title: 'Delete this announcement?', message: `“${a.title}” disappears for everybody.`, danger: true }))) return;
    try {
      await api.del(`/announcements/${encodeURIComponent(a.id)}`);
      rest = rest.filter((x) => x.id !== a.id);
      await refreshAnnouncements();
    } catch (err) {
      toast.error(err);
    }
  }

  /** @param {any[]} items */
  const markRead = (items) => {
    const ids = items.filter((a) => !a.read).map((a) => a.id);
    for (const id of ids) fresh.add(id);
    if (ids.length && document.visibilityState === 'visible') readAnnouncements(ids).catch(() => {});
  };

  async function loadMore() {
    const res = await api.get('/announcements', { query: { limit: 50, cursor: cursor ?? announcements.peek()?.next_cursor }, signal: ctx.signal });
    cursor = res.next_cursor || '';
    rest = rest.concat(res.items.filter((/** @type {any} */ a) => !rest.some((x) => x.id === a.id)));
    markRead(res.items);
    draw();
  }

  function draw() {
    const st = announcements.peek();
    if (!st) return;
    const shown = new Set(st.items.map((/** @type {any} */ a) => a.id));
    const items = st.items.concat(rest.filter((a) => !shown.has(a.id)));
    create.hidden = !st.targets.length;
    more.hidden = !(cursor ?? st.next_cursor);
    if (!items.length) {
      list.replaceChildren(emptyState({ icon: 'megaphone', title: 'No announcements', text: st.targets.length ? 'Tell everybody, or one of your groups, what they should know.' : 'News from the people who run this server and your groups appears here.' }));
      return;
    }
    // what did not change stays as it is, with the focus on its buttons
    /** @type {typeof cards} */
    const next = new Map();
    for (const a of items) {
      const sig = JSON.stringify([{ ...a, read: null }, fresh.has(a.id), relTime(a.created_at)]);
      const had = cards.get(a.id);
      next.set(a.id, had?.sig === sig ? had : { sig, el: card(a) });
    }
    cards = next;
    reconcile(list, [...next.values()].map((c) => c.el));
  }

  const stop = effect(() => {
    const st = announcements.value;
    if (!st) return;
    // new ones push the last of the first page out of it; ids are in the order of time
    const last = st.next_cursor;
    if (last) rest = first.filter((a) => a.id < last && !rest.some((x) => x.id === a.id)).concat(rest);
    first = st.items;
    markRead(st.items);
    draw();
  });
  const onVisible = () => { if (announcements.peek()) markRead(announcements.peek().items); };
  document.addEventListener('visibilitychange', onVisible);

  refreshAnnouncements().then(() => {
    const id = ctx.url.hash.slice(1);
    if (id && !ctx.signal.aborted) document.getElementById(id)?.scrollIntoView({ block: 'center' });
  }).catch((err) => {
    if (ctx.signal.aborted) return;
    list.replaceChildren(alertEl('danger', 'The announcements could not be loaded', errorMessage(err), button({ label: 'Retry', size: 'sm', onClick: () => refreshAnnouncements() })));
  });
  return () => {
    stop();
    document.removeEventListener('visibilitychange', onVisible);
  };
}
