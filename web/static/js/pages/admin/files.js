// @ts-check
/**
 * Admin → All files (/admin/files): every place files are kept — the public workspace, the group folders and each
 * person's files — with its size and a link that opens it. For built-in owners and admins, while "Administrators can
 * access all files" (auth.admin_can_access_files) is on; otherwise the page lists only what is theirs and says why.
 * What is locked with a password (DESIGN §7.9) stays closed to administrators too.
 *   GET /spaces                → Space[] (administrators: all of them; member = they belong to it themselves)
 *   GET /admin/settings        → whether the setting is on
 * @module pages/admin/files
 */
import { h, icon, replace, append } from '../../core/dom.js';
import { api, ApiError, itemsOf } from '../../core/api.js';
import { navigate } from '../../core/router.js';
import { bytes, plural } from '../../core/format.js';
import { spaces, spaceLabel } from '../../core/nodes.js';
import { badge } from '../../components/badge.js';
import { table } from '../../components/table.js';
import { field, select } from '../../components/field.js';
import { adminHeader, alertEl, debounce, errorPanel } from './common.js';

export const title = 'All files';

/** @typedef {import('../../core/nodes.js').Space} Space */

/** The setting that lets administrators open everyone's files. */
const ADMIN_FILES = 'auth.admin_can_access_files';

/**
 * The current value of a setting; undefined when it cannot be read.
 * @param {string} key
 * @returns {Promise<any>}
 */
async function settingValue(key) {
  try {
    return itemsOf(await api.get('/admin/settings', { handle: false })).find((s) => s.key === key)?.value;
  } catch {
    return undefined;
  }
}

/** @param {Space} s @returns {'public' | 'group' | 'user'} */
const kindOf = (s) => (s.public ? 'public' : s.kind === 'group' ? 'group' : 'user');
const KIND = {
  public: { icon: 'globe', text: 'Everyone' },
  group: { icon: 'users', text: 'Group' },
  user: { icon: 'user', text: 'Person' },
};

/**
 * @param {HTMLElement} root
 * @param {import('../../core/router.js').PageContext} ctx
 */
export async function mount(root, ctx) {
  adminHeader(root, {
    title,
    subtitle: 'Everyone’s files and all group folders. Opening someone else’s files is recorded in the audit log.',
  });
  const q = field({ label: 'Filter by name', hideLabel: true, type: 'search', placeholder: 'Filter by name', autocomplete: 'off' });
  const kind = select({
    label: 'Show', hideLabel: true, value: '',
    options: [{ value: '', label: 'Everything' }, { value: 'user', label: 'People' }, { value: 'group', label: 'Groups' }],
    onChange: () => draw(),
  });
  const count = h('span', { class: 'muted text-sm', attrs: { 'aria-live': 'polite' } });
  const note = h('div');
  append(root, note, h('div', { class: 'admin-toolbar' }, h('div', { class: 'admin-toolbar-search' }, q.el), kind.el, count));

  /** @type {Space[]} */
  let list = [];
  /** @param {Space} s */
  const href = (s) => `/files/${encodeURIComponent(s.root_id)}`;
  const t = table({
    caption: 'All files',
    loading: true,
    rowKey: 'id',
    onRowClick: (s) => { if (s.root_id) navigate(href(s)); },
    empty: 'Nothing matches.',
    columns: [
      {
        key: 'name',
        label: 'Name',
        render: (s) => h('a', { class: 'row-link space-link', href: href(s) },
          h('span', { class: 'access-icon', attrs: { 'aria-hidden': 'true' } }, icon(KIND[kindOf(s)].icon)),
          h('strong', { class: 'truncate', text: spaceLabel(s) }),
          s.member === false ? null : badge({ text: s.kind === 'user' ? 'You' : 'Yours too', kind: 'neutral' })),
      },
      { key: 'kind', label: 'Belongs to', hideBelow: 'sm', render: (s) => h('span', { class: 'muted', text: KIND[kindOf(s)].text }) },
      {
        key: 'used',
        label: 'Size',
        align: 'end',
        render: (s) => h('span', { class: 'tabular', attrs: { title: 'Includes earlier versions and the trash' }, text: bytes(s.used_bytes || 0) }),
      },
      {
        key: 'manage',
        label: 'Settings',
        srOnlyLabel: true,
        hideBelow: 'md',
        render: (s) => (s.kind === 'group'
          ? h('a', { href: `/admin/groups/${encodeURIComponent(s.group_id || '')}`, text: 'Group settings' })
          : h('a', { href: `/admin/users/${encodeURIComponent(s.owner_user_id || '')}`, text: 'Account' })),
      },
    ],
  });
  const slot = h('div', null, t.el);
  append(root, slot);

  function draw() {
    const needle = String(q.input.value).trim().toLowerCase();
    const want = String(kind.value() || '');
    const rows = list.filter((s) => (!want || s.kind === want) && (!needle || spaceLabel(s).toLowerCase().includes(needle)));
    t.setRows(rows);
    count.textContent = `${plural(rows.length, 'place')}, ${bytes(rows.reduce((n, s) => n + (s.used_bytes || 0), 0))}`;
  }
  q.input.addEventListener('input', debounce(draw, 120));

  const load = async () => {
    try {
      const [all, on] = await Promise.all([spaces({ fresh: true }), settingValue(ADMIN_FILES)]);
      if (ctx.signal.aborted) return;
      list = all;
      if (t.el.parentNode !== slot) replace(slot, t.el);
      replace(note, on === false
        ? alertEl('info', 'Only your own places are listed', '“Administrators can access all files” is turned off.',
          h('a', { class: 'btn btn--secondary btn--sm', href: '/admin/settings/auth', text: 'Open settings' }))
        : null);
      draw();
    } catch (err) {
      if (err instanceof ApiError && err.aborted) return;
      replace(slot, errorPanel(err, load));
    }
  };
  await load();
}
