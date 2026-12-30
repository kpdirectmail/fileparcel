package static

import "testing"

// A refresh that started while a folder was still opening (an upload into it
// ended) took the place of its first load, but not its duties: "Show" on the
// toast of an upload said "That item is no longer in this folder." of a file
// that was there, and when the refresh failed the page stayed on the loading
// placeholder for good.
func TestJSRefreshOvertakesFirstLoad(t *testing.T) {
	runJS(t, `
page.bootAs({ user: { id: 'usr_a', role: 'member' }, csrf: 'token-a' });
const { events } = await js('core/store.js');
const { toast } = await js('components/toast.js');
const files = await js('pages/files.js');
const list = await js('components/node-list.js');
const { emptyState } = await js('components/empty-state.js');
const node = (id, kind, parent) => ({ id, name: id, kind, parent_id: parent, space_id: 'spc_a', perm: 'owner', size: 1, updated_at: '2026-01-01T00:00:00Z' });
const items = [node('nod_1', 'file', 'nod_f'), node('nod_2', 'file', 'nod_f')];

/** Opens a page and refreshes it before its first list has arrived. */
const open = async (mount, refresh) => {
  let lists = 0;
  let slow;
  page.serve(({ path }) => {
    if (path.endsWith('/spaces')) return { body: [{ id: 'spc_a', kind: 'user', owner_user_id: 'usr_a', root_id: 'nod_r', perm: 'owner' }] };
    if (path.endsWith('/nod_f')) return { body: node('nod_f', 'folder', 'nod_r') };
    if (!/children|starred/.test(path)) return { body: [] };
    lists += 1;
    if (lists === 1) return new Promise((resolve) => { slow = () => resolve({ body: { items } }); });
    return new Promise((resolve) => { setTimeout(() => resolve(refresh()), 300); });
  });
  const root = document.createElement('div');
  document.body.appendChild(root);
  const ctx = { params: { nodeId: 'nod_f' }, query: {}, me: null, signal: new AbortController().signal };
  const mounted = mount(root, ctx);
  await page.settle(50);
  events.emit('files.changed', { folderId: 'nod_f' });
  await page.settle(350);
  slow(); // dropped: the second one is on the way
  const cleanup = await mounted;
  await page.settle(500);
  const seen = {
    lists,
    selected: root.querySelectorAll('[role="option"][aria-selected="true"]').map((x) => x.dataset.id),
    loading: !root.querySelector('.fv-loading').hidden,
    failed: /Could not/.test(root.textContent),
    toasts: document.body.querySelectorAll('.toast-msg').map((x) => x.textContent),
  };
  cleanup();
  root.remove();
  for (const x of document.body.querySelectorAll('.toast')) x.remove();
  return seen;
};
const starred = (root, ctx) => list.nodeListPage(root, ctx, {
  title: 'Starred', context: 'starred', columns: ['size'], sort: { key: 'name', desc: false }, sortKeys: ['name'],
  fetch: ({ signal }) => list.fetchPage('/starred', {}, signal), empty: () => emptyState({ icon: 'star', title: 'Nothing' }),
});
const fine = () => ({ body: { items } });
const broken = () => ({ status: 500, body: { error: { code: 'internal', message: 'broken' } } });

location.pathname = '/files/nod_f';
location.search = '?select=nod_2';
page.same('show an item', await open(files.mount, fine), { lists: 2, selected: ['nod_2'], loading: false, failed: false, toasts: [] });
location.search = '';
for (const [name, mount] of [['folder', files.mount], ['starred', starred]]) {
  const seen = await open(mount, broken);
  page.same(name + ' that cannot be read', [seen.lists, seen.failed], [2, true]);
}
`)
}

// A pasted screenshot is named after the time, but in UTC: east of Greenwich
// a file pasted in the morning carried the date of the day before.
func TestJSPastedImageHasLocalTime(t *testing.T) {
	t.Setenv("TZ", "XXX-14")
	runJS(t, `
globalThis.File = class { constructor(parts, name) { this.name = name; } };
const { renamePasted } = await js('upload/scan.js');
const p = (n) => String(n).padStart(2, '0');
const day = (d) => 'Pasted image ' + [d.getFullYear(), p(d.getMonth() + 1), p(d.getDate())].join('-') + ' ' + p(d.getHours());
const before = day(new Date());
const [{ name }] = renamePasted([{ name: 'image.png', type: 'image/png' }]);
if (![before, day(new Date())].includes(name.slice(0, before.length))) throw new Error(name + ', at ' + before);
if (!/^Pasted image \d{4}-\d\d-\d\d \d\d\.\d\d\.\d\d\.png$/.test(name)) throw new Error(name);
`)
}

// "1,000 GB" as a quota was taken as 1 GB: every comma was a decimal point.
func TestJSQuotaWithThousandsSeparator(t *testing.T) {
	runJS(t, `
page.bootAs({ user: { id: 'usr_a', role: 'owner' } });
const { parseSize } = await js('pages/admin/common.js');
const GB = 1024 ** 3;
for (const [text, want] of [['1.5 GB', 1.5 * GB], ['1,5 GB', 1.5 * GB], ['0,25g', GB / 4], ['1000 GB', 1000 * GB], ['1.500 GB', 1.5 * GB],
  ['1,000 GB', NaN], ['1,500', NaN], ['1,000,000', NaN], ['1,5,5', NaN], ['x', NaN], ['', null]]) {
  if (!Object.is(parseSize(text), want)) throw new Error(text + ': ' + parseSize(text));
}
`)
}
