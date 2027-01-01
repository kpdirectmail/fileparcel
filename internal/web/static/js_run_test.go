package static

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// runJS runs a script against the real modules of web/static/js in gjs, with
// the small DOM of testdata/dom.mjs: `page` is that module and `js(path)`
// imports one of ours. The script fails the test by throwing. Without gjs on
// the machine the test is skipped.
func runJS(t *testing.T, script string) {
	t.Helper()
	gjs, err := exec.LookPath("gjs")
	if err != nil {
		t.Skip("gjs is not installed")
	}
	dir, err := filepath.Abs("../../../web/static/js")
	if err != nil {
		t.Fatal(err)
	}
	dom, err := filepath.Abs("testdata/dom.mjs")
	if err != nil {
		t.Fatal(err)
	}
	src := "import * as page from 'file://" + dom + "';\n" +
		"import { exit } from 'system';\n" +
		"const js = (path) => import('file://" + dir + "/' + path);\n" +
		"try {\n" + script + "\n} catch (err) {\n  printerr(`${err}\\n${err.stack}`);\n  exit(1);\n}\n" +
		"print('done');\nexit(0);\n"
	file := filepath.Join(t.TempDir(), "test.mjs")
	if err := os.WriteFile(file, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, gjs, "-m", file).CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("done")) {
		t.Fatalf("gjs: %v\n%s", err, out)
	}
}

// Holding Ctrl/⌘+Backspace moved one file after another to the trash: the
// focus goes to the next file, and the repeated key was taken as a new one.
func TestJSHeldDeleteKeys(t *testing.T) {
	runJS(t, `
page.bootAs({ user: { id: 'usr_a' } });
const { fileView } = await js('components/file-view.js');
for (const [key, init] of [['Delete', {}], ['Backspace', { ctrlKey: true }], ['Backspace', { metaKey: true }]]) {
  const files = ['a', 'b', 'c', 'd'].map((x) => ({ id: x, name: x, kind: 'file', size: 1, updated_at: '2026-01-01T00:00:00Z' }));
  const trashed = [];
  const fv = fileView({ onDelete: (nodes) => {
    trashed.push(...nodes.map((n) => n.id));
    fv.setItems(fv.items().filter((n) => !trashed.includes(n.id)), { keepCursor: true });
  } });
  document.body.appendChild(fv.el);
  fv.setItems(files);
  fv.focusItem('a');
  for (const repeat of [false, true, true]) page.key(document.activeElement, key, { ...init, repeat });
  page.same(key + ' ' + JSON.stringify(init), trashed, ['a']);
  fv.el.remove();
}
`)
}

// A page loaded as one user stayed open while another user signed in on the
// same browser. api.js reloads it instead of sending its changes with the new
// user's token; re-reading /me (a server event, the settings pages, the check
// before a long upload) took the new token over all the same.
func TestJSPageOfAnotherAccount(t *testing.T) {
	runJS(t, `
page.bootAs({ user: { id: 'usr_a' }, csrf: 'token-a' });
const { api } = await js('core/api.js');
const { session, refreshMe } = await js('core/store.js');
const { ensureElevated } = await js('pages/admin/common.js');
const as = (id, csrf) => ({ user: { id }, csrf, elevated_until: '2999-01-01T00:00:00Z' });
let me = as('usr_a', 'token-a2');
page.serve(({ method, path, csrf }) => {
  if (path === '/api/v1/me') return { body: me };
  return csrf === me.csrf ? { body: {} } : { status: 403, body: { error: { code: 'csrf_invalid' } } };
});
session.value = as('usr_a', 'token-a');

// signed in again as the same user: the page goes on with the new token
await refreshMe();
page.same('same user', [page.visits, session.peek().csrf, await ensureElevated()], [[], 'token-a2', true]);
await api.post('/trash', { ids: ['nod_x'] });

// somebody else: the page reloads, and nothing is done with the other user's token
me = as('usr_b', 'token-b');
for (const [name, read] of [['refreshMe', refreshMe], ['ensureElevated', () => ensureElevated()]]) {
  page.visits.length = 0;
  page.requests.length = 0;
  page.same(name + ' returns', !!(await read()), false);
  page.same(name + ' reloads', page.visits, ['reload']);
  page.same(name + ' keeps the user', session.peek().user.id, 'usr_a');
  await api.post('/trash', { ids: ['nod_x'] }).catch(() => {});
  page.same(name + ' tokens', page.requests.map((r) => r.csrf).filter((x) => x === 'token-b'), []);
}
`)
}

// A lock that could not be read was taken for no lock: "Change password…" said
// that a locked file has no password any more, "Remove password…" and "Open
// with the password…" reported success, while the server was only unreachable.
func TestJSUnreadableLock(t *testing.T) {
	runJS(t, `
page.bootAs({ user: { id: 'usr_a' } });
const { changeLock, removeLock, openLock, ensureOpen } = await js('components/lock.js');
const file = () => ({ id: 'nod_x', name: 'x.pdf', kind: 'file', lock_id: 'lck_x', locked: true, lock_open: false });
const toasts = () => {
  const list = document.body.querySelectorAll('.toast');
  const texts = list.map((x) => x.textContent).join('|');
  for (const x of list) x.remove();
  return texts;
};
page.serve(() => { throw new Error('offline'); });
for (const [name, run] of [['change', changeLock], ['remove', removeLock], ['open', openLock], ['ensure', ensureOpen]]) {
  const n = file();
  page.same(name + ' result', await run(n), false);
  const said = toasts();
  if (!/Cannot reach the server/.test(said) || /no password/.test(said)) throw new Error(name + ' said: ' + said);
  page.same(name + ' leaves the item closed', n.lock_open, false);
}
// the server says that there is none
page.serve(() => ({ status: 404, body: { error: { code: 'not_found' } } }));
page.same('no lock', [await changeLock(file()), await removeLock(file()), await openLock(file())], [false, true, true]);
if (!/has no password any more/.test(toasts())) throw new Error('no word about the missing lock');
`)
}

// The activity list put the name into its phrase as a replacement pattern:
// "$&", "$$" and the like in a file name came out as something else.
func TestJSActivityNames(t *testing.T) {
	runJS(t, `
page.bootAs({ user: { id: 'usr_a' } });
const { describe } = await js('components/activity.js');
for (const name of ['US$$ 2026.xlsx', '$&.txt', "$'s notes.txt", 'a$`+"`"+`b']) {
  page.same(name, describe({ action: 'file.trash', target_name: name }).text, 'Moved “' + name + '” to the trash');
}
`)
}

// A wrong password for a folder or a link is recorded with the outcome
// "failure": the audit log said somebody "failed to enter a wrong password",
// and a lockout "was refused: was locked out".
func TestJSFailuresThatSayItThemselves(t *testing.T) {
	runJS(t, `
page.bootAs({ user: { id: 'usr_a' } });
const { describe } = await js('components/activity.js');
const { actionText } = await js('pages/admin/common.js');
page.same('1', actionText('file.lock_fail', 'failure'), 'entered a wrong password for');
page.same('2', actionText('share.password_fail', 'failure'), 'entered a wrong share password for');
page.same('3', actionText('chat.unlock_fail', 'failure'), 'entered a wrong message password');
page.same('4', actionText('auth.lockout', 'denied'), 'was locked out');
page.same('5', actionText('auth.login', 'failure'), 'failed to sign in');
page.same('6', actionText('group.delete', 'denied').replace('group', 'a group'), 'was not allowed to delete a group');
page.same('7', describe({ action: 'file.lock_fail', outcome: 'failure', target_name: 'x' }).text, 'Entered a wrong password for “x”');
`)
}

// Choosing another category starts a new load; when the one before it failed
// late, its error took the place of the list that had been loaded since.
func TestJSActivityLateError(t *testing.T) {
	runJS(t, `
page.bootAs({ user: { id: 'usr_a' } });
const { mount } = await js('pages/activity.js');
let lose;
page.serve(() => (lose ? { body: { items: [{ id: 'a1', at: new Date().toISOString(), action: 'file.trash', target_name: 'x.txt' }] } }
  : new Promise((_, reject) => { lose = () => reject(new Error('offline')); })));
const root = document.createElement('div');
document.body.appendChild(root);
const leave = mount(root, { signal: new AbortController().signal, params: {} });
await page.settle();
root.querySelectorAll('[role="tab"]').find((b) => b.textContent.includes('Files')).click();
await page.settle();
if (!root.textContent.includes('x.txt')) throw new Error('not loaded: ' + root.textContent);
lose();
await page.settle();
if (!root.textContent.includes('x.txt') || root.textContent.includes('Could not load')) throw new Error('the list was replaced: ' + root.textContent);
leave();
`)
}

// Saving the schedule sends the whole backup configuration. It was the one
// read when the page was opened: a recipient removed or added since (another
// administrator, another tab, the command line) came back or went away with
// "Backup schedule saved".
func TestJSBackupScheduleKeepsRecipients(t *testing.T) {
	runJS(t, `
page.bootAs({ user: { id: 'usr_a', role: 'owner' }, csrf: 'c' });
const { session } = await js('core/store.js');
session.value = { user: { id: 'usr_a', role: 'owner' } };
const { mount } = await js('pages/admin/backups.js');
let config = { enabled: true, schedule_meta: '', schedule_full: '', keep_last: 3, copy_to: '', encryption: 'x25519', recipients: ['age1own', 'age1lost'], has_identity: true, identity_recipient: 'age1own' };
let sent = null;
page.serve(({ method, path, body }) => {
  if (!path.startsWith('/api/v1/admin/backups/config')) return { body: { items: [] } };
  if (method === 'PUT') sent = body;
  return { body: config };
});
const root = document.createElement('div');
document.body.appendChild(root);
await mount(root, { signal: new AbortController().signal, params: {} });

config = { ...config, encryption: 'passphrase', recipients: ['age1own', 'age1new'] };
const keep = root.querySelector('input[name="keep_last"]');
keep.value = '9';
keep.closest('form').requestSubmit();
await page.settle();
page.same('what was sent', [sent?.keep_last, sent?.encryption, sent?.recipients, 'has_identity' in (sent || {})], [9, 'passphrase', ['age1own', 'age1new'], false]);
`)
}
