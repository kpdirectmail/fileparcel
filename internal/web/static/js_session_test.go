package static

import "testing"

// GET /me leaves out what the account does not have (omitempty). Re-reading it
// after an administrator changed the role merged the answer into the old one:
// a new guest kept the personal space ("My files") of the former role, and a
// step-up window that had been closed stayed open, until the page was reloaded.
func TestJSRefreshDropsWhatIsGone(t *testing.T) {
	runJS(t, `
page.bootAs({ user: { id: 'usr_a' }, csrf: 'token-a' });
const { session, refreshMe, hasSpace } = await js('core/store.js');
session.value = {
  user: { id: 'usr_a', role: 'member', role_id: 'member', space_id: 'spc_a' }, csrf: 'token-a',
  space_id: 'spc_a', elevated_until: '2999-01-01T00:00:00Z', staff: false,
};
page.same('before', hasSpace(), true);
page.serve(() => ({ body: { user: { id: 'usr_a', role: 'guest', role_id: 'guest' }, csrf: 'token-a', groups: [], staff: false } }));
await refreshMe();
page.same('personal space', hasSpace(), false);
page.same('step-up', session.peek().elevated_until, undefined);
`)
}
