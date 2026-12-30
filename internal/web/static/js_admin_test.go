package static

import "testing"

// The search box of the audit log waits a moment before it asks. Left in that
// moment, the page wrote its own address over the one of the next page: a
// reload, a bookmark or "Copy address" then led back to the audit log.
func TestJSAuditSearchKeepsNextAddress(t *testing.T) {
	runJS(t, `
globalThis.IntersectionObserver = class { observe() {} disconnect() {} };
page.bootAs({ user: { id: 'usr_a', role: 'owner' } });
page.serve(() => ({ body: { items: [] } }));
const audit = await js('pages/admin/audit.js');
const urls = [];
history.replaceState = (_state, _title, url) => { urls.push(url); };
const open = async () => {
  const root = document.createElement('div');
  document.body.appendChild(root);
  const page = new AbortController();
  const cleanup = await audit.mount(root, { params: {}, query: {}, me: null, signal: page.signal });
  const q = root.querySelector('input[type="search"]');
  q.value = 'anna';
  q.dispatchEvent(new Event('input', { bubbles: true }));
  return () => { page.abort(); cleanup(); root.remove(); };
};
let leave = await open();
await page.settle(400);
page.same('staying', urls, ['/admin/audit?q=anna']);
leave();
urls.length = 0;
leave = await open();
leave();
await page.settle(400);
page.same('leaving', urls, []);
`)
}

// Domain names under an internationalized ending (.рф is .xn--p1ai) are fine
// for the server and for Let's Encrypt, but the ACME setup of the Certificates
// page called them invalid.
func TestJSACMEInternationalDomain(t *testing.T) {
	runJS(t, `
page.bootAs({ user: { id: 'usr_a', role: 'owner' } });
const saved = [];
page.serve(({ method, path, body }) => {
  if (method === 'PATCH') { saved.push(body['acme.domains']); return { body: { restart_required: [] } }; }
  if (path.endsWith('/admin/settings')) return { body: { items: [{ key: 'acme.dns_credentials', is_set: true }, { key: 'acme.email', value: 'a@example.com' }] } };
  return { body: path.endsWith('/admin/certs') ? {} : { items: [] } };
});
const certs = await js('pages/admin/certificates.js');
const root = document.createElement('div');
document.body.appendChild(root);
await certs.mount(root, { params: {}, query: {}, me: null, signal: new AbortController().signal });
const setup = async (domain) => {
  [...root.querySelectorAll('button')].find((b) => b.textContent.includes('Set up')).click();
  await page.settle(50);
  const form = document.body.querySelector('form');
  form.querySelector('textarea[name="domains"]').value = domain;
  form.querySelector('input[name="apply"]').checked = false;
  form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await page.settle(50);
  const told = form.textContent.includes('is not a valid domain name');
  [...document.body.querySelectorAll('dialog button, .dialog button')].find((b) => b.textContent === 'Cancel')?.click();
  await page.settle(300);
  return told;
};
page.same('refused', [await setup('files.example.123'), await setup('files.xn--e1afmkfd.xn--p1ai')], [true, false]);
page.same('saved', saved, [['files.xn--e1afmkfd.xn--p1ai']]);
`)
}
