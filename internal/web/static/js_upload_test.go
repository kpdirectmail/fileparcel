package static

import "testing"

// A file, or the whole upload, is canceled while the request that completes
// the file is on its way. An error that comes back then is about something the
// user gave up and must not bring it back as "failed": one such file kept the
// rest of the upload waiting for a "Skip", and a canceled upload was listed as
// one that broke.
func TestJSCanceledUploadStaysCanceled(t *testing.T) {
	runJS(t, `
page.bootAs({ user: { id: 'usr_a' } });
const { Engine } = await js('upload/engine.js');
const picked = ['a.bin', 'b.bin'].map((name) => ({ name, size: 20, lastModified: 1000 }));
const files = picked.map((f, i) => ({ relPath: f.name, size: 20, mtime: 1000, ref: 'f' + i, id: 'upf_' + i }));
for (const [what, status, cancel, want] of [
  ['one file', 409, (b) => b.items[0].cancel(), ['done', ['canceled', 'done']]],
  ['the upload', 507, (b) => b.cancel(), ['canceled', ['canceled', 'done']]],
]) {
  let answer = () => {};
  const slow = new Promise((resolve) => { answer = resolve; });
  page.serve(async (req) => {
    if (req.method === 'GET') return { body: { state: 'open', part_size: 10, small_max: 1, files: files.map((f) => ({ id: f.id, client_ref: f.ref, state: 'uploading', part_count: 2, parts_done: [0, 1] })) } };
    if (req.method === 'DELETE') {
      answer({ status, body: { error: { code: 'x', message: 'refused' } } });
      await page.settle(5);
      return { status: 204 };
    }
    return req.path.endsWith('/uploads/upf_0/complete') ? slow : { body: { state: 'done' } };
  });
  const engine = new Engine();
  let ended = 0;
  engine.onBatchEnd(() => { ended += 1; });
  const b = await engine.resumeSaved({ id: 'upb_1', folderId: 'nod_1', files }, picked);
  await page.settle();
  page.same(what + ': completing', b.items.map((it) => it.completing), [true, false]);
  await cancel(b);
  await page.settle();
  page.same(what, [b.state, b.items.map((it) => it.state)], want);
  page.same(what + ': ended', ended, 1);
}
`)
}
