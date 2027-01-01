"""The encryption of private messages in real browsers (docs/ENCRYPTION.md §12): what the Go implementation of
internal/chat/chattest encrypted opens in js/chat/crypto.js, and every check refuses what was changed.

    FP_UI_UPDATE_VECTORS=1 tests/ui/run.sh test_messages_crypto.py

writes what this browser encrypts to testdata/chat_vectors.json, which the Go test (TestVectors) opens.
"""

from __future__ import annotations

import json
import os
import pathlib

import pytest

VECTORS = pathlib.Path(__file__).parent / "testdata" / "chat_vectors.json"

OPEN = """
async (v) => {
  const c = await import(new URL('../chat/crypto.js', document.querySelector('script[type=module][src]').src).href);
  const out = {};
  await c.checkIdentity(v.identity);
  for (const way of ['password', 'recovery']) {
    const lock = v[way + '_lock'];
    const secret = way === 'password' ? await c.passwordSecret(v.password.normalize('NFD'), lock.kdf) : await c.recoverySecret(v.recovery.toLowerCase().replaceAll('-', ' '));
    if (c.toBase64(secret.proof) !== lock.proof) throw new Error(way + ': another proof');
    const { identity } = await c.unlockKeys(secret, v.identity, lock.wrapped);
    const key = await c.openEpoch(identity, v.conversation, v.epoch, v.identity);
    out[way] = await c.openMessage(v.conversation, key, v.message, v.identity);
    if (identity.dh.extractable || identity.sig.extractable || key.extractable) throw new Error('a key can be exported');
  }
  return out;
}
"""

MAKE = """
async ({ user, conversation, password, text }) => {
  const c = await import(new URL('../chat/crypto.js', document.querySelector('script[type=module][src]').src).href);
  const made = await c.createIdentity(user);
  const kdf = c.newKDF();
  const recovery = c.newRecoveryKey();
  const { key, input } = await c.createEpoch(made.identity, conversation, 3, [made.publicIdentity]);
  const m = await c.sealMessage(made.identity, conversation, 3, key, c.newClientId(), text);
  return {
    password, recovery, identity: { ...made.publicIdentity, created_at: '2027-01-01T00:00:00Z' },
    password_lock: await c.lockKeys(await c.passwordSecret(password, kdf), made.publicIdentity.id, made.scalars, kdf),
    recovery_lock: await c.lockKeys(await c.recoverySecret(recovery), made.publicIdentity.id, made.scalars),
    conversation,
    epoch: { n: 3, creator: made.identity.id, recipients: [made.identity.id], commitment: input.commitment, signature: input.signature, key: input.keys[0].sealed, created_at: '2027-01-01T00:00:00Z' },
    message: { id: '', seq: 0, ...m, identity: made.identity.id, created_at: '2027-01-01T00:00:00Z' },
    text,
  };
}
"""

# Everything an attacker on the server could change, one at a time. Each has to be refused.
REFUSE = """
async (v) => {
  const c = await import(new URL('../chat/crypto.js', document.querySelector('script[type=module][src]').src).href);
  const secret = await c.recoverySecret(v.recovery);
  const { identity: me } = await c.unlockKeys(secret, v.identity, v.recovery_lock.wrapped);
  const other = await c.createIdentity('usr_other');
  const flip = (b64, at) => { const b = c.fromBase64(b64); b[at < 0 ? b.length + at : at] ^= 1; return c.toBase64(b); };
  const key = await c.openEpoch(me, v.conversation, v.epoch, v.identity);
  const e = v.epoch, m = v.message, p = other.publicIdentity;
  const both = [v.identity, p];
  const foreign = await c.createEpoch(other.identity, v.conversation, e.n, both); // sealed to me by somebody outside
  const mine = foreign.input.keys.find((k) => k.identity === me.id).sealed;
  const tries = {
    'keys of another account': () => c.checkIdentity({ ...v.identity, user_id: 'usr_other' }),
    'another key under the same id': () => c.checkIdentity({ ...v.identity, dh: p.dh }),
    'the id of somebody else': () => c.checkIdentity(v.identity, 'usr_other'),
    'a wrong password': async () => c.unlockKeys(await c.passwordSecret('wrong', v.password_lock.kdf), v.identity, v.password_lock.wrapped),
    'a bundle for other keys': () => c.unlockKeys(secret, { ...p }, v.recovery_lock.wrapped),
    'few rounds': () => c.passwordSecret(v.password, { ...v.password_lock.kdf, iterations: 1000 }),
    'an epoch of another conversation': () => c.openEpoch(me, 'cnv_other', e, v.identity),
    'an epoch with another number': () => c.openEpoch(me, v.conversation, { ...e, n: e.n + 1 }, v.identity),
    'one more recipient': () => c.openEpoch(me, v.conversation, { ...e, recipients: [...e.recipients, p.id] }, v.identity),
    'a changed commitment': () => c.openEpoch(me, v.conversation, { ...e, commitment: flip(e.commitment, 0) }, v.identity),
    'a changed key': () => c.openEpoch(me, v.conversation, { ...e, key: flip(e.key, -1) }, v.identity),
    'an epoch made by an outsider': () => c.openEpoch(me, v.conversation, { ...e, creator: p.id, key: mine, commitment: foreign.input.commitment, signature: foreign.input.signature }, p),
    'an epoch signed by somebody else': () => c.openEpoch(me, v.conversation, { ...e, recipients: [me.id, p.id], key: mine, commitment: foreign.input.commitment, signature: foreign.input.signature }, v.identity),
    'a message in another conversation': () => c.openMessage('cnv_other', key, m, v.identity),
    'a message with another number': () => c.openMessage(v.conversation, key, { ...m, epoch: m.epoch + 1 }, v.identity),
    'a message with another id': () => c.openMessage(v.conversation, key, { ...m, client_id: '0'.repeat(32) }, v.identity),
    'a changed text': () => c.openMessage(v.conversation, key, { ...m, ciphertext: flip(m.ciphertext, 20) }, v.identity),
    'a message in the name of somebody else': () => c.openMessage(v.conversation, key, { ...m, identity: p.id }, p),
    'a changed signature': () => c.openMessage(v.conversation, key, { ...m, signature: flip(m.signature, 5) }, v.identity),
    'a security code about other keys under the same id': () => c.securityCode({ ...v.identity, dh: p.dh, sig: p.sig }, p),
    'the key of another epoch': () => c.openMessage(v.conversation, foreign.key, m, v.identity),
  };
  const wrong = [];
  for (const [name, run] of Object.entries(tries)) {
    try { await run(); wrong.push(name); } catch (err) { if (err.name !== 'ChatCryptoError') wrong.push(`${name}: ${err}`); }
  }
  // both sides see the same code; other keys give another one
  const a = (await c.securityCode(v.identity, p)).join(' '), b = (await c.securityCode(p, v.identity)).join(' ');
  if (a !== b || !/^(\\d{5} ){11}\\d{5}$/.test(a)) wrong.push('security code ' + a + ' / ' + b);
  if (a === (await c.securityCode(v.identity, (await c.createIdentity('usr_other')).publicIdentity)).join(' ')) wrong.push('the security code does not depend on the keys');
  return wrong;
}
"""


@pytest.fixture
def crypto_page(new_page):
    page, watch = new_page()
    page.goto("/login")
    yield page
    watch.assert_clean()


def vectors() -> dict:
    return json.loads(VECTORS.read_text())


def test_opens_what_go_encrypted(crypto_page):
    v = vectors()["go"]
    assert crypto_page.evaluate(OPEN, v) == {"password": v["text"], "recovery": v["text"]}


def test_opens_what_a_browser_encrypted(crypto_page):
    """Made here, or by another browser before: keys move between Chromium, Firefox and WebKit."""
    made = crypto_page.evaluate(MAKE, {"user": "usr_0000000000000000000000vect", "conversation": "cnv_0000000000000000000000vect",
                                       "password": "pässword of a browser", "text": "Hello from a browser 👋"})
    if os.environ.get("FP_UI_UPDATE_VECTORS"):
        VECTORS.write_text(json.dumps({**vectors(), "js": made}, indent=1, ensure_ascii=False) + "\n")
    for v in (made, vectors()["js"]):
        assert crypto_page.evaluate(OPEN, v) == {"password": v["text"], "recovery": v["text"]}


def test_refuses_what_was_changed(crypto_page):
    assert crypto_page.evaluate(REFUSE, vectors()["go"]) == []
