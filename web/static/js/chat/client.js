// @ts-check
/**
 * Private messages between this page and the server: one's own keys (set up, unlock, change), reading and writing in
 * a conversation. Loaded by the messages page; the counters of the navigation live in chat/state.js.
 *
 * What a conversation shows is checked here before anything is displayed: that public keys belong to the account they
 * are shown for, who made a conversation key and for whom, who signed a message. See docs/ENCRYPTION.md §12.
 * @module chat/client
 */
import { api, ApiError } from '../core/api.js';
import * as c from './crypto.js';
import { loadKeys, saveKeys, forgetKeys, loadSeen, saveSeen } from './store.js';

/** @typedef {import('./crypto.js').PublicIdentity} PublicIdentity */
/** @typedef {import('./crypto.js').Identity} Identity */
/** @typedef {{id: string, username: string, display_name?: string, role?: string, identity?: PublicIdentity}} Member */
/** @typedef {{id: string, kind: 'public' | 'group' | 'direct', name: string, partner?: Member, access: string, encrypted: boolean, last_seq: number, last_at?: string, read_seq: number, unread: number, muted: boolean, members?: Member[], epoch?: import('./crypto.js').Epoch}} Conversation */
/** @typedef {{id: string, seq: number, clientId: string, sender?: Member, at: string, text: string, error: string, deleted: boolean, epoch: number}} Message a message as it is shown: `error` says why `text` is missing */

export const CHANGED = 'The messages were set up again somewhere else. Reload the page.';

/** Most characters of a message (the server refuses more in the public chat and cannot count in the others). */
export const MAX_TEXT = 4000;

// ------------------------------------------------------------------------------------------------- one's own keys

/** Runs when the keys in this browser changed. @type {Set<() => void>} */
const listeners = new Set();

/**
 * The opened keys, when this browser has those the account uses now.
 * @param {string} userId @param {PublicIdentity | null} current from GET /chat
 * @returns {Promise<Identity | null>}
 */
export async function openedKeys(userId, current) {
  const k = await loadKeys(userId);
  if (!k || !current) return null;
  if (k.id === current.id) return k;
  await forgetKeys(); // replaced on another device
  return null;
}

/**
 * Makes message keys for the account.
 * @param {string} userId @param {string} password @param {{replace?: string, keep: boolean}} o
 * @returns {Promise<{identity: Identity, recovery: string}>}
 */
export async function setUp(userId, password, o) {
  const made = await c.createIdentity(userId);
  const kdf = c.newKDF();
  const recovery = c.newRecoveryKey();
  const id = made.publicIdentity.id;
  await api.post('/chat/identity', {
    id,
    dh: made.publicIdentity.dh,
    sig: made.publicIdentity.sig,
    password: await c.lockKeys(await c.passwordSecret(password, kdf), id, made.scalars, kdf),
    recovery: await c.lockKeys(await c.recoverySecret(recovery), id, made.scalars),
    ...(o.replace ? { replace: o.replace } : {}),
  });
  await saveKeys(made.identity, o.keep);
  return { identity: made.identity, recovery };
}

/** @typedef {{password: string} | {recovery: string}} Secret what somebody typed */

/** @param {Secret} s @param {import('./crypto.js').KDF} kdf */
async function secretOf(s, kdf) {
  return 'password' in s
    ? { way: 'password', secret: await c.passwordSecret(s.password, kdf) }
    : { way: 'recovery', secret: await c.recoverySecret(s.recovery) };
}

/**
 * @param {{identity: PublicIdentity, kdf: import('./crypto.js').KDF}} state GET /chat
 * @param {Secret} typed
 */
async function fetchKeys(state, typed) {
  const { way, secret } = await secretOf(typed, state.kdf);
  const res = await api.post('/chat/identity/unlock', { with: way, proof: c.toBase64(secret.proof) });
  if (res.id !== state.identity.id) throw new Error(CHANGED);
  return { way, secret, ...(await c.unlockKeys(secret, state.identity, res.wrapped)) };
}

/**
 * Opens the account's keys with the message password or the recovery key.
 * @param {{identity: PublicIdentity, kdf: import('./crypto.js').KDF}} state @param {Secret} typed @param {boolean} keep
 */
export async function unlock(state, typed, keep) {
  const { identity } = await fetchKeys(state, typed);
  await saveKeys(identity, keep);
  return identity;
}

/**
 * Sets another message password, or makes another recovery key (returned).
 * @param {{identity: PublicIdentity, kdf: import('./crypto.js').KDF}} state
 * @param {Secret} typed the password or recovery key in use
 * @param {{password?: string, recovery?: boolean}} change
 */
export async function changeLocks(state, typed, change) {
  const k = await fetchKeys(state, typed);
  /** @type {Record<string, any>} */
  const body = { with: k.way, proof: c.toBase64(k.secret.proof) };
  let recovery = '';
  if (change.password) {
    const kdf = c.newKDF();
    body.password = await c.lockKeys(await c.passwordSecret(change.password, kdf), state.identity.id, k.scalars, kdf);
  }
  if (change.recovery) {
    recovery = c.newRecoveryKey();
    body.recovery = await c.lockKeys(await c.recoverySecret(recovery), state.identity.id, k.scalars);
  }
  await api.patch('/chat/identity', body);
  return recovery;
}

/** "Lock messages": this browser forgets the keys. */
export async function lock() {
  await forgetKeys();
  for (const f of listeners) f();
}

/** @param {() => void} f @returns {() => void} */
export function onLock(f) {
  listeners.add(f);
  return () => listeners.delete(f);
}

// ---------------------------------------------------------------------------------------------- other people's keys

/**
 * Compares somebody's keys with those this browser saw last. Keys seen for the first time are taken as theirs; the
 * security code is there for who wants to be sure.
 * @param {string} me @param {PublicIdentity} p
 * @returns {Promise<'new' | 'same' | 'verified' | 'changed' | 'changed-verified'>}
 */
export async function trust(me, p) {
  const seen = await loadSeen(me, p.user_id);
  if (!seen) {
    await saveSeen(me, p.user_id, { id: p.id, verified: false });
    return 'new';
  }
  if (seen.id === p.id) return seen.verified ? 'verified' : 'same';
  return seen.verified ? 'changed-verified' : 'changed';
}

/** Takes the keys as theirs from now on. @param {string} me @param {PublicIdentity} p @param {boolean} verified */
export const accept = (me, p, verified) => saveSeen(me, p.user_id, { id: p.id, verified });

// --------------------------------------------------------------------------------------------------- conversations

/** @param {any} err */
const isStale = (err) => err instanceof ApiError && err.code === 'chat_key_stale';
/**
 * What a key was checked with: the same key with other recipients or another maker is not the same.
 * @param {import('./crypto.js').Epoch} e
 */
const epochId = (e) => JSON.stringify([e.n, e.creator, e.commitment, e.signature, ...e.recipients]);
/** @param {any} err */
const why = (err) => (err instanceof c.ChatCryptoError ? err.message : 'cannot be decrypted');

/** A message was held back: somebody can read along now who could not when it was written. */
export class NewReaderError extends Error {
  /** @param {Member[]} who */
  constructor(who) {
    const names = who.slice(0, 3).map((m) => m.display_name || m.username).join(', ');
    super(`Not sent, because this changed meanwhile: ${names}${who.length > 3 ? ` and ${who.length - 3} more` : ''} can read new messages now, or set up new message keys.`);
    this.name = 'NewReaderError';
  }
}

/**
 * One conversation. `me` is null in the public chat, which the server encrypts.
 */
export class Channel {
  /** @param {string} id @param {string} userId @param {Identity | null} me */
  constructor(id, userId, me) {
    this.id = id;
    this.path = `/chat/conversations/${encodeURIComponent(id)}`;
    this.userId = userId;
    this.me = me;
    /** Opened keys by epochId(): numbers may be used again after a restore. @type {Map<string, Promise<CryptoKey>>} */
    this.keys = new Map();
    /** Public keys that were checked, by id. @type {Map<string, PublicIdentity>} */
    this.identities = new Map();
    /** Who could read with the key of a number. @type {Map<number, string[]>} */
    this.recipients = new Map();
    /** @type {Conversation | null} */
    this.detail = null;
  }

  /** Loads the conversation with its members. @param {AbortSignal} [signal] @returns {Promise<Conversation>} */
  async load(signal) {
    /** @type {Conversation} */
    const d = await api.get(this.path, { signal });
    for (const m of d.members || []) {
      if (m.identity) this.identities.set(m.identity.id, { ...(await c.checkIdentity(m.identity, m.id)), name: m.display_name || m.username });
    }
    this.detail = d;
    return d;
  }

  /** @param {import('./crypto.js').Epoch} e @returns {Promise<CryptoKey>} */
  key(e) {
    const id = epochId(e);
    const have = this.keys.get(id);
    if (have) return have;
    const p = (async () => {
      const creator = this.identities.get(e.creator);
      if (!this.me || !creator) throw new c.ChatCryptoError('the maker of the key is unknown');
      return c.openEpoch(this.me, this.id, e, creator);
    })();
    this.keys.set(id, p);
    p.catch(() => this.keys.delete(id));
    return p;
  }

  /**
   * A page of messages, oldest first.
   * @param {{before?: number, after?: number, limit?: number, signal?: AbortSignal}} [q]
   * @returns {Promise<{items: Message[], more: boolean}>}
   */
  async messages(q = {}) {
    const res = await api.get(`${this.path}/messages`, { query: { before: q.before, after: q.after, limit: q.limit || 50 }, signal: q.signal });
    for (const p of res.identities || []) {
      try {
        if (!this.identities.has(p.id)) this.identities.set(p.id, await c.checkIdentity(p));
      } catch { /* the messages signed with it are shown as not readable */ }
    }
    /** @type {Map<number, any>} */
    const epochs = new Map();
    for (const e of res.epochs || []) {
      epochs.set(e.n, e);
      this.recipients.set(e.n, e.recipients);
      // somebody made a newer key meanwhile: write with that one
      if (this.detail && e.n > (this.detail.epoch?.n || 0)) this.detail.epoch = e;
    }
    const items = [];
    for (const m of res.items || []) items.push(await this.show(m, epochs.get(m.epoch)));
    return { items, more: !!res.more };
  }

  /** @param {any} m core.ChatMessage @param {any} epoch @returns {Promise<Message>} */
  async show(m, epoch) {
    /** @type {Message} */
    const out = { id: m.id, seq: m.seq, clientId: m.client_id, sender: m.sender, at: m.created_at, text: m.text || '', error: '', deleted: !!m.deleted_at, epoch: m.epoch || 0 };
    if (out.deleted || !this.me) return out;
    try {
      const from = this.identities.get(m.identity);
      if (!from || !epoch || !epoch.recipients.includes(from.id)) throw new c.ChatCryptoError('the sender is unknown');
      if (m.sender && m.sender.id !== from.user_id) throw new c.ChatCryptoError('signed by somebody else');
      out.text = await c.openMessage(this.id, await this.key(epoch), m, from);
    } catch (err) {
      out.text = '';
      out.error = why(err);
    }
    return out;
  }

  /** The keys of everybody who can read along now. */
  readers() {
    return /** @type {PublicIdentity[]} */ ((this.detail?.members || []).map((m) => m.identity).filter(Boolean));
  }

  /**
   * The key to write with: the newest one while it is sealed to exactly the members of now, otherwise a new one.
   * @returns {Promise<{n: number, key: CryptoKey}>}
   */
  async writingKey() {
    const me = /** @type {Identity} */ (this.me);
    const d = /** @type {Conversation} */ (this.detail);
    const to = this.readers();
    if (!to.some((p) => p.id === me.id)) throw new Error(CHANGED);
    const e = d.epoch;
    let rekey = false;
    if (e) {
      const want = to.map((p) => p.id).sort();
      if (want.length === e.recipients.length && want.every((id) => e.recipients.includes(id))) {
        try {
          const key = await this.key(e);
          this.recipients.set(e.n, e.recipients);
          return { n: e.n, key };
        } catch {
          rekey = true; // somebody's browser made a key that does not hold: replace it
        }
      }
    }
    const n = (e?.n || 0) + 1;
    const made = await c.createEpoch(me, this.id, n, to);
    await api.post(`${this.path}/epochs`, { ...made.input, ...(rekey ? { rekey } : {}) });
    const { commitment, signature, keys } = made.input;
    const mine = { n, creator: me.id, recipients: to.map((p) => p.id).sort(), commitment, signature, key: keys.find((k) => k.identity === me.id)?.sealed };
    this.keys.set(epochId(mine), Promise.resolve(made.key));
    this.recipients.set(n, mine.recipients);
    d.epoch = mine;
    return { n, key: made.key };
  }

  /**
   * Sends a text. Members who left in the meantime only cost another round. When somebody came or has other keys, the
   * message is held back instead: it goes to nobody its writer could not see.
   * @param {string} text @param {string} clientId from newClientId(); the same one when a message is sent again
   * @param {string[]} readers the message keys that were shown as readers when the text was written
   * @returns {Promise<Message>}
   */
  async send(text, clientId, readers) {
    if (!this.me) return this.show(await api.post(`${this.path}/messages`, { client_id: clientId, text }), null);
    for (let round = 1; ; round++) {
      try {
        if (!this.detail || round > 1) await this.load();
        const more = (this.detail?.members || []).filter((m) => m.id !== this.userId && m.identity && !readers.includes(m.identity.id));
        if (more.length) throw new NewReaderError(more);
        const { n, key } = await this.writingKey();
        const m = await api.post(`${this.path}/messages`, await c.sealMessage(this.me, this.id, n, key, clientId, text));
        // the answer to a repeated request may be the first copy, which another key encrypted
        return { id: m.id, seq: m.seq, clientId, sender: m.sender, at: m.created_at, text, error: '', deleted: !!m.deleted_at, epoch: m.epoch };
      } catch (err) {
        if (!isStale(err) || round >= 4) throw err;
      }
    }
  }
}

export const newClientId = c.newClientId;
