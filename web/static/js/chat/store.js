// @ts-check
/**
 * What private messages keep in this browser (IndexedDB "fp-chat"):
 *   keys   the opened private keys of the account, as CryptoKeys that no script can export; deleted on sign-out, by
 *          "Lock messages", and when somebody else signs in
 *   seen   which message keys other people had when this browser last saw them, and whether their security code was
 *          compared: ids only, no names and no messages
 * Decrypted messages are never stored. Without IndexedDB (some private windows) everything lives as long as the page.
 * lockAll() is also used by the sign-in page and the sign-out, so this module imports nothing.
 * @module chat/store
 */

const DB = 'fp-chat';
/** The BroadcastChannel that tells the other tabs of this browser to lock. */
const TABS = 'fp-chat';
/** Who wants to know of it in this tab. @type {Set<() => void>} */
const onLock = new Set();
/** Used while the database cannot be. @type {Record<string, Map<string, any>>} */
const memory = { keys: new Map(), seen: new Map() };

/** @returns {Promise<IDBDatabase | null>} */
function openDB() {
  return new Promise((resolve) => {
    try {
      const req = indexedDB.open(DB, 1);
      req.onupgradeneeded = () => {
        for (const name of Object.keys(memory)) req.result.createObjectStore(name);
      };
      req.onsuccess = () => {
        req.result.onversionchange = () => req.result.close();
        resolve(req.result);
      };
      req.onerror = () => resolve(null);
      req.onblocked = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

/**
 * One transaction on a store.
 * @template T
 * @param {'keys' | 'seen'} name
 * @param {IDBTransactionMode} mode
 * @param {(s: IDBObjectStore) => IDBRequest<T>} run
 * @returns {Promise<{ok: boolean, value?: T}>}
 */
async function tx(name, mode, run) {
  const db = await openDB();
  if (!db) return { ok: false };
  try {
    return await new Promise((resolve) => {
      const t = db.transaction(name, mode);
      const req = run(t.objectStore(name));
      t.oncomplete = () => resolve({ ok: true, value: req.result });
      t.onerror = () => resolve({ ok: false });
      t.onabort = () => resolve({ ok: false });
    });
  } catch {
    return { ok: false };
  } finally {
    db.close();
  }
}

/** @param {'keys' | 'seen'} name @param {string} key */
async function get(name, key) {
  if (memory[name].has(key)) return memory[name].get(key);
  return (await tx(name, 'readonly', (s) => s.get(key))).value;
}

/** @param {'keys' | 'seen'} name @param {string} key @param {any} value */
async function put(name, key, value) {
  const { ok } = await tx(name, 'readwrite', (s) => s.put(value, key));
  if (ok) memory[name].delete(key);
  else memory[name].set(key, value);
}

/** The opened keys of an account. @param {string} userId @returns {Promise<import('./crypto.js').Identity | undefined>} */
export const loadKeys = (userId) => get('keys', userId);

/**
 * @param {import('./crypto.js').Identity} identity
 * @param {boolean} keep until sign-out; otherwise until the page is closed
 */
export async function saveKeys(identity, keep) {
  await forgetKeys();
  if (keep) await put('keys', identity.userId, identity);
  else memory.keys.set(identity.userId, identity);
}

/** Deletes every opened key in this browser. */
async function forgetKeys() {
  memory.keys.clear();
  await tx('keys', 'readwrite', (s) => s.clear());
}

/**
 * Deletes the keys `id` of an account, which were replaced. Newer ones may be there by now: they stay.
 * @param {string} userId @param {string} id
 */
export async function forgetReplaced(userId, id) {
  if (memory.keys.get(userId)?.id === id) memory.keys.delete(userId);
  await tx('keys', 'readwrite', (s) => {
    const req = s.get(userId);
    req.addEventListener('success', () => { if (req.result?.id === id) s.delete(userId); });
    return req;
  });
}

/** Deletes every opened key in this browser, and has the other tabs close what they show. */
export async function lockAll() {
  await forgetKeys();
  for (const f of onLock) f();
  try {
    const tabs = new BroadcastChannel(TABS);
    tabs.postMessage('lock');
    tabs.close();
  } catch { /* an old browser: the other tabs stay open */ }
}

/** Runs f when lockAll() ran, in this tab (perhaps twice) or another one. @param {() => void} f @returns {() => void} */
export function onLockAll(f) {
  onLock.add(f);
  /** @type {BroadcastChannel | null} */
  let tabs = null;
  try {
    tabs = new BroadcastChannel(TABS);
    tabs.onmessage = () => {
      memory.keys.clear();
      f();
    };
  } catch { /* an old browser */ }
  return () => {
    onLock.delete(f);
    tabs?.close();
  };
}

/** @typedef {{id: string, verified: boolean, past?: string[]}} Seen `past`: keys of before whose security code was compared */

/** What this browser knows about somebody's keys. @param {string} me @param {string} userId @returns {Promise<Seen | undefined>} */
export const loadSeen = (me, userId) => get('seen', `${me}|${userId}`);

/** @param {string} me @param {string} userId @param {Seen} seen */
export const saveSeen = (me, userId, seen) => put('seen', `${me}|${userId}`, seen);
