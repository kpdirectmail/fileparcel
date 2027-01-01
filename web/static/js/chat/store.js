// @ts-check
/**
 * What private messages keep in this browser (IndexedDB "fp-chat"):
 *   keys   the opened private keys of the account, as CryptoKeys that no script can export; deleted on sign-out, by
 *          "Lock messages", and when somebody else signs in
 *   seen   which message keys other people had when this browser last saw them, and whether their security code was
 *          compared: ids only, no names and no messages
 * Decrypted messages are never stored. Without IndexedDB (some private windows) everything lives as long as the page.
 * forgetKeys() is also used by the sign-in page and the sign-out, so this module imports nothing.
 * @module chat/store
 */

const DB = 'fp-chat';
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
export async function forgetKeys() {
  memory.keys.clear();
  await tx('keys', 'readwrite', (s) => s.clear());
}

/** @typedef {{id: string, verified: boolean}} Seen */

/** What this browser knows about somebody's keys. @param {string} me @param {string} userId @returns {Promise<Seen | undefined>} */
export const loadSeen = (me, userId) => get('seen', `${me}|${userId}`);

/** @param {string} me @param {string} userId @param {Seen} seen */
export const saveSeen = (me, userId, seen) => put('seen', `${me}|${userId}`, seen);
