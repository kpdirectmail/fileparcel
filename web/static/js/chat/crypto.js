// @ts-check
/**
 * The encryption of private messages (docs/ENCRYPTION.md §12), with WebCrypto and nothing else. Everything here runs in
 * the browser; the server (internal/chat/protocol.go) only recomputes identifiers and checks signatures.
 *
 *   identity   a person's two P-256 key pairs: `dh` receives conversation keys, `sig` signs
 *   secret     what a message password or recovery key turns into: `wrap` encrypts the private keys, `proof` shows
 *              the server that the secret is known without revealing it
 *   epoch      one AES-256 key of a conversation, sealed (HPKE) to every member and signed by who made it
 *   message    padded, encrypted with the epoch key, signed by the sender
 *
 * Functions that check something throw a ChatCryptoError when it does not hold; nothing unchecked is returned.
 * No DOM, no network, no storage in this module.
 * @module chat/crypto
 */

/** @typedef {Uint8Array<ArrayBuffer>} Bytes */
/** @typedef {{id: string, user_id: string, dh: string, sig: string, name?: string}} PublicIdentity the JSON of core.ChatIdentity (`name` is the server's word) */
/** @typedef {{id: string, userId: string, dhPublic: Bytes, dh: CryptoKey, sig: CryptoKey}} Identity one's own, with the private keys */
/** @typedef {{wrap: CryptoKey, proof: Bytes}} Secret */
/** @typedef {{n: number, creator: string, recipients: string[], commitment: string, signature: string, key?: string}} Epoch */
/** @typedef {{salt: string, iterations: number}} KDF */

const P256 = 'P-256';
const CTX = {
  identity: 'fileparcel-chat-identity-v1',
  wrap: 'fileparcel-chat-wrap-v1',
  proof: 'fileparcel-chat-proof-v1',
  bundle: 'fileparcel-chat-bundle-v1',
  key: 'fileparcel-chat-key-v1',
  commitment: 'fileparcel-chat-commitment-v1',
  epoch: 'fileparcel-chat-epoch-v1',
  message: 'fileparcel-chat-message-v1',
  signature: 'fileparcel-chat-signature-v1',
};
/** PBKDF2 rounds for new message passwords (the server accepts 600,000 and more). */
export const KDF_ITERATIONS = 1_000_000;
/** What this browser is willing to compute for parameters the server sent: fewer would weaken, more would hang. */
const KDF_MIN = 600_000;
const KDF_MAX = 10_000_000;
const ALPHABET = '0123456789abcdefghjkmnpqrstvwxyz'; // Crockford base32
const MIN_PADDED = 128;
const MAX_PADDED = 32_768;

export class ChatCryptoError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message);
    this.name = 'ChatCryptoError';
  }
}

/** @returns {boolean} whether this page may use WebCrypto (HTTPS or localhost) */
export const available = () => typeof crypto !== 'undefined' && !!crypto.subtle;

const enc = new TextEncoder();
/** @param {string} s */
const utf8 = (s) => /** @type {Bytes} */ (enc.encode(s));

/** @param {number} n @returns {Bytes} */
export const random = (n) => crypto.getRandomValues(new Uint8Array(n));

/** @param {(Bytes)[]} parts @returns {Bytes} */
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** @param {Bytes} b @returns {string} standard base64, as the API uses it */
export function toBase64(b) {
  let s = '';
  for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode(...b.subarray(i, i + 8192));
  return btoa(s);
}

/** @param {string} s @returns {Bytes} */
export function fromBase64(s) {
  try {
    return Uint8Array.from(atob(String(s || '')), (c) => c.charCodeAt(0));
  } catch {
    throw new ChatCryptoError('not base64');
  }
}

/** @param {string} s @returns {Bytes} */
const fromBase64url = (s) => fromBase64(s.replace(/-/g, '+').replace(/_/g, '/'));
/** @param {Bytes} b */
const toBase64url = (b) => toBase64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/** @param {Bytes} a @param {Bytes} b */
const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

/** Every part after its length (4 bytes, big endian); numbers as decimal digits. @param {(string | number | Bytes)[]} parts */
export function frame(...parts) {
  return concat(...parts.flatMap((p) => {
    const b = p instanceof Uint8Array ? p : utf8(String(p));
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, b.length);
    return [len, b];
  }));
}

/** @param {Bytes} b @returns {Promise<Bytes>} */
const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-256', b));

/** 16 bytes as 26 characters, like the ids of the server (internal/ids Encode32). @param {Bytes} b */
function encode32(b) {
  let v = b.reduce((n, x) => (n << 8n) | BigInt(x), 0n);
  let out = '';
  for (let i = 0; i < 26; i++) {
    out = ALPHABET[Number(v & 31n)] + out;
    v >>= 5n;
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------- HPKE
// RFC 9180 base mode with DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM, for one message per context.

/** @param {...number} n */
const bytesOf = (...n) => Uint8Array.from(n);
const HPKE = utf8('HPKE-v1');
const SUITE_KEM = concat(utf8('KEM'), bytesOf(0x00, 0x10));
const SUITE = concat(utf8('HPKE'), bytesOf(0x00, 0x10, 0x00, 0x01, 0x00, 0x02));
const EMPTY = new Uint8Array(0);

/** @param {Bytes} key @param {Bytes} data @returns {Promise<Bytes>} */
async function hmac(key, data) {
  // HMAC fills a short key up with zeros; some browsers refuse an empty one
  const k = await crypto.subtle.importKey('raw', key.length ? key : new Uint8Array(32), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
}

/** @param {Bytes} suite @param {Bytes} salt @param {string} label @param {Bytes} ikm */
const labeledExtract = (suite, salt, label, ikm) => hmac(salt, concat(HPKE, suite, utf8(label), ikm));

/** At most 32 bytes, one round of HKDF-Expand. @param {Bytes} suite @param {Bytes} prk @param {string} label @param {Bytes} info @param {number} len */
const labeledExpand = async (suite, prk, label, info, len) =>
  (await hmac(prk, concat(bytesOf(0, len), HPKE, suite, utf8(label), info, bytesOf(1)))).slice(0, len);

/**
 * @param {CryptoKey} priv @param {CryptoKey} pub the two sides of the key agreement
 * @param {Bytes} encapsulated @param {Bytes} recipient @param {Bytes} info
 * @returns {Promise<{key: CryptoKey, iv: Bytes}>}
 */
async function hpkeContext(priv, pub, encapsulated, recipient, info) {
  const dh = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256));
  const prk = await labeledExtract(SUITE_KEM, EMPTY, 'eae_prk', dh);
  const shared = await labeledExpand(SUITE_KEM, prk, 'shared_secret', concat(encapsulated, recipient), 32);
  const context = concat(bytesOf(0), await labeledExtract(SUITE, EMPTY, 'psk_id_hash', EMPTY), await labeledExtract(SUITE, EMPTY, 'info_hash', info));
  const secret = await labeledExtract(SUITE, shared, 'secret', EMPTY);
  const key = await labeledExpand(SUITE, secret, 'key', context, 32);
  return { key: await aesKey(key), iv: await labeledExpand(SUITE, secret, 'base_nonce', context, 12) };
}

/** @param {Bytes} raw */
const importDH = (raw) => crypto.subtle.importKey('raw', raw, { name: 'ECDH', namedCurve: P256 }, true, []);

/** @param {Bytes} recipient public key @param {Bytes} info @param {Bytes} plaintext */
async function hpkeSeal(recipient, info, plaintext) {
  const eph = /** @type {CryptoKeyPair} */ (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: P256 }, false, ['deriveBits']));
  const encapsulated = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const c = await hpkeContext(eph.privateKey, await importDH(recipient), encapsulated, recipient, info);
  return concat(encapsulated, new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: c.iv }, c.key, plaintext)));
}

/** @param {Identity} me @param {Bytes} info @param {Bytes} sealed */
async function hpkeOpen(me, info, sealed) {
  const encapsulated = sealed.slice(0, 65);
  const c = await hpkeContext(me.dh, await importDH(encapsulated), encapsulated, me.dhPublic, info);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: c.iv }, c.key, sealed.slice(65)));
}

// --------------------------------------------------------------------------------------------- AES-GCM, signatures

/** @param {Bytes} raw */
const aesKey = (raw) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);

/** @param {CryptoKey} key @param {Bytes} plaintext @param {Bytes} aad @returns {Promise<Bytes>} nonce and ciphertext */
async function seal(key, plaintext, aad) {
  const iv = random(12);
  return concat(iv, new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, plaintext)));
}

/** @param {CryptoKey} key @param {Bytes} sealed @param {Bytes} aad @returns {Promise<Bytes>} */
async function open(key, sealed, aad) {
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: sealed.slice(0, 12), additionalData: aad }, key, sealed.slice(12)));
  } catch {
    throw new ChatCryptoError('cannot be decrypted');
  }
}

const ECDSA = { name: 'ECDSA', hash: 'SHA-256' };

/** @param {Identity} me @param {Bytes} payload */
const sign = async (me, payload) => new Uint8Array(await crypto.subtle.sign(ECDSA, me.sig, payload));

/** @param {PublicIdentity} who @param {Bytes} payload @param {string} signature */
async function verify(who, payload, signature) {
  const pub = await crypto.subtle.importKey('raw', fromBase64(who.sig), { name: 'ECDSA', namedCurve: P256 }, false, ['verify']);
  if (!(await crypto.subtle.verify(ECDSA, pub, fromBase64(signature), payload))) throw new ChatCryptoError('wrong signature');
}

// ------------------------------------------------------------------------------------------------------- identities

/** @param {string} userId @param {Bytes} dh @param {Bytes} sig */
async function fingerprint(userId, dh, sig) {
  return sha256(frame(CTX.identity, userId, dh, sig));
}

/**
 * Checks that public keys belong to the id and the account they came with. Everything that follows (who a key is
 * sealed to, who signed) is about ids, so this is what ties an id to keys.
 * @param {PublicIdentity} p
 * @param {string} [userId] the account they have to belong to
 * @returns {Promise<PublicIdentity>} p
 */
export async function checkIdentity(p, userId = p.user_id) {
  const sum = await fingerprint(userId, fromBase64(p.dh), fromBase64(p.sig));
  if (p.user_id !== userId || p.id !== `mky_${encode32(sum.slice(0, 16))}`) throw new ChatCryptoError('these keys belong to somebody else');
  return p;
}

/**
 * New keys for an account. The private halves are returned once as raw numbers, to be locked with a password and the
 * recovery key; the keys in `identity` cannot be exported.
 * @param {string} userId
 * @returns {Promise<{identity: Identity, publicIdentity: PublicIdentity, scalars: Bytes[]}>}
 */
export async function createIdentity(userId) {
  const dh = /** @type {CryptoKeyPair} */ (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: P256 }, true, ['deriveBits']));
  const sig = /** @type {CryptoKeyPair} */ (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: P256 }, true, ['sign', 'verify']));
  const pubs = [new Uint8Array(await crypto.subtle.exportKey('raw', dh.publicKey)), new Uint8Array(await crypto.subtle.exportKey('raw', sig.publicKey))];
  const scalars = [];
  for (const k of [dh, sig]) scalars.push(fromBase64url(String((await crypto.subtle.exportKey('jwk', k.privateKey)).d)));
  const publicIdentity = { id: `mky_${encode32((await fingerprint(userId, pubs[0], pubs[1])).slice(0, 16))}`, user_id: userId, dh: toBase64(pubs[0]), sig: toBase64(pubs[1]) };
  return { identity: await importIdentity(publicIdentity, scalars), publicIdentity, scalars };
}

/**
 * @param {PublicIdentity} p @param {Bytes[]} scalars [dh, sig]
 * @returns {Promise<Identity>} with keys that cannot be exported
 */
async function importIdentity(p, scalars) {
  /** @param {Bytes} pub @param {Bytes} d @param {string} name @param {KeyUsage} usage */
  const imp = (pub, d, name, usage) => crypto.subtle.importKey('jwk',
    { kty: 'EC', crv: P256, x: toBase64url(pub.slice(1, 33)), y: toBase64url(pub.slice(33, 65)), d: toBase64url(d) },
    { name, namedCurve: P256 }, false, [usage]);
  const dhPublic = fromBase64(p.dh);
  return { id: p.id, userId: p.user_id, dhPublic, dh: await imp(dhPublic, scalars[0], 'ECDH', 'deriveBits'), sig: await imp(fromBase64(p.sig), scalars[1], 'ECDSA', 'sign') };
}

// ------------------------------------------------------------------------------------------- password, recovery key

/** @param {Bytes} master @returns {Promise<Secret>} */
async function secretFrom(master) {
  const k = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveBits']);
  /** @param {string} info */
  const derive = async (info) => new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: utf8(info) }, k, 256));
  return { wrap: await aesKey(await derive(CTX.wrap)), proof: await derive(CTX.proof) };
}

/** @returns {KDF} parameters for a new password */
export const newKDF = () => ({ salt: toBase64(random(16)), iterations: KDF_ITERATIONS });

/**
 * The secret of a message password. Slow on purpose (about a second).
 * @param {string} password @param {KDF} kdf
 */
export async function passwordSecret(password, kdf) {
  const iterations = Number(kdf.iterations);
  const salt = fromBase64(kdf.salt);
  if (!(iterations >= KDF_MIN && iterations <= KDF_MAX) || salt.length < 16) throw new ChatCryptoError('unexpected key derivation parameters');
  // the same password typed on a Mac and on Windows may arrive in different Unicode forms
  const k = await crypto.subtle.importKey('raw', utf8(password.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  return secretFrom(new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, k, 256)));
}

/** @returns {string} a new recovery key: 160 random bits as FPMK-XXXX-XXXX-… */
export function newRecoveryKey() {
  const digits = Array.from(random(32), (b) => ALPHABET[b & 31]).join('').toUpperCase();
  return `FPMK-${/** @type {string[]} */ (digits.match(/.{4}/g)).join('-')}`;
}

/**
 * The secret of a recovery key as somebody typed it: spaces, dashes and case do not matter, nor do the letters that
 * look like digits.
 * @param {string} text
 */
export async function recoverySecret(text) {
  let s = text.toLowerCase().replace(/[^a-z0-9]/g, '');
  if (s.length === 36 && s.startsWith('fpmk')) s = s.slice(4);
  s = s.replace(/[il]/g, '1').replace(/o/g, '0');
  if (s.length !== 32 || [...s].some((c) => !ALPHABET.includes(c))) throw new ChatCryptoError('This is not a recovery key: it has 32 letters and digits after “FPMK”.');
  const out = new Uint8Array(20);
  let acc = 0;
  let bits = 0;
  let at = 0;
  for (const c of s) {
    acc = (acc << 5) | ALPHABET.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[at++] = (acc >> bits) & 255;
      acc &= (1 << bits) - 1;
    }
  }
  return secretFrom(out);
}

/**
 * Encrypts the private keys with a secret.
 * @param {Secret} s @param {string} id of the identity @param {Bytes[]} scalars @param {KDF} [kdf] for a password
 * @returns {Promise<{kdf?: KDF, proof: string, wrapped: string}>} core.ChatLockInput
 */
export async function lockKeys(s, id, scalars, kdf) {
  const text = utf8(JSON.stringify({ dh: toBase64(scalars[0]), sig: toBase64(scalars[1]) }));
  return { ...(kdf ? { kdf } : {}), proof: toBase64(s.proof), wrapped: toBase64(await seal(s.wrap, text, frame(CTX.bundle, id))) };
}

/**
 * Opens private keys that lockKeys() encrypted.
 * @param {Secret} s @param {PublicIdentity} p @param {string} wrapped
 * @returns {Promise<{identity: Identity, scalars: Bytes[]}>}
 */
export async function unlockKeys(s, p, wrapped) {
  await checkIdentity(p);
  const v = JSON.parse(new TextDecoder().decode(await open(s.wrap, fromBase64(wrapped), frame(CTX.bundle, p.id))));
  const scalars = [fromBase64(v.dh), fromBase64(v.sig)];
  return { identity: await importIdentity(p, scalars), scalars };
}

// ------------------------------------------------------------------------------------------------ conversation keys

/** @param {string} conversation @param {number} n @param {string} creator @param {Bytes} commitment @param {string[]} recipients */
const epochPayload = (conversation, n, creator, commitment, recipients) =>
  frame(CTX.epoch, conversation, n, creator, commitment, ...[...recipients].sort());

/**
 * A new key for a conversation, sealed to every recipient.
 * @param {Identity} me @param {string} conversation @param {number} n
 * @param {PublicIdentity[]} recipients checked with checkIdentity()
 * @returns {Promise<{key: CryptoKey, input: {n: number, commitment: string, signature: string, keys: {identity: string, sealed: string}[]}}>}
 */
export async function createEpoch(me, conversation, n, recipients) {
  const raw = random(32);
  const commitment = await sha256(frame(CTX.commitment, raw));
  const keys = [];
  for (const r of recipients) {
    keys.push({ identity: r.id, sealed: toBase64(await hpkeSeal(fromBase64(r.dh), frame(CTX.key, conversation, n, r.id), raw)) });
  }
  const signature = toBase64(await sign(me, epochPayload(conversation, n, me.id, commitment, recipients.map((r) => r.id))));
  return { key: await aesKey(raw), input: { n, commitment: toBase64(commitment), signature, keys } };
}

/**
 * Opens a key of a conversation after checking that a member made it, for this conversation and these recipients,
 * and that everybody got the same one.
 * @param {Identity} me @param {string} conversation @param {Epoch} e
 * @param {PublicIdentity} creator checked with checkIdentity()
 */
export async function openEpoch(me, conversation, e, creator) {
  if (creator.id !== e.creator || !e.recipients.includes(creator.id)) throw new ChatCryptoError('the key was made by somebody outside the conversation');
  if (!e.recipients.includes(me.id) || !e.key) throw new ChatCryptoError('the key is not for you');
  const commitment = fromBase64(e.commitment);
  await verify(creator, epochPayload(conversation, e.n, e.creator, commitment, e.recipients), e.signature);
  let raw;
  try {
    raw = await hpkeOpen(me, frame(CTX.key, conversation, e.n, me.id), fromBase64(e.key));
  } catch {
    throw new ChatCryptoError('the key cannot be opened');
  }
  if (!equal(await sha256(frame(CTX.commitment, raw)), commitment)) throw new ChatCryptoError('the key is not the one that was signed');
  return aesKey(raw);
}

// --------------------------------------------------------------------------------------------------------- messages

/** A fresh message id: 32 hexadecimal digits. */
export const newClientId = () => Array.from(random(16), (b) => b.toString(16).padStart(2, '0')).join('');

/**
 * Encrypts and signs a text.
 * @param {Identity} me @param {string} conversation @param {number} n @param {CryptoKey} key @param {string} clientId @param {string} text
 */
export async function sealMessage(me, conversation, n, key, clientId, text) {
  const body = utf8(JSON.stringify({ v: 1, text }));
  let size = MIN_PADDED;
  while (size < body.length + 4) size *= 2;
  if (size > MAX_PADDED) throw new ChatCryptoError('the message is too long');
  const padded = new Uint8Array(size);
  new DataView(padded.buffer).setUint32(0, body.length);
  padded.set(body, 4);
  const ciphertext = await seal(key, padded, frame(CTX.message, conversation, n, me.id, clientId));
  const signature = await sign(me, frame(CTX.signature, conversation, n, me.id, clientId, ciphertext));
  return { client_id: clientId, epoch: n, ciphertext: toBase64(ciphertext), signature: toBase64(signature) };
}

/**
 * Checks who wrote a message and decrypts it.
 * @param {string} conversation @param {CryptoKey} key of the epoch
 * @param {{client_id: string, epoch: number, identity: string, ciphertext: string, signature: string}} m
 * @param {PublicIdentity} sender checked with checkIdentity()
 * @returns {Promise<string>}
 */
export async function openMessage(conversation, key, m, sender) {
  if (sender.id !== m.identity) throw new ChatCryptoError('wrong sender');
  const ciphertext = fromBase64(m.ciphertext);
  await verify(sender, frame(CTX.signature, conversation, m.epoch, sender.id, m.client_id, ciphertext), m.signature);
  const padded = await open(key, ciphertext, frame(CTX.message, conversation, m.epoch, sender.id, m.client_id));
  const len = padded.length >= 4 ? new DataView(padded.buffer).getUint32(0) : -1;
  if (len < 0 || len > padded.length - 4) throw new ChatCryptoError('not a message');
  let v;
  try {
    v = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(padded.slice(4, 4 + len)));
  } catch {
    throw new ChatCryptoError('not a message');
  }
  if (!v || typeof v.text !== 'string') throw new ChatCryptoError('not a message');
  if (v.v !== 1) throw new ChatCryptoError('written by a newer version of FileParcel');
  return v.text;
}

// --------------------------------------------------------------------------------------------------- security codes

/**
 * The code two people compare to be sure that nobody exchanged their keys on the way: twelve groups of five digits,
 * the same on both sides. Both are checked here once more: the code must be about the keys behind the ids in use, not
 * about others that came with them.
 * @param {PublicIdentity} a @param {PublicIdentity} b
 * @returns {Promise<string[]>}
 */
export async function securityCode(a, b) {
  const sums = [];
  for (const p of [a, b]) {
    await checkIdentity(p);
    sums.push(await fingerprint(p.user_id, fromBase64(p.dh), fromBase64(p.sig)));
  }
  sums.sort((x, y) => { const i = x.findIndex((v, k) => v !== y[k]); return i < 0 ? 0 : x[i] - y[i]; });
  const d = new Uint8Array(await crypto.subtle.digest('SHA-512', frame('fileparcel-chat-code-v1', ...sums)));
  const out = [];
  for (let i = 0; i < 60; i += 5) {
    const n = d.subarray(i, i + 5).reduce((v, x) => v * 256 + x, 0);
    out.push(String(n % 100_000).padStart(5, '0'));
  }
  return out;
}
