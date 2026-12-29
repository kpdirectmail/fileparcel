// @ts-check
/**
 * Password locks on files and folders (DESIGN §7.9): the dialogs that set, open, change and remove a password, and
 * the retry that asks for it when something locked is used.
 *
 *   await setLock(node)                     → boolean   "Lock with a password"
 *   await openLock(node)                    → boolean   asks for the password (true at once when it is open already)
 *   await changeLock(node) · removeLock(node) · closeLock(node)
 *   lockPanel(id, {onOpen, info})           → HTMLElement  the page of a locked folder: its name, the hint, the password
 *   await withUnlock([ids], () => api.post(…))   runs the request; on 423 node_locked asks for the password of the
 *                                           item concerned and runs it again (ApiError "aborted" when cancelled)
 * The server decides: what a lock covers is encrypted with a key only the password opens, so nothing here protects
 * anything by itself. Every change emits the in-app event "files.locks".
 *   GET    /nodes/{id}/lock                 → NodeLock {node_id, node_name, node_kind, hint, open, open_until}
 *   POST   /nodes/{id}/lock {password, hint}          · PATCH {password, new_password, hint}
 *   POST   /nodes/{id}/lock/open|remove {password}    · POST /nodes/{id}/lock/close
 * @module components/lock
 */
import { h, icon } from '../core/dom.js';
import { api, ApiError } from '../core/api.js';
import { events } from '../core/store.js';
import { dateTime } from '../core/format.js';
import { isClosed } from '../core/nodes.js';
import { dialog } from './dialog.js';
import { field } from './field.js';
import { form } from './form.js';
import { toast } from './toast.js';

/**
 * @typedef {import('../core/nodes.js').Node} Node
 * @typedef {{id: string, older_backups?: number, node_id: string, node_name: string, node_kind: 'file' | 'folder', hint?: string,
 *   open: boolean, open_until?: string}} NodeLock
 */

/** Shortest password the server accepts for a lock (internal/files cleanLockPassword). */
const MIN_PASSWORD = 8;

/** @param {string} id @param {string} [tail] */
const lockPath = (id, tail = '') => `/nodes/${encodeURIComponent(id)}/lock${tail}`;

/** @param {unknown} err */
export const isLockedError = (err) => err instanceof ApiError && err.code === 'node_locked';

/** @param {string} nodeId */
const changed = (nodeId) => events.emit('files.locks', { nodeId });

/**
 * The lock covering an item, or null when the server says that there is none. Throws when it cannot be read.
 * @param {string} id
 * @returns {Promise<NodeLock | null>}
 */
export async function readLock(id) {
  try {
    return await api.get(lockPath(id), { handle: false });
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return null;
    throw err;
  }
}

/**
 * The lock covering an item, or null when there is none (or it cannot be read).
 * @param {string} id
 * @returns {Promise<NodeLock | null>}
 */
export const lockInfo = (id) => readLock(id).catch(() => null);

/**
 * The lock a dialog is about: undefined when it cannot be read (and says so).
 * @param {string} id
 * @returns {Promise<NodeLock | null | undefined>}
 */
const lockFor = (id) => readLock(id).catch((err) => {
  toast.error(err);
  return undefined;
});

/**
 * A form in a small dialog. Resolves true once onSubmit has succeeded.
 * @param {{title: string, intro: any, fields: any[], submitLabel: string, submitIcon?: string, submitVariant?: 'primary' | 'danger',
 *   onSubmit: (v: Record<string, any>) => Promise<void>}} o
 * @returns {Promise<boolean>}
 */
function lockForm(o) {
  return new Promise((resolve) => {
    const f = form({
      fields: o.fields,
      submitLabel: o.submitLabel,
      submitIcon: o.submitIcon,
      submitVariant: o.submitVariant,
      cancel: () => d.close(false),
      onSubmit: async (v) => {
        await o.onSubmit(v);
        d.close(true);
      },
    });
    const d = dialog({ title: o.title, size: 'sm', class: 'lock-dialog', body: h('div', { class: 'stack' }, o.intro, f.el), onClose: (v) => resolve(v === true) });
    d.open();
  });
}

/**
 * @param {string} [label] @param {string} [name] @param {boolean} [fresh] a new password, not the current one
 * @param {string} [help]
 */
const passwordField = (label = 'Password', name = 'password', fresh = false, help = '') => field({
  label, name, type: 'password', required: true, maxlength: 256,
  // "off" is ignored for passwords by most browsers; one-off values keep the account's saved password out of the field
  autocomplete: fresh ? 'new-password' : 'off',
  minlength: fresh ? MIN_PASSWORD : undefined,
  help: help || undefined,
});

/** @param {string} [value] */
const hintField = (value = '') => field({
  label: 'Hint (optional)', name: 'hint', maxlength: 200, autocomplete: 'off', value,
  help: 'Shown to everyone who can see the item. Don’t put the password in it.',
});

/** @param {any} again @param {any} pw @param {string} name */
const mustMatch = (again, pw, name) => {
  if (again !== pw) throw new ApiError(422, 'invalid', 'The passwords don’t match.', name);
};

/** @param {string} text */
const warning = (text) => h('p', { class: 'alert alert--warning' }, icon('alert-triangle'), h('span', { class: 'alert-body', text }));

/**
 * Put a password on a file or folder.
 * @param {Node} node
 * @returns {Promise<boolean>}
 */
export async function setLock(node) {
  const folder = node.kind === 'folder';
  const ok = await lockForm({
    title: `Lock “${node.name}”`,
    intro: h('div', { class: 'stack-sm' },
      h('p', { text: folder
        ? 'Everything in this folder is encrypted with the password. Nobody can open it without the password, not even an administrator.'
        : 'The file is encrypted with the password. Nobody can open it without the password, not even an administrator.' }),
      warning('A forgotten password can’t be reset or recovered. Keep it somewhere safe.'),
      h('p', { class: 'muted text-sm', text: `${folder ? 'The folder’s' : 'The file’s'} name and size stay visible, public links to ${folder ? 'it and its content' : 'it'} stop working, and backups made earlier still hold a readable copy.` })),
    fields: [
      passwordField('Password', 'password', true, `At least ${MIN_PASSWORD} characters. Longer is better: it is the only thing that protects the content.`),
      passwordField('Repeat the password', 'again', true), hintField(),
    ],
    submitLabel: folder ? 'Lock folder' : 'Lock file',
    submitIcon: 'lock',
    onSubmit: async (v) => {
      mustMatch(v.again, v.password, 'again');
      await api.post(lockPath(node.id), { password: v.password, hint: String(v.hint || '').trim() || undefined });
    },
  });
  if (!ok) return false;
  toast.success(`“${node.name}” is locked. It stays open for you until you lock it again or stop using it.`);
  changed(node.id);
  lockInfo(node.id).then((l) => {
    const text = olderBackups(l);
    if (text) toast.warning(text);
  });
  return true;
}

/** @param {string | undefined} hint */
const hintLine = (hint) => (hint ? h('p', { class: 'lock-hint' }, h('span', { class: 'muted', text: 'Hint: ' }), h('span', { text: hint })) : null);

/**
 * Ask for the password of the lock covering `target`.
 * @param {{id: string} | string} target
 * @param {NodeLock | null} [known] the lock, when the caller has read it already
 * @returns {Promise<boolean>} whether it is open now
 */
export async function openLock(target, known) {
  const id = typeof target === 'string' ? target : target.id;
  const l = known || await lockFor(id);
  if (l === undefined) return false;
  if (!l || l.open) return true; // no lock any more, or open already (another tab): the caller goes on
  const ok = await lockForm({
    title: `Open “${l.node_name}”`,
    intro: h('div', { class: 'stack-sm' },
      h('p', { text: `This ${l.node_kind} is locked with a password.` }), hintLine(l.hint)),
    fields: [passwordField()],
    submitLabel: 'Open',
    submitIcon: 'unlock',
    onSubmit: async (v) => { await api.post(lockPath(id, '/open'), { password: v.password }); },
  });
  if (ok) changed(l.node_id);
  return ok;
}

/**
 * Whether the content of a node may be used now: asks for the password when it is closed (and notes on the node
 * that it is open).
 * @param {Node} node
 * @returns {Promise<boolean>}
 */
export async function ensureOpen(node) {
  if (!isClosed(node)) return true;
  if (!(await openLock(node))) return false;
  node.lock_open = true;
  return true;
}

/**
 * Run a request that reads or changes files. When the server refuses it because something is locked (423
 * node_locked), ask for the password of each closed item among `ids` and run it again.
 * @template T
 * @param {string[]} ids the items and folders the request is about
 * @param {() => Promise<T>} run
 * @returns {Promise<T>}
 */
export async function withUnlock(ids, run) {
  const asked = new Set();
  for (;;) {
    try {
      return await run();
    } catch (err) {
      if (!isLockedError(err)) throw err;
      /** @type {NodeLock | null} */
      let closed = null;
      let from = '';
      for (const id of new Set(ids)) {
        const l = await lockInfo(id);
        if (l && !l.open && !asked.has(l.id)) {
          closed = l;
          from = id;
          break;
        }
      }
      // Nothing to ask for here (a locked folder somewhere inside the item): the server's message says which.
      if (!closed) throw err;
      asked.add(closed.id);
      if (!(await openLock(from, closed))) throw new ApiError(0, 'aborted', 'Cancelled');
    }
  }
}

/**
 * Lock an open item again before its time is up.
 * @param {Node} node
 */
export async function closeLock(node) {
  try {
    await api.post(lockPath(node.id, '/close'), {});
    toast.success('Locked');
    changed(node.id);
    return true;
  } catch (err) {
    toast.error(err);
    return false;
  }
}

/**
 * Change the password and/or the hint.
 * @param {Node} node
 */
export async function changeLock(node) {
  const l = await lockFor(node.id);
  if (l === undefined) return false;
  if (!l) {
    toast.info('This item has no password any more.');
    return false;
  }
  const ok = await lockForm({
    title: `Change the password of “${l.node_name}”`,
    intro: warning('A forgotten password can’t be reset or recovered.'),
    fields: [
      passwordField('Current password'),
      field({ label: 'New password', name: 'new_password', type: 'password', autocomplete: 'new-password', maxlength: 256, help: `At least ${MIN_PASSWORD} characters. Leave empty to change only the hint.` }),
      field({ label: 'Repeat the new password', name: 'again', type: 'password', autocomplete: 'new-password', maxlength: 256 }),
      hintField(l.hint || ''),
    ],
    submitLabel: 'Save',
    submitIcon: 'check',
    onSubmit: async (v) => {
      mustMatch(v.again || '', v.new_password || '', 'again');
      await api.patch(lockPath(node.id), { password: v.password, new_password: v.new_password || undefined, hint: String(v.hint || '').trim() });
    },
  });
  if (ok) {
    toast.success('Password settings saved');
    changed(node.id);
  }
  return ok;
}

/**
 * Take the password off: an ordinary file or folder again.
 * @param {Node} node
 */
export async function removeLock(node) {
  const l = await lockFor(node.id);
  if (l === undefined) return false;
  if (!l) {
    changed(node.id);
    return true;
  }
  const ok = await lockForm({
    title: `Remove the password of “${l.node_name}”`,
    intro: h('div', { class: 'stack-sm' },
      h('p', { text: 'Everyone who has access to it can then open it without a password, and administrators can too.' }), hintLine(l.hint)),
    fields: [passwordField()],
    submitLabel: 'Remove password',
    submitIcon: 'unlock',
    onSubmit: async (v) => { await api.post(lockPath(node.id, '/remove'), { password: v.password }); },
  });
  if (ok) {
    toast.success(`“${l.node_name}” has no password any more`);
    changed(node.id);
  }
  return ok;
}

/**
 * Menu entries for one item. can_lock says whether the user may set, change and remove a password here.
 * @param {Node} node
 * @returns {import('./menu.js').MenuItem[]}
 */
export function lockMenuItems(node) {
  if (!node.lock_id) {
    return node.can_lock ? [{ label: 'Lock with a password…', icon: 'lock', onClick: () => { setLock(node); } }] : [];
  }
  if (!node.locked) return []; // covered by a locked folder above it
  return [
    node.lock_open
      ? { label: 'Lock now', icon: 'lock', onClick: () => { closeLock(node); } }
      : { label: 'Open with the password…', icon: 'unlock', onClick: () => { openLock(node); } },
    ...(node.can_lock ? [
      { label: 'Change password…', icon: 'key', onClick: () => { changeLock(node); } },
      { label: 'Remove password…', icon: 'unlock', onClick: () => { removeLock(node); } },
    ] : []),
  ];
}

/**
 * What a locked folder shows instead of its content.
 * @param {string} id the folder being opened (the lock may belong to a folder above it)
 * @param {{info: NodeLock, onOpen: () => void}} o
 * @returns {HTMLElement}
 */
export function lockPanel(id, o) {
  const l = o.info;
  const f = form({
    fields: [passwordField()],
    submitLabel: 'Open',
    submitIcon: 'unlock',
    stretchActions: true,
    onSubmit: async (v) => {
      await api.post(lockPath(id, '/open'), { password: v.password });
      o.onOpen();
    },
  });
  return h('section', { class: 'lock-panel', attrs: { 'aria-labelledby': 'lock-panel-title' } },
    h('div', { class: 'empty-icon', attrs: { 'aria-hidden': 'true' } }, icon('lock')),
    h('h2', { class: 'empty-title', id: 'lock-panel-title', text: `“${l.node_name}” is locked with a password` }),
    h('p', { class: 'empty-text', text: 'Its content is encrypted. Enter the password to open it.' }),
    hintLine(l.hint),
    f.el);
}

/** The backups that get past a password. @param {NodeLock | null} l */
export const olderBackups = (l) => (l?.older_backups
  ? `${l.older_backups === 1 ? '1 older backup' : `${l.older_backups} older backups`} of this server can still open it without the password, until an administrator deletes ${l.older_backups === 1 ? 'it' : 'them'}.` : '');

/** When an open lock closes by itself. @param {NodeLock} l */
export const openUntil = (l) => (l.open && l.open_until ? `Open for you until ${dateTime(l.open_until)}, or longer while you use it` : '');
