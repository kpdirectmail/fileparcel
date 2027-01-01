// @ts-check
/**
 * The dialogs around one's own message keys: setting them up, opening them, another password or recovery key, and
 * starting over. All of them resolve when they are closed; who needs to know whether the keys are open now listens to
 * onLock() of chat/client.js or looks at the returned identity.
 * @module chat/keys-ui
 */
import { h, boot } from '../core/dom.js';
import { ApiError } from '../core/api.js';
import { session } from '../core/store.js';
import { dialog, confirm } from '../components/dialog.js';
import { field, checkbox } from '../components/field.js';
import { form } from '../components/form.js';
import { button } from '../components/button.js';
import { toast } from '../components/toast.js';
import { estimate, strengthMeter } from '../public/password-strength.js';
import { showSecretOnce, alertEl } from '../pages/admin/common.js';
import { setUp, unlock, changeLocks } from './client.js';

/** @typedef {import('./crypto.js').Identity} Identity */
/** @typedef {{identity: import('./crypto.js').PublicIdentity, kdf: import('./crypto.js').KDF}} OwnKeys GET /chat, once set up */

/** Fewest characters of a message password. Unlike the sign-in password nobody but this page can check it. */
const MIN = 10;

const username = () => session.peek()?.user?.username || '';

/**
 * Password managers file a password under the user name next to it. Without one of its own, the message password would
 * replace the one for signing in.
 */
const managerName = () => h('input', { class: 'sr-only', name: 'message-user', value: `${username()} (messages)`, attrs: { type: 'text', autocomplete: 'username', readonly: true, tabindex: '-1', 'aria-hidden': 'true' } });

const keepBox = () => checkbox({ label: 'Keep my messages open on this device until I sign out', name: 'keep', checked: true });

/** The fields for a new message password. */
function newPassword() {
  const next = field({ label: 'Message password', name: 'next', type: 'password', autocomplete: 'new-password', required: true, help: 'Not the one you sign in with: the server sees that one each time you use it.' });
  const again = field({ label: 'Repeat the message password', name: 'again', type: 'password', autocomplete: 'new-password', required: true });
  const inputs = () => [username(), session.peek()?.user?.display_name || ''];
  const meter = strengthMeter(next.input, { min: MIN, userInputs: inputs });
  return {
    fields: [next, meter.el, again],
    /** @returns {string} the password, or '' after showing what is wrong */
    read() {
      const pw = next.value();
      const est = estimate(pw, { min: MIN, userInputs: inputs() });
      if ([...pw].length < MIN || est.score < 2) {
        next.setError(est.warning || est.tips[0] || 'This password is too easy to guess.');
        next.input.focus();
        return '';
      }
      if (again.value() !== pw) {
        again.setError('The passwords don’t match.');
        again.input.focus();
        return '';
      }
      return pw;
    },
  };
}

/** Shows a recovery key until it was saved. @param {string} key @param {string} [title] */
export function showRecoveryKey(key, title = 'Save your recovery key') {
  const b = boot();
  const inst = b.instance || 'FileParcel';
  return showSecretOnce({
    title,
    intro: 'If you forget your message password, this key opens your messages. Keep it in a password manager or on paper, not on this server.',
    secret: key,
    label: 'Recovery key',
    what: 'Recovery key',
    filename: `${inst.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-message-recovery-key.txt`,
    fileContent: `${inst} recovery key for the private messages of ${username()}\nCreated ${new Date().toISOString()}\n\n${key}\n\nWhoever has this key and can sign in to your account can read your messages.\n`,
    warning: 'It is shown only once, and nobody can look it up for you. Without it and without your password, your messages cannot be read again, not even by an administrator.',
  });
}

/**
 * A dialog around a form, resolved with what `run` returned, or null when it was closed.
 * @template T
 * @param {{title: string, intro: import('../core/dom.js').Child, fields: any[], submit: string, danger?: boolean, run: (values: Record<string, any>) => Promise<T | undefined>, after?: Element | null}} o
 *   run: undefined keeps the dialog open
 * @returns {Promise<T | null>}
 */
function ask(o) {
  return new Promise((resolve) => {
    const f = form({
      fields: [managerName(), ...o.fields],
      submitLabel: o.submit,
      submitVariant: o.danger ? 'danger' : 'primary',
      cancel: () => d.close(null),
      onSubmit: async (values) => {
        const res = await o.run(values);
        if (res !== undefined) d.close(res);
      },
    });
    const d = dialog({ title: o.title, size: 'sm', body: h('div', { class: 'stack' }, o.intro, f.el, o.after || null), onClose: (v) => resolve(v ?? null) });
    d.open();
  });
}

/** @param {...string} text */
const paragraphs = (...text) => h('div', { class: 'stack-sm' }, text.map((t) => h('p', { class: 'muted text-sm', text: t })));

/**
 * Sets up private messages, or starts over with new keys (`replace`: the id of the ones in use).
 * @param {{replace?: string}} [o]
 * @returns {Promise<Identity | null>}
 */
export async function setUpDialog(o = {}) {
  const pw = newPassword();
  const made = await ask({
    title: o.replace ? 'Start over with new message keys' : 'Set up private messages',
    intro: o.replace
      ? alertEl('warning', 'Your old messages stay locked for good', 'Group and personal messages you received so far cannot be read by you any more. The others keep theirs, and are told that your security code changed.')
      : paragraphs('Messages to people and groups are encrypted in your browser before they are sent. Nobody else can read them: not an administrator, and nobody who gets hold of the server or a backup.',
        'That takes a password of its own. You need it again on every new device.'),
    fields: [...pw.fields, keepBox()],
    submit: o.replace ? 'Start over' : 'Set up',
    danger: !!o.replace,
    run: async (v) => {
      const password = pw.read();
      if (!password) return undefined;
      return setUp(/** @type {any} */ (session.peek()).user.id, password, { replace: o.replace, keep: v.keep });
    },
  });
  if (!made) return null;
  await showRecoveryKey(made.recovery);
  return made.identity;
}

/** "Forgot both?" @param {OwnKeys} own @returns {Promise<Identity | null>} */
export async function startOver(own) {
  const ok = await confirm({
    title: 'Start over with new message keys?',
    message: 'Only do this when you have lost both your message password and your recovery key. Every group and personal message you have now stays unreadable for you.',
    danger: true,
    confirmLabel: 'Continue',
  });
  return ok ? setUpDialog({ replace: own.identity.id }) : null;
}

/**
 * Opens the keys with the recovery key, and asks for a new password right away.
 * @param {OwnKeys} own
 * @returns {Promise<Identity | null>}
 */
export function recoverDialog(own) {
  const key = field({ label: 'Recovery key', name: 'recovery', required: true, placeholder: 'FPMK-…', autocomplete: 'off', attrs: { spellcheck: false, autocapitalize: 'characters' } });
  const pw = newPassword();
  return ask({
    title: 'Use your recovery key',
    intro: paragraphs('It opens your messages, and you choose a new message password.'),
    fields: [key, ...pw.fields, keepBox()],
    submit: 'Open my messages',
    run: async (v) => {
      const password = pw.read();
      if (!password) return undefined;
      const typed = { recovery: v.recovery };
      await changeLocks(own, typed, { password });
      const identity = await unlock(own, typed, v.keep);
      toast.success('Your message password was changed');
      return identity;
    },
  });
}

/** Another message password. @param {OwnKeys} own */
export async function changePasswordDialog(own) {
  const current = field({ label: 'Current message password', name: 'password', type: 'password', autocomplete: 'current-password', required: true });
  const pw = newPassword();
  await ask({
    title: 'Change your message password',
    intro: paragraphs('Your messages and your recovery key stay as they are. Other devices keep working until you sign out there.'),
    fields: [current, ...pw.fields],
    submit: 'Change password',
    run: async (v) => {
      const password = pw.read();
      if (!password) return undefined;
      await changeLocks(own, { password: v.password }, { password });
      toast.success('Your message password was changed');
      return true;
    },
  });
}

/** Another recovery key. @param {OwnKeys} own */
export async function newRecoveryDialog(own) {
  const current = field({ label: 'Message password', name: 'password', type: 'password', autocomplete: 'current-password', required: true });
  const key = await ask({
    title: 'Make a new recovery key',
    intro: paragraphs('The one you have now stops working.'),
    fields: [current],
    submit: 'Make a new key',
    run: (v) => changeLocks(own, { password: v.password }, { recovery: true }),
  });
  if (key) await showRecoveryKey(key, 'Your new recovery key');
}

/**
 * The card that stands in for a private conversation until the keys are open.
 * @param {{own: OwnKeys | null, onOpen: (identity: Identity) => void}} o `own` is null before the first setup
 * @returns {HTMLElement}
 */
export function keyCard(o) {
  /** @param {Promise<Identity | null>} p */
  const then = async (p) => {
    try {
      const identity = await p;
      if (identity) o.onOpen(identity);
    } catch (err) {
      if (!(err instanceof ApiError && err.aborted)) toast.error(err);
    }
  };
  if (!o.own) {
    return h('div', { class: 'chat-card stack' },
      h('h2', { text: 'Write in private' }),
      paragraphs('Messages to people and groups are encrypted in your browser. Only the people in the conversation can read them, not even an administrator of this server.',
        'To start, choose a message password. Until then you can read and write in the public chat only.'),
      button({ label: 'Set up private messages', icon: 'lock', variant: 'primary', onClick: () => then(setUpDialog()) }));
  }
  const own = o.own;
  const pw = field({ label: 'Message password', name: 'password', type: 'password', autocomplete: 'current-password', required: true });
  const f = form({
    fields: [managerName(), pw, keepBox()],
    submitLabel: 'Open my messages',
    submitIcon: 'unlock',
    onSubmit: async (v) => o.onOpen(await unlock(own, { password: v.password }, v.keep)),
  });
  return h('div', { class: 'chat-card stack' },
    h('h2', { text: 'Your messages are locked' }),
    paragraphs('Enter your message password to read and write private messages on this device.'),
    f.el,
    h('div', { class: 'cluster' },
      button({ label: 'Use my recovery key', variant: 'ghost', size: 'sm', onClick: () => then(recoverDialog(own)) }),
      button({ label: 'I lost both', variant: 'ghost', size: 'sm', onClick: () => then(startOver(own)) })));
}
