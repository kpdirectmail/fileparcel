// @ts-check
/**
 * Dialogs about other people: who to write to, who is in a conversation, and the security code to compare.
 * @module chat/people-ui
 */
import { h, icon } from '../core/dom.js';
import { api, itemsOf, ApiError, errorMessage } from '../core/api.js';
import { initials } from '../core/format.js';
import { dialog } from '../components/dialog.js';
import { button } from '../components/button.js';
import { field } from '../components/field.js';
import { badge } from '../components/badge.js';
import { toast } from '../components/toast.js';
import { accept, trust } from './client.js';
import { securityCode } from './crypto.js';

/** @typedef {import('./client.js').Member} Member */
/** @typedef {import('./client.js').Conversation} Conversation */

/** @param {{display_name?: string, username?: string} | null | undefined} u */
export const nameOf = (u) => u?.display_name || u?.username || 'Former account';

/** @param {string} name */
export const avatar = (name) => h('span', { class: 'avatar', attrs: { 'aria-hidden': 'true' }, text: initials(name) });

/**
 * Lets the user choose somebody to write to.
 * @returns {Promise<Conversation | null>} the conversation with them
 */
export function newMessageDialog() {
  return new Promise((resolve) => {
    let seq = 0;
    let timer = 0;
    const list = h('ul', { class: 'chat-people', attrs: { role: 'list', 'aria-live': 'polite' } });
    const note = h('p', { class: 'muted text-sm' });
    const search = field({
      label: 'Name', name: 'q', type: 'search', autocomplete: 'off', placeholder: 'Search by name or user name', hideLabel: true, autofocus: true,
      onInput: () => {
        clearTimeout(timer);
        timer = window.setTimeout(load, 200);
      },
    });
    const load = async () => {
      const my = ++seq;
      try {
        const people = itemsOf(await api.get('/chat/people', { query: { q: search.value().trim() } }));
        if (my !== seq) return;
        list.replaceChildren(...people.map((p) => h('li', null, h('button', { class: 'chat-person', attrs: { type: 'button' }, on: { click: () => choose(p) } },
          avatar(nameOf(p)),
          h('span', { class: 'chat-person-name' }, h('strong', { attrs: { dir: 'auto' }, text: nameOf(p) }), h('small', { class: 'muted', text: p.ready ? `@${p.username}` : `@${p.username} · has not set up private messages yet` }))))));
        note.textContent = people.length ? '' : search.value().trim()
          ? 'Nobody you can write to has this name.'
          : 'There is nobody you can write to yet. You can write to people you share a group with.';
      } catch (err) {
        if (my !== seq || (err instanceof ApiError && err.aborted)) return;
        note.textContent = errorMessage(err);
      }
    };
    /** @param {any} p */
    const choose = async (p) => {
      try {
        d.close(await api.post('/chat/direct', { user_id: p.id }));
      } catch (err) {
        toast.error(err);
      }
    };
    const d = dialog({
      title: 'New message',
      size: 'sm',
      body: h('div', { class: 'stack' }, search.el, list, note),
      onClose: (v) => {
        clearTimeout(timer);
        seq += 1;
        resolve(v || null);
      },
    });
    d.open();
    load();
  });
}

/**
 * The security code between the signed-in person and somebody else.
 * @param {string} me user id @param {import('./crypto.js').PublicIdentity} own @param {Member} member with an identity
 * @returns {Promise<boolean>} whether the codes were said to match
 */
export async function securityCodeDialog(me, own, member) {
  const theirs = /** @type {import('./crypto.js').PublicIdentity} */ (member.identity);
  let code;
  try {
    code = await securityCode(own, theirs);
  } catch (err) {
    toast.error(err);
    return false;
  }
  const state = await trust(me, theirs);
  const name = nameOf(member);
  return new Promise((resolve) => {
    dialog({
      title: `Security code with ${name}`,
      size: 'sm',
      body: h('div', { class: 'stack' },
        h('p', { class: 'muted text-sm', text: `Ask ${name} to open the same page, and compare the numbers when you meet or on the phone. If they are the same on both screens, nobody can read along between you, not even this server.` }),
        h('div', { class: 'chat-code', attrs: { 'aria-label': 'Security code' } }, code.map((g) => h('span', { text: g }))),
        state === 'verified' ? h('p', null, badge({ text: 'You compared this code', kind: 'success', icon: 'shield-check' })) : null,
        state.startsWith('changed') ? h('p', { class: 'text-sm', text: `${name} has new message keys since you last wrote. That happens when somebody starts over after losing their message password.` }) : null),
      actions: [
        { label: state === 'verified' ? 'Close' : 'Not now', variant: 'ghost', value: false },
        state === 'verified' ? null : { label: 'The codes match', variant: 'primary', icon: 'shield-check', value: true },
      ].filter((a) => a !== null),
      onClose: async (v) => {
        if (v === true) await accept(me, theirs, true);
        resolve(v === true);
      },
    }).open();
  });
}

/**
 * Who is in a conversation, and how it is protected.
 * @param {{me: string, own: import('./crypto.js').PublicIdentity | null, detail: Conversation, onVerified: () => void}} o
 */
export async function membersDialog(o) {
  const { detail } = o;
  if (!detail.encrypted) {
    dialog({
      title: 'Public chat',
      size: 'sm',
      body: h('div', { class: 'stack' },
        h('p', { text: 'Everybody with an account who can open the public workspace can read this chat.' }),
        h('p', { class: 'muted text-sm', text: 'It is encrypted on the way and stored encrypted, but the server itself can read it. For anything private, write to a person or a group: those messages are encrypted in your browser.' })),
      actions: [{ label: 'Close', variant: 'primary' }],
    }).open();
    return;
  }
  const rows = [];
  for (const m of detail.members || []) {
    const mine = m.id === o.me;
    const state = m.identity && !mine ? await trust(o.me, m.identity) : '';
    const { identity } = m;
    rows.push(h('li', { class: 'chat-member' },
      avatar(nameOf(m)),
      h('span', { class: 'chat-person-name' },
        h('strong', { attrs: { dir: 'auto' }, text: mine ? `${nameOf(m)} (you)` : nameOf(m) }),
        h('small', { class: 'muted', text: [`@${m.username}`, detail.kind === 'group' && m.role === 'moderate' ? 'manager' : '', identity ? '' : 'cannot read along yet: no message password'].filter(Boolean).join(' · ') })),
      state === 'verified' ? badge({ text: 'Compared', kind: 'success', icon: 'shield-check' }) : null,
      identity && !mine && o.own ? button({
        label: 'Security code',
        size: 'sm',
        variant: 'ghost',
        onClick: async () => {
          if (await securityCodeDialog(o.me, /** @type {any} */ (o.own), m)) o.onVerified();
        },
      }) : null));
  }
  dialog({
    title: detail.kind === 'group' ? `Members of ${detail.name}` : 'Who can read this',
    size: 'md',
    body: h('div', { class: 'stack' },
      h('p', { class: 'chat-lock-note' }, icon('lock', { size: 16 }), h('span', { text: 'Encrypted in the browsers of the people below. Nobody else can read it, not even an administrator. The server does see who writes to whom, and when.' })),
      h('ul', { class: 'chat-members', attrs: { role: 'list' } }, rows)),
    actions: [{ label: 'Close', variant: 'primary' }],
  }).open();
}
