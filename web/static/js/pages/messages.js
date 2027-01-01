// @ts-check
/**
 * Messages — /messages and /messages/:id (§13.2): the conversations on one side, the open one on the other; on phones
 * one after the other. Private conversations need the account's message keys (chat/keys-ui.js); the public chat works
 * without them.
 * @module pages/messages
 */
import { h, icon } from '../core/dom.js';
import { errorMessage } from '../core/api.js';
import { navigate } from '../core/router.js';
import { effect, session, signal } from '../core/store.js';
import { dayLabel, time, toDate, dateTime } from '../core/format.js';
import { button, iconButton } from '../components/button.js';
import { emptyState } from '../components/empty-state.js';
import { pageHeader } from '../components/page-header.js';
import { menu } from '../components/menu.js';
import { skeleton } from '../components/progress.js';
import { toast } from '../components/toast.js';
import { alertEl } from './admin/common.js';
import { chatState, messagesOn, refreshChat } from '../chat/state.js';
import { available } from '../chat/crypto.js';
import { lock, onLock, openedKeys } from '../chat/client.js';
import { conversation, dropDrafts } from '../chat/conversation.js';
import { changePasswordDialog, keyCard, newRecoveryDialog, startOver } from '../chat/keys-ui.js';
import { avatar, newMessageDialog } from '../chat/people-ui.js';

export const title = 'Messages';

/** @param {any} c core.ChatConversation */
const kindText = (c) => (c.kind === 'public' ? 'Everyone' : c.kind === 'group' ? 'Group' : c.partner ? `@${c.partner.username}` : 'Former account');

/** "14:03" today, otherwise the day. @param {string} at */
const shortTime = (at) => {
  const d = toDate(at);
  if (!d) return '';
  const day = dayLabel(d);
  return day === 'Today' ? time(d) : day;
};

/**
 * @param {HTMLElement} root
 * @param {import('../core/router.js').PageContext} ctx
 */
export function mount(root, ctx) {
  if (!messagesOn()) {
    root.append(pageHeader({ title }), emptyState({ icon: 'message', title: 'Messages are switched off', text: 'An administrator of this server switched them off.' }));
    return undefined;
  }
  if (!available()) {
    root.append(pageHeader({ title }), alertEl('warning', 'Messages need a secure connection', 'Open FileParcel with an address that starts with https://.'));
    return undefined;
  }
  const userId = /** @type {any} */ (session.peek()).user.id;
  const openId = ctx.params.id || '';
  /** The opened keys; undefined until this browser was asked. @type {import('../core/store.js').Signal<import('../chat/crypto.js').Identity | null | undefined>} */
  const keys = signal(/** @type {import('../chat/crypto.js').Identity | null | undefined} */ (undefined));

  const keyMenu = iconButton({ icon: 'settings', label: 'Message settings', onClick: (e) => openKeyMenu(/** @type {HTMLElement} */ (e.currentTarget)) });
  const listEl = h('ul', { class: 'chat-list', attrs: { role: 'list' } });
  const side = h('div', { class: 'chat-side' },
    h('header', { class: 'chat-side-head' },
      h('h1', { class: 'chat-heading', attrs: { tabindex: '-1' }, text: title }),
      keyMenu,
      iconButton({ icon: 'edit', label: 'New message', variant: 'primary', onClick: () => startNew() })),
    h('div', { class: 'chat-side-keys' }),
    listEl);
  const sideKeys = /** @type {HTMLElement} */ (side.children[1]);
  const main = h('div', { class: 'chat-main' });
  root.append(h('div', { class: 'chat', dataset: { open: openId ? 'chat' : 'list' } }, side, main));

  /** @type {ReturnType<typeof conversation> | null} */
  let open = null;
  /** What `main` shows now, so that a new count in the list does not rebuild it. */
  let shown = '';
  const close = () => {
    open?.destroy();
    open = null;
  };
  /** @param {string} what @param {() => Node[]} make */
  const show = (what, make) => {
    if (shown === what) return;
    shown = what;
    close();
    main.replaceChildren(...make());
  };

  /** @returns {import('../chat/keys-ui.js').OwnKeys | null} */
  const own = () => (chatState.peek()?.identity ? /** @type {any} */ (chatState.peek()) : null);

  /** @param {import('../chat/crypto.js').Identity} identity */
  const opened = async (identity) => {
    keys.value = identity;
    await refreshChat().catch(() => {});
  };
  const card = () => keyCard({ own: own(), onOpen: opened });

  async function startNew() {
    if (!keys.peek()) {
      toast.info(own() ? 'Open your messages first.' : 'Set up private messages first.');
      if (openId) navigate('/messages');
      return;
    }
    const c = await newMessageDialog();
    if (!c) return;
    await refreshChat().catch(() => {});
    navigate(`/messages/${encodeURIComponent(c.id)}`);
  }

  /** @param {HTMLElement} anchor */
  function openKeyMenu(anchor) {
    const o = own();
    menu({
      anchor,
      align: 'end',
      title: 'Message settings',
      items: !o ? [{ header: 'You have not set up private messages yet.' }] : [
        keys.peek() ? { label: 'Lock my messages on this device', icon: 'lock', onClick: () => { lock(); } } : null,
        { label: 'Change message password', icon: 'key', onClick: () => changePasswordDialog(o) },
        { label: 'Make a new recovery key', icon: 'rotate', onClick: () => newRecoveryDialog(o) },
        { divider: true },
        { label: 'Start over with new keys', icon: 'alert-triangle', danger: true, onClick: async () => { const i = await startOver(o).catch((err) => { toast.error(err); return null; }); if (i) opened(i); } },
      ].filter((i) => i !== null),
    });
  }

  /** @param {any} st core.ChatState */
  function drawList(st) {
    listEl.replaceChildren(...st.conversations.map((/** @type {any} */ c) => {
      const locked = c.encrypted && !keys.peek();
      const name = c.name || 'Former account';
      return h('li', null, h('a', {
        class: 'chat-item',
        href: `/messages/${encodeURIComponent(c.id)}`,
        attrs: { 'aria-current': c.id === openId ? 'true' : null },
        dataset: { unread: (c.unread > 0 && !c.muted) || null },
      },
      c.kind === 'direct' ? avatar(name) : h('span', { class: 'avatar', attrs: { 'aria-hidden': 'true' } }, icon(c.kind === 'group' ? 'users' : 'globe', { size: 18 })),
      h('span', { class: 'chat-item-text' },
        h('strong', { attrs: { dir: 'auto' }, text: name }),
        h('small', null, c.encrypted ? icon('lock', { size: 12 }) : null, h('span', { text: kindText(c) }), locked && own() ? h('span', { text: '· locked' }) : null)),
      h('span', { class: 'chat-item-end' },
        c.last_at ? h('time', { attrs: { datetime: c.last_at, title: dateTime(c.last_at) }, text: shortTime(c.last_at) }) : null,
        h('span', { class: 'cluster' },
          c.muted ? icon('bell-off', { size: 14 }) : null,
          c.unread ? h('span', { class: 'nav-badge', attrs: { 'aria-label': `${c.unread} unread` }, text: c.unread > 99 ? '99+' : String(c.unread) }) : null))));
    }));
  }

  /** @param {any} st */
  function drawMain(st) {
    const k = keys.peek();
    const c = st.conversations.find((/** @type {any} */ x) => x.id === openId);
    if (!openId) {
      show(k ? 'none' : `keys-${st.identity?.id || ''}`, () => [k
        ? emptyState({ icon: 'message', title: 'Choose a conversation', text: 'Or write to somebody new.', action: { label: 'New message', icon: 'edit', onClick: () => startNew() } })
        : card()]);
      return;
    }
    if (!c) {
      show('gone', () => [emptyState({ icon: 'message', title: 'This conversation is not available', text: 'It does not exist any more, or you are not in it.', action: { label: 'All messages', href: '/messages', variant: 'secondary' } })]);
      return;
    }
    if (c.encrypted && !k) {
      show(`keys-${st.identity?.id || ''}`, () => [card()]);
      return;
    }
    show(`open-${c.id}-${c.encrypted ? /** @type {any} */ (k).id : ''}`, () => {
      open = conversation({ id: c.id, userId, encrypted: c.encrypted, identity: c.encrypted ? /** @type {any} */ (k) : null, own: st.identity || null, onGone: () => { refreshChat().catch(() => navigate('/messages')); } });
      return [open.el];
    });
  }

  const stop = effect(() => {
    const st = chatState.value;
    const k = keys.value;
    if (!st || k === undefined) return;
    keyMenu.hidden = !st.identity;
    // on phones the list is the first page: the setup belongs there
    const note = k ? '' : st.identity ? 'locked' : 'setup';
    if (sideKeys.dataset.note !== note) {
      sideKeys.dataset.note = note;
      sideKeys.replaceChildren(...(note ? [card()] : []));
    }
    drawList(st);
    drawMain(st);
  });

  listEl.append(h('li', null, skeleton(5, { rows: true })));
  const begin = async () => {
    try {
      await refreshChat();
      const st = chatState.peek();
      if (ctx.signal.aborted || !st) return;
      keys.value = await openedKeys(userId, st.identity);
    } catch (err) {
      if (ctx.signal.aborted) return;
      main.replaceChildren(alertEl('danger', 'Your messages could not be loaded', errorMessage(err), button({ label: 'Retry', size: 'sm', onClick: () => { main.replaceChildren(); return begin(); } })));
    }
  };
  begin();
  // replaced on another device while this page is open
  const stopReplaced = effect(() => {
    const id = chatState.value?.identity?.id;
    const k = keys.peek();
    if (k && id && k.id !== id) openedKeys(userId, chatState.peek().identity).then((v) => { keys.value = v; });
  });
  const offLock = onLock(() => {
    dropDrafts();
    keys.value = null;
    toast.success('Your messages are locked on this device');
  });

  return () => {
    stop();
    stopReplaced();
    offLock();
    close();
  };
}
