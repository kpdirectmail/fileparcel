// @ts-check
/**
 * choiceList({label, help, options, value, disabled}) → {el, value(), setError()}
 * Chooses some of a fixed set of things and their order: a list with a checkbox and "up" and "down" buttons per
 * entry. What is not chosen stays in the list, below the rest at first, and keeps its place when it is ticked.
 * @module components/choice-list
 */
import { h, icon, announce } from '../core/dom.js';
import { iconButton } from './button.js';

/** @typedef {{id: string, label: string, icon?: string}} Choice */

let seq = 0;

/**
 * @param {{label: string, help?: string, options: Choice[], value: string[], disabled?: boolean}} opts
 * @returns {{el: HTMLElement, value: () => string[], setError: (m: string | null) => void}}
 */
export function choiceList(opts) {
  const id = `choices-${++seq}`;
  const err = h('p', { class: 'field-error', id: `${id}-e`, attrs: { 'aria-live': 'polite' } });
  const list = h('ul', { class: 'choice-list', attrs: { role: 'list' } });
  /** The ids of the entries by element. @type {Map<Element, {id: string, label: string, box: HTMLInputElement, up: HTMLButtonElement, down: HTMLButtonElement}>} */
  const rows = new Map();

  const sync = () => {
    for (const [el, r] of rows) {
      r.up.disabled = !!opts.disabled || !el.previousElementSibling;
      r.down.disabled = !!opts.disabled || !el.nextElementSibling;
      el.toggleAttribute('data-off', !r.box.checked);
    }
  };

  /** @param {HTMLElement} el @param {-1 | 1} dir */
  const move = (el, dir) => {
    const r = rows.get(el);
    const other = dir < 0 ? el.previousElementSibling : el.nextElementSibling;
    if (!r || !other) return;
    // the neighbour moves, so that the focus stays on the button
    if (dir < 0) el.after(other);
    else el.before(other);
    sync();
    const btn = dir < 0 ? r.up : r.down;
    if (btn.disabled) (dir < 0 ? r.down : r.up).focus();
    announce(`${r.label}: ${[...list.children].indexOf(el) + 1} of ${rows.size}`);
  };

  const byId = new Map(opts.options.map((o) => [o.id, o]));
  const chosen = opts.value.filter((v) => byId.has(v));
  for (const v of [...chosen, ...opts.options.map((o) => o.id).filter((v) => !chosen.includes(v))]) {
    const o = /** @type {Choice} */ (byId.get(v));
    const box = /** @type {HTMLInputElement} */ (h('input', { attrs: { type: 'checkbox' }, checked: chosen.includes(v), disabled: !!opts.disabled, on: { change: sync } }));
    const up = iconButton({ icon: 'chevron-up', label: `Move ${o.label} up`, size: 'sm', onClick: () => move(el, -1) });
    const down = iconButton({ icon: 'chevron-down', label: `Move ${o.label} down`, size: 'sm', onClick: () => move(el, 1) });
    const el = h('li', { class: 'choice-item', dataset: { choice: v } },
      h('label', { class: 'check' }, box, o.icon ? icon(o.icon, { size: 18 }) : null, h('span', { text: o.label })),
      h('span', { class: 'choice-move' }, up, down));
    rows.set(el, { id: v, label: o.label, box, up, down });
    list.append(el);
  }
  sync();

  const el = h('fieldset', { class: 'choices', attrs: { 'aria-describedby': [opts.help && `${id}-h`, `${id}-e`].filter(Boolean).join(' ') } },
    h('legend', { class: 'field-label', text: opts.label }),
    opts.help ? h('p', { class: 'field-help', id: `${id}-h`, text: opts.help }) : null,
    list,
    err);
  return {
    el,
    value: () => [...list.children].map((c) => rows.get(c)).filter((r) => r?.box.checked).map((r) => /** @type {any} */ (r).id),
    setError: (m) => { err.textContent = m || ''; },
  };
}
