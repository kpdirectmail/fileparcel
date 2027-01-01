// @ts-check
/**
 * linkedText(text) → Node[]
 * Text somebody wrote, with its http(s) addresses as links. Nothing else is interpreted, and the address itself stays
 * visible and is written from left to right whatever surrounds it, so a link cannot claim to lead somewhere else. Links open in a new tab without a way back to this one.
 * @module components/linked-text
 */
import { h } from '../core/dom.js';

/** Ends at characters that turn the direction of writing: they could make an address look like another one. */
const ADDRESS = /https?:\/\/[^\s<>"'`\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]+/gi;
/** Punctuation that ends the sentence, not the address. */
const TRAILING = /[.,;:!?…]+$/;

/** @param {string} url @returns {string} the address without what belongs to the text around it */
function trimAddress(url) {
  let out = url.replace(TRAILING, '');
  for (const [open, close] of ['()', '[]', '{}']) {
    while (out.endsWith(close) && out.split(close).length > out.split(open).length) out = out.slice(0, -1).replace(TRAILING, '');
  }
  return out;
}

/** @param {string} text @returns {(string | HTMLElement)[]} */
export function linkedText(text) {
  /** @type {(string | HTMLElement)[]} */
  const out = [];
  let at = 0;
  for (const m of text.matchAll(ADDRESS)) {
    const shown = trimAddress(m[0]);
    let url;
    try { url = new URL(shown); } catch { continue; }
    if (!/^https?:$/.test(url.protocol) || !url.hostname) continue;
    const start = /** @type {number} */ (m.index);
    out.push(text.slice(at, start), h('a', { href: url.href, attrs: { target: '_blank', rel: 'noopener noreferrer nofollow', dir: 'ltr' }, text: shown }));
    at = start + shown.length;
  }
  out.push(text.slice(at));
  return out.filter((n) => n !== '');
}
