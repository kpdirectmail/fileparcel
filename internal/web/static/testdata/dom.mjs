// A small DOM and fetch for running the modules of web/static/js in gjs, a JavaScript engine without a browser
// (js_run_test.go). It has what the tests need and no layout: every box is empty.
const noop = () => {};

globalThis.Event = class Event {
  constructor(type, init = {}) { Object.assign(this, { bubbles: false, cancelable: true, defaultPrevented: false, target: null }, init, { type }); }
  preventDefault() { this.defaultPrevented = true; }
  stopPropagation() { this.stopped = true; }
  stopImmediatePropagation() { this.stopped = true; }
};
for (const n of ['CustomEvent', 'MouseEvent', 'PointerEvent', 'KeyboardEvent']) globalThis[n] = class extends Event {};

globalThis.EventTarget = class EventTarget {
  addEventListener(type, fn, o) {
    this.ls ??= new Map();
    if (!this.ls.has(type)) this.ls.set(type, []);
    this.ls.get(type).push({ fn, once: !!o?.once });
  }
  removeEventListener(type, fn) { this.ls?.set(type, (this.ls.get(type) || []).filter((l) => l.fn !== fn)); }
  dispatchEvent(e) {
    e.target ??= this;
    for (let t = this; t && !e.stopped; t = e.bubbles ? t.parentNode : null) {
      e.currentTarget = t;
      for (const l of [...(t.ls?.get(e.type) || [])]) {
        if (l.once) t.removeEventListener(e.type, l.fn);
        (typeof l.fn === 'function' ? l.fn : l.fn.handleEvent).call(t, e);
      }
    }
    return !e.defaultPrevented;
  }
};
for (const n of ['addEventListener', 'removeEventListener', 'dispatchEvent']) globalThis[n] = EventTarget.prototype[n].bind(globalThis);

globalThis.Node = class Node extends EventTarget {
  childNodes = [];
  parentNode = null;
  get parentElement() { return this.parentNode; }
  get children() { return this.childNodes.filter((c) => c instanceof Element); }
  get firstChild() { return this.childNodes[0] || null; }
  get firstElementChild() { return this.children[0] || null; }
  get lastElementChild() { return this.children.at(-1) || null; }
  get nextSibling() { return this.parentNode?.childNodes[this.parentNode.childNodes.indexOf(this) + 1] || null; }
  get isConnected() { return this === document.documentElement || !!this.parentNode?.isConnected; }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(''); }
  set textContent(v) { this.replaceChildren(...(v === '' ? [] : [String(v)])); }
  contains(n) { for (let x = n; x; x = x.parentNode) if (x === this) return true; return false; }
  remove() {
    const p = this.parentNode;
    if (!p) return;
    if (this.contains(document.activeElement)) document.activeElement = document.body;
    p.childNodes.splice(p.childNodes.indexOf(this), 1);
    this.parentNode = null;
  }
  removeChild(c) { c.remove(); return c; }
  insertBefore(c, ref) {
    const n = c instanceof Node ? c : document.createTextNode(String(c));
    n.remove();
    this.childNodes.splice(ref ? this.childNodes.indexOf(ref) : this.childNodes.length, 0, n);
    n.parentNode = this;
    return n;
  }
  appendChild(c) { return this.insertBefore(c, null); }
  append(...cs) { for (const c of cs) this.appendChild(c); }
  prepend(...cs) { const f = this.firstChild; for (const c of cs) this.insertBefore(c, f); }
  before(...cs) { for (const c of cs) this.parentNode.insertBefore(c, this); }
  after(...cs) { const f = this.nextSibling; for (const c of cs) this.parentNode.insertBefore(c, f); }
  replaceWith(...cs) { this.before(...cs); this.remove(); }
  replaceChildren(...cs) { for (const c of [...this.childNodes]) c.remove(); this.append(...cs); }
};
globalThis.Text = class Text extends Node {
  constructor(t) { super(); this.data = t; }
  get textContent() { return this.data; }
};

const kebab = (s) => s.replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`);
/** One compound selector: tag, #id, .class, [attr], [attr="value"], :not(…); other pseudo-classes match nothing. */
function matchOne(el, sel) {
  const parts = sel.match(/:not\((?:[^()]|\([^()]*\))*\)|\[[^\]]*\]|[#.:]?[\w*-]+/g) || [];
  return parts.every((p) => {
    if (p.startsWith(':not(')) return !el.matches(p.slice(5, -1));
    if (p[0] === '#') return el.id === p.slice(1);
    if (p[0] === '.') return el.classList.contains(p.slice(1));
    if (p[0] === ':') return p === ':scope' || p === ':modal';
    if (p[0] !== '[') return p === '*' || el.localName === p;
    const [, name, op, val] = /^\[([\w-]+)(?:([\^*$]?)="?([^"]*)"?)?\]$/.exec(p);
    const v = el.getAttribute(name);
    if (v === null || val === undefined) return v !== null;
    return op === '^' ? v.startsWith(val) : op === '*' ? v.includes(val) : op === '$' ? v.endsWith(val) : v === val;
  });
}

globalThis.Element = class Element extends Node {
  constructor(tag) {
    super();
    this.localName = tag;
    this.attrs = new Map();
    const css = new Map();
    this.style = { setProperty: (k, v) => css.set(k, v), removeProperty: (k) => css.delete(k), getPropertyValue: (k) => css.get(k) || '' };
    this.dataset = new Proxy({}, {
      get: (_, k) => this.getAttribute(`data-${kebab(String(k))}`) ?? undefined,
      set: (_, k, v) => { this.setAttribute(`data-${kebab(k)}`, v); return true; },
      deleteProperty: (_, k) => { this.removeAttribute(`data-${kebab(k)}`); return true; },
    });
    const list = () => (this.getAttribute('class') || '').split(/\s+/).filter(Boolean);
    this.classList = {
      contains: (c) => list().includes(c),
      add: (...cs) => this.setAttribute('class', [...new Set([...list(), ...cs])].join(' ')),
      remove: (...cs) => this.setAttribute('class', list().filter((c) => !cs.includes(c)).join(' ')),
      toggle: (c, on = !list().includes(c)) => (on ? this.classList.add(c) : this.classList.remove(c)),
    };
    Object.assign(this, { clientWidth: 0, clientHeight: 0, offsetHeight: 0, scrollTop: 0, scrollWidth: 0 });
  }
  get options() { return this.querySelectorAll('option'); }
  get tagName() { return this.localName.toUpperCase(); }
  getAttribute(n) { return this.attrs.get(n) ?? null; }
  setAttribute(n, v) { this.attrs.set(n, String(v)); }
  hasAttribute(n) { return this.attrs.has(n); }
  removeAttribute(n) { this.attrs.delete(n); }
  toggleAttribute(n, on = !this.attrs.has(n)) { if (on) this.setAttribute(n, ''); else this.removeAttribute(n); return on; }
  matches(sel) {
    return sel.split(/,(?![^(]*\))/).some((s) => {
      const [last, ...up] = s.trim().split(/\s*>\s*|\s+/).filter(Boolean).reverse();
      if (!matchOne(this, last)) return false;
      let x = this;
      return up.every((c) => { do x = x.parentNode; while (x && !matchOne(x, c)); return !!x; });
    });
  }
  closest(sel) { for (let x = this; x; x = x.parentNode) if (x.matches(sel)) return x; return null; }
  querySelectorAll(sel) { return this.children.flatMap((c) => [...(c.matches(sel) ? [c] : []), ...c.querySelectorAll(sel)]); }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  getBoundingClientRect() { return { top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 }; }
  getClientRects() { return [this.getBoundingClientRect()]; }
  focus() { if (this.isConnected) { document.activeElement = this; this.dispatchEvent(new Event('focusin', { bubbles: true })); } }
  blur() { document.activeElement = document.body; }
  click() {
    if (this.disabled) return;
    const e = new MouseEvent('click', { bubbles: true });
    if (this.dispatchEvent(e) && this.localName === 'button' && this.getAttribute('type') === 'submit') this.closest('form')?.requestSubmit();
  }
  requestSubmit() { this.dispatchEvent(new Event('submit', { bubbles: true })); }
  showModal() { this.setAttribute('open', ''); }
  close() { if (this.hasAttribute('open')) { this.removeAttribute('open'); this.dispatchEvent(new Event('close')); } }
  scrollIntoView() {}
  select() {}
  setCustomValidity() {}
  checkValidity() { return true; }
  reportValidity() { return true; }
};
// properties that mirror an attribute
for (const p of ['id', 'type', 'name', 'href', 'src', 'title']) {
  Object.defineProperty(Element.prototype, p, { get() { return this.getAttribute(p) ?? ''; }, set(v) { this.setAttribute(p, v); } });
}
for (const p of ['hidden', 'disabled', 'open']) {
  Object.defineProperty(Element.prototype, p, { get() { return this.hasAttribute(p); }, set(v) { this.toggleAttribute(p, !!v); } });
}
for (const n of ['HTMLElement', 'HTMLInputElement', 'HTMLSelectElement', 'HTMLTextAreaElement', 'HTMLButtonElement', 'HTMLFormElement', 'HTMLDialogElement', 'HTMLAnchorElement', 'SVGElement']) {
  const tag = { HTMLInputElement: 'input', HTMLSelectElement: 'select', HTMLTextAreaElement: 'textarea', HTMLButtonElement: 'button', HTMLFormElement: 'form', HTMLDialogElement: 'dialog', HTMLAnchorElement: 'a', SVGElement: 'svg' }[n];
  globalThis[n] = class { static [Symbol.hasInstance](x) { return x instanceof Element && (!tag || x.localName === tag); } };
}

globalThis.document = Object.assign(new Element('#document'), {
  createElement: (t) => Object.assign(new Element(t), t === 'input' || t === 'textarea' || t === 'select' ? { value: '', checked: false } : {}),
  createElementNS: (_, t) => new Element(t),
  createTextNode: (t) => new Text(t),
  getElementById: (id) => document.querySelector(`#${id}`),
  documentElement: new Element('html'),
  body: new Element('body'),
  visibilityState: 'visible',
});
document.appendChild(document.documentElement);
document.documentElement.appendChild(document.body);
document.activeElement = document.body;

/** location.reload() and location.assign() are recorded, not followed. */
export const visits = [];
globalThis.location = {
  origin: 'https://files.test', protocol: 'https:', host: 'files.test', hostname: 'files.test', href: 'https://files.test/files', pathname: '/files', search: '', hash: '',
  reload: () => { visits.push('reload'); },
  assign: (u) => { visits.push(String(u)); },
};
Object.assign(globalThis, {
  history: { state: null, pushState: noop, replaceState: noop },
  navigator: { userAgent: 'gjs', platform: 'Linux', onLine: true },
  innerWidth: 1280, innerHeight: 800, scrollX: 0, scrollY: 0, scrollTo: noop,
  matchMedia: () => ({ matches: false, addEventListener: noop, removeEventListener: noop }),
  getComputedStyle: () => ({ getPropertyValue: () => '', visibility: 'visible' }),
  requestAnimationFrame: (fn) => setTimeout(fn, 0),
  cancelAnimationFrame: (id) => clearTimeout(id),
  queueMicrotask: (fn) => { Promise.resolve().then(fn); },
  CSS: { escape: (s) => s },
});
const stored = new Map();
globalThis.localStorage = {
  getItem: (k) => stored.get(k) ?? null, setItem: (k, v) => { stored.set(k, String(v)); }, removeItem: (k) => { stored.delete(k); },
  key: (i) => [...stored.keys()][i] ?? null, get length() { return stored.size; },
};

globalThis.URLSearchParams = class URLSearchParams {
  list = [];
  constructor(q = '') { for (const p of String(q).replace(/^\?/, '').split('&').filter(Boolean)) this.append(...p.split('=').map(decodeURIComponent)); }
  get(k) { return this.list.find(([x]) => x === k)?.[1] ?? null; }
  delete(k) { this.list = this.list.filter(([x]) => x !== k); }
  append(k, v) { this.list.push([k, String(v)]); }
  set(k, v) { this.list = this.list.filter(([x]) => x !== k); this.append(k, v); }
  toString() { return this.list.map((p) => p.map(encodeURIComponent).join('=')).join('&'); }
};
globalThis.Headers = class Headers {
  map = new Map();
  constructor(o = {}) { for (const [k, v] of Object.entries(o)) this.set(k, v); }
  get(k) { return this.map.get(k.toLowerCase()) ?? null; }
  has(k) { return this.map.has(k.toLowerCase()); }
  set(k, v) { this.map.set(k.toLowerCase(), String(v)); }
};
for (const n of ['FormData', 'Blob', 'ReadableStream', 'File']) globalThis[n] ??= class {};
globalThis.AbortController = class AbortController {
  signal = Object.assign(new EventTarget(), { aborted: false });
  abort() { this.signal.aborted = true; this.signal.dispatchEvent(new Event('abort')); }
};

/** Every request, as {method, path, csrf, body}. */
export const requests = [];
let answer = () => ({ status: 404 });
/** The server: fn({method, path, csrf, body}) → {status, body} or a promise of it; a thrown error is a lost connection. */
export function serve(fn) { answer = fn; }
globalThis.fetch = async (path, init = {}) => {
  const req = { method: init.method || 'GET', path: String(path), csrf: init.headers?.get('X-FP-CSRF'), body: init.body ? JSON.parse(init.body) : undefined };
  requests.push(req);
  const { status = 200, body = {} } = await answer(req);
  const text = JSON.stringify(body);
  return { ok: status < 300, status, headers: new Headers({ 'Content-Type': 'application/json' }), json: async () => JSON.parse(text), text: async () => text };
};

/** The page's boot data (#fp-boot); call it before the first module is imported. */
export function bootAs(data) {
  const el = document.createElement('script');
  el.id = 'fp-boot';
  el.textContent = JSON.stringify(data);
  document.body.appendChild(el);
}
/** Lets timers and pending promises run. */
export const settle = (ms = 20) => new Promise((r) => { setTimeout(r, ms); });
export const key = (el, k, init = {}) => el.dispatchEvent(new KeyboardEvent('keydown', { bubbles: true, key: k, ctrlKey: false, metaKey: false, shiftKey: false, altKey: false, repeat: false, ...init }));
/** Fails the test unless got and want are the same (compared as JSON). */
export function same(what, got, want) {
  const [g, w] = [JSON.stringify(got), JSON.stringify(want)];
  if (g !== w) throw new Error(`${what}: got ${g}, want ${w}`);
}
