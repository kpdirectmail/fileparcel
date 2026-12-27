// @ts-check
/**
 * What an upload does while the server cannot be reached (a dropped Wi-Fi, a restart, a laptop that slept): the
 * request that got no answer says nothing about its file, so both upload clients (upload/engine.js, and
 * public/share-upload.js for visitors) wait here until something answers, and only then send it again.
 * @module upload/outage
 */

/**
 * Whether the server answers: anything but no answer at all, or a proxy that cannot reach it. /healthz needs no
 * session and works while the server is locked or in maintenance.
 * @returns {Promise<boolean>}
 */
async function answers() {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 10_000);
  try {
    const res = await fetch('/healthz', { cache: 'no-store', credentials: 'omit', signal: ctrl.signal });
    return res.status < 502 || res.status > 504;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

/** Wait `ms`, or until the browser is online again. @param {number} ms */
function onlineOr(ms) {
  return new Promise((resolve) => {
    const end = () => {
      clearTimeout(timer);
      window.removeEventListener('online', end);
      resolve(undefined);
    };
    const timer = setTimeout(end, ms);
    window.addEventListener('online', end);
  });
}

/**
 * After a request without an answer: check whether the server can be reached, and wait until it can (asking 1 s →
 * 30 s apart, and at once when the browser is online again), however long that takes.
 * @param {{onDown?: () => void, stop?: () => boolean}} [o] onDown runs when it cannot be reached; stop ends the wait
 * @returns {Promise<boolean>} true: it could not be reached; false: it answers, so the failure was the request's own
 */
export async function waitOutage(o = {}) {
  for (let tries = 0; ; tries += 1) {
    if (await answers()) return tries > 0;
    if (!tries) o.onDown?.();
    if (o.stop?.()) return true;
    await onlineOr(Math.min(30_000, 1000 * 2 ** tries));
    if (o.stop?.()) return true;
  }
}
