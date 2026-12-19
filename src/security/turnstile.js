import { config, TURNSTILE } from '../config.js';

// How long one Turnstile proof is trusted. The page renews it in advance (see public/human.js),
// so a real browser never sees a wait, while a script that cannot solve Turnstile is locked out
// of live endpoints after at most this long.
export const HUMAN_TTL = 3 * 60_000;

export async function turnstileOk(token, ip, log) {
  if (!TURNSTILE) return true; // Turnstile disabled (no keys): treat as passed
  if (typeof token !== 'string' || !token || token.length > 4096) return false;
  try {
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: new URLSearchParams({ secret: config.turnstileSecret, response: token, remoteip: ip }),
      signal: AbortSignal.timeout(6000), // never hang a request waiting on Cloudflare
    });
    const data = await r.json();
    return data.success === true;
  } catch (err) {
    // FAIL-OPEN: if Cloudflare is slow or unreachable we let the request through rather than
    // freezing the whole event. The anti-bot weakens briefly; the server-side signals still run.
    log?.warn?.({ err: String(err) }, 'Turnstile unreachable, verification skipped (fail-open)');
    return true;
  }
}
