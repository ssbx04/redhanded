// Anti-CSRF: reject state-changing requests whose Origin header is not our own site.
// This blocks a malicious page from making the browser POST to us with the victim's cookies.
//
// IMPORTANT: this is a BROWSER protection, not an anti-bot measure. A non-browser client
// (curl, a script) can set any Origin it likes. Do not rely on it to stop automation --
// that is what Turnstile and the server-side signals are for.
//
// Second layer: issue session cookies as SameSite=Strict (see server.js), so even a request
// with no Origin header does not carry the cookie cross-site.
export function requireSameOrigin(req, reply) {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return;
  const origin = req.headers.origin;
  if (!origin) return; // some same-origin fetches omit Origin; SameSite=Strict is the backstop
  let host;
  try { host = new URL(origin).host; } catch { return reply.code(403).send({ error: 'Origine refusée' }); }
  if (host !== req.headers.host) return reply.code(403).send({ error: 'Origine refusée' });
}
