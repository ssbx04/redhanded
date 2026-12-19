// Simple capacity smoke test: N concurrent clients log in, open the challenge, submit one (wrong)
// answer, read the scoreboard. It can't solve (the answer needs the server secret), which is the point.
// Usage: BASE=http://127.0.0.1:3000 ADMIN_TOKEN=xxx node scripts/load.mjs 100
const BASE = process.env.BASE || 'http://127.0.0.1:3000';
const N = Number(process.argv[2] || 50);
const ADMIN_TOKEN = process.env.ADMIN_TOKEN;
if (!ADMIN_TOKEN) { console.error('Set ADMIN_TOKEN=... (see your .env).'); process.exit(1); }

const UA = 'Mozilla/5.0 (load-test) AppleWebKit/537.36';
function client() {
  const jar = new Map();
  return async (path, { method = 'GET', body } = {}) => {
    const headers = { cookie: [...jar].map(([k, v]) => `${k}=${v}`).join('; '), 'user-agent': UA, 'sec-fetch-site': 'same-origin' };
    if (method !== 'GET') { headers.origin = BASE; headers['content-type'] = 'application/json'; }
    const r = await fetch(BASE + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
    for (const c of r.headers.getSetCookie?.() || []) { const [kv] = c.split(';'); const i = kv.indexOf('='); jar.set(kv.slice(0, i), kv.slice(i + 1)); }
    return r;
  };
}

const admin = client();
await admin('/api/admin/login', { method: 'POST', body: { token: ADMIN_TOKEN } });
const names = Array.from({ length: N }, (_, i) => `load-${Date.now().toString(36)}-${i}`);
const invites = (await (await admin('/api/admin/invites', { method: 'POST', body: { names } })).json()).invites;

const t0 = Date.now();
let ok = 0, errors = 0; const lat = [];
await Promise.all(invites.map(async ({ code }) => {
  const c = client();
  try {
    const s = Date.now();
    if ((await c('/api/login', { method: 'POST', body: { code } })).status !== 200) { errors++; return; }
    await c('/api/me');
    await c('/api/challenge');
    await c('/api/submit', { method: 'POST', body: { challenge: 'somme', answer: '0' } });
    await c('/api/scoreboard');
    lat.push(Date.now() - s); ok++;
  } catch { errors++; }
}));
lat.sort((a, b) => a - b);
const pct = (p) => lat.length ? lat[Math.floor(lat.length * p)] : 0;
console.log(`clients=${N} ok=${ok} errors=${errors} wall=${Date.now() - t0}ms  latency p50=${pct(0.5)}ms p95=${pct(0.95)}ms max=${lat.at(-1) || 0}ms`);
