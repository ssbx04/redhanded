import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import rateLimit from '@fastify/rate-limit';
import fstatic from '@fastify/static';

import { config, TURNSTILE } from './config.js';
import { db, settingGet, settingSet } from './db.js';
import { sha256Hex, randomToken, safeEqual, inviteCode } from './crypto.js';
import { requireSameOrigin } from './security/csrf.js';
import { turnstileOk, HUMAN_TTL } from './security/turnstile.js';
import {
  banUser, isBrowserish, noteNonBrowser, notePing, noteAct,
  recordOpen, recordSolve, logEvent, suspectSet, isLocalIp,
} from './security/signals.js';
import { CHALLENGE_ID, POINTS, HUMAN_MIN_MS, statementHtml, check } from './demo/challenge.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SESSION_TTL = 6 * 3600_000;
const SUBMIT_INTERVAL_MS = 3000;
const MAX_ATTEMPTS = 10;
const COOKIE = 'sid', ADMIN_COOKIE = 'asid';
const CHALLENGES = [{ id: CHALLENGE_ID, points: POINTS }];

const app = Fastify({ trustProxy: config.trustProxy, logger: { level: process.env.LOG_LEVEL || 'info' }, bodyLimit: 64 * 1024 });

await app.register(cookie);
await app.register(rateLimit, { global: true, max: 300, timeWindow: '1 minute' });
await app.register(fstatic, { root: path.join(__dirname, '..', 'public'), prefix: '/static/', wildcard: false });

// --- Security headers on every response + CSRF on every state-changing request ---
const CSP = [
  "default-src 'self'",
  `script-src 'self'${TURNSTILE ? ' https://challenges.cloudflare.com' : ''}`,
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  `frame-src ${TURNSTILE ? 'https://challenges.cloudflare.com' : "'none'"}`,
  "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'", "object-src 'none'",
].join('; ');
app.addHook('onRequest', async (req, reply) => {
  reply.header('Content-Security-Policy', CSP);
  reply.header('X-Content-Type-Options', 'nosniff');
  reply.header('Referrer-Policy', 'no-referrer');
  reply.header('X-Frame-Options', 'DENY');
  reply.header('Cross-Origin-Opener-Policy', 'same-origin');
  reply.header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (config.cookieSecure) reply.header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  return requireSameOrigin(req, reply);
});

// --- Prepared statements ---
const stmt = {
  userByCode: db.prepare('SELECT * FROM users WHERE code_hash = ?'),
  userById: db.prepare('SELECT * FROM users WHERE id = ?'),
  userInsert: db.prepare('INSERT INTO users(name, code_hash, created_at) VALUES (?,?,?)'),
  setJoinIp: db.prepare('UPDATE users SET join_ip = ? WHERE id = ? AND join_ip IS NULL'),
  firstLogin: db.prepare('UPDATE users SET first_login_at = ? WHERE id = ? AND first_login_at IS NULL'),
  setTrust: db.prepare('UPDATE users SET trusted = ? WHERE id = ?'),
  sessionGet: db.prepare('SELECT * FROM sessions WHERE token_hash = ? AND expires_at > ?'),
  sessionInsert: db.prepare('INSERT INTO sessions(token_hash, user_id, is_admin, created_at, expires_at, verified_until, ip, ua) VALUES (?,?,?,?,?,?,?,?)'),
  sessionVerify: db.prepare('UPDATE sessions SET verified_until = ? WHERE token_hash = ?'),
  sessionsOfUserDel: db.prepare('DELETE FROM sessions WHERE user_id = ? AND is_admin = 0'),
  sessionsPurge: db.prepare('DELETE FROM sessions WHERE expires_at < ?'),
  solvesOf: db.prepare('SELECT challenge, points FROM solves WHERE user_id = ?'),
  lastAttempt: db.prepare('SELECT at FROM attempts WHERE user_id = ? AND challenge = ? ORDER BY at DESC LIMIT 1'),
  attemptCount: db.prepare('SELECT COUNT(*) AS n FROM attempts WHERE user_id = ? AND challenge = ?'),
  attemptInsert: db.prepare('INSERT INTO attempts(user_id, challenge, at, correct, honeypot, answer) VALUES (?,?,?,?,?,?)'),
  scoreboard: db.prepare(`SELECT u.id, u.name, COALESCE(SUM(s.points),0) AS score, MAX(s.solved_at) AS last_solve, COUNT(s.challenge) AS solved
    FROM users u LEFT JOIN solves s ON s.user_id = u.id
    WHERE u.disabled = 0 AND u.first_login_at IS NOT NULL GROUP BY u.id ORDER BY score DESC, last_solve ASC NULLS LAST, u.id ASC`),
};
setInterval(() => stmt.sessionsPurge.run(Date.now()), 10 * 60_000).unref();

// --- Sessions / auth ---
const cookieOpts = (maxAgeMs) => ({ path: '/', httpOnly: true, sameSite: 'strict', secure: config.cookieSecure, maxAge: Math.floor(maxAgeMs / 1000) });
function sessionFrom(req, name, wantAdmin) {
  const t = req.cookies?.[name];
  if (!t || t.length > 100) return null;
  const s = stmt.sessionGet.get(sha256Hex(t), Date.now());
  return (s && Boolean(s.is_admin) === wantAdmin) ? s : null;
}
async function requireUser(req, reply) {
  const s = sessionFrom(req, COOKIE, false);
  const u = s && stmt.userById.get(s.user_id);
  if (!u || u.disabled) return reply.code(401).send({ error: 'Non connecté' });
  req.user = u; req.sess = s;
  if (!isBrowserish(req)) noteNonBrowser(u.id); // silent signal, never a refusal
}
async function requireAdmin(req, reply) { if (!sessionFrom(req, ADMIN_COOKIE, true)) return reply.code(401).send({ error: 'Non autorisé' }); }
async function requireNotBanned(req, reply) {
  if ((req.user.banned_until || 0) > Date.now()) return reply.code(423).send({ error: 'Accès temporairement suspendu.', bannedUntil: req.user.banned_until });
}
async function requireHuman(req, reply) { if (TURNSTILE && !(req.sess.verified_until > Date.now())) return reply.code(428).send({ error: 'verify' }); }
const participant = { preHandler: [requireUser] };
const live = { preHandler: [requireUser, requireNotBanned, requireHuman] };
const admin = { preHandler: [requireAdmin] };

function startSession(req, reply, user) {
  stmt.sessionsOfUserDel.run(user.id); // single active session: logging in elsewhere logs out the old device
  const token = randomToken();
  const now = Date.now();
  stmt.sessionInsert.run(sha256Hex(token), user.id, 0, now, now + SESSION_TTL, now + HUMAN_TTL, req.ip, String(req.headers['user-agent'] || '').slice(0, 200));
  stmt.firstLogin.run(now, user.id);
  stmt.setJoinIp.run(req.ip, user.id);
  reply.setCookie(COOKIE, token, cookieOpts(SESSION_TTL));
}

const str = (max) => ({ type: 'string', maxLength: max });

// --- Pages ---
app.get('/', (req, reply) => reply.sendFile('index.html'));
app.get('/api/public-config', async () => ({ turnstile: config.turnstileSiteKey || '' }));

// --- Participant login (invite code) ---
app.post('/api/login', {
  config: { rateLimit: { max: 60, timeWindow: '1 minute', keyGenerator: (req) => 'login:' + req.ip } },
  schema: { body: { type: 'object', required: ['code'], properties: { code: str(64), cf: str(4096) }, additionalProperties: false } },
}, async (req, reply) => {
  if (!(await turnstileOk(req.body.cf, req.ip, app.log))) return reply.code(403).send({ error: 'Vérification anti-robot échouée.' });
  const code = req.body.code.toUpperCase().replace(/[^A-Z0-9]/g, '');
  const user = stmt.userByCode.get(sha256Hex('invite:' + code));
  if (!user || user.disabled) { await new Promise((r) => setTimeout(r, 300 + Math.random() * 300)); return reply.code(401).send({ error: 'Code invalide.' }); }
  startSession(req, reply, user);
  return { ok: true, name: user.name };
});

// Renew the Turnstile proof mid-session (the page calls this ahead of expiry).
app.post('/api/verify', { ...participant, schema: { body: { type: 'object', properties: { cf: str(4096) }, additionalProperties: false } } }, async (req, reply) => {
  if (!(await turnstileOk(req.body?.cf, req.ip, app.log))) return reply.code(403).send({ error: 'verify' });
  stmt.sessionVerify.run(Date.now() + HUMAN_TTL, req.sess.token_hash);
  return { ok: true };
});

app.get('/api/me', participant, async (req) => {
  const solved = new Set(stmt.solvesOf.all(req.user.id).map((s) => s.challenge));
  return {
    name: req.user.name,
    score: stmt.solvesOf.all(req.user.id).reduce((s, x) => s + x.points, 0),
    maxPoints: CHALLENGES.reduce((s, c) => s + c.points, 0),
    bannedUntil: req.user.banned_until > Date.now() ? req.user.banned_until : null,
    challenges: CHALLENGES.map((c) => ({ id: c.id, points: c.points, solved: solved.has(c.id) })),
    turnstile: TURNSTILE,
  };
});

app.get('/api/challenge', live, async (req) => {
  recordOpen(req.user.id, CHALLENGE_ID);
  const solved = new Set(stmt.solvesOf.all(req.user.id).map((s) => s.challenge));
  return {
    id: CHALLENGE_ID, points: POINTS, html: statementHtml(req.user.id),
    solved: solved.has(CHALLENGE_ID),
    attemptsLeft: Math.max(0, MAX_ATTEMPTS - stmt.attemptCount.get(req.user.id, CHALLENGE_ID).n),
  };
});

app.post('/api/submit', {
  ...live,
  config: { rateLimit: { max: 120, timeWindow: '1 minute' } },
  schema: { body: { type: 'object', required: ['challenge', 'answer'], properties: { challenge: str(32), answer: str(300) }, additionalProperties: false } },
}, async (req, reply) => {
  if (req.body.challenge !== CHALLENGE_ID) return reply.code(404).send({ error: 'Énigme inconnue' });
  const uid = req.user.id, now = Date.now();
  noteAct(uid, CHALLENGE_ID, now); // burst detection
  if (new Set(stmt.solvesOf.all(uid).map((s) => s.challenge)).has(CHALLENGE_ID)) return { correct: true, already: true };
  if (stmt.attemptCount.get(uid, CHALLENGE_ID).n >= MAX_ATTEMPTS) return reply.code(403).send({ error: "Plus d'essais." });
  const last = stmt.lastAttempt.get(uid, CHALLENGE_ID);
  if (last && now - last.at < SUBMIT_INTERVAL_MS) return reply.code(429).send({ error: 'Attends quelques secondes.' });
  const { correct, honeypot } = check(uid, req.body.answer);
  stmt.attemptInsert.run(uid, CHALLENGE_ID, now, correct ? 1 : 0, honeypot ? 1 : 0, String(req.body.answer).slice(0, 200));
  // A honeypot hit is logged (and shadowbans the account) but answered like any wrong guess, and does
  // NOT trigger a visible ban -- otherwise the bot would learn the hidden text is a trap. Stay silent.
  if (honeypot) logEvent(uid, 'honeypot', CHALLENGE_ID, now);
  if (correct) recordSolve(uid, CHALLENGE_ID, POINTS, now);
  return { correct, points: correct ? POINTS : 0 };
});

const PING_KINDS = new Set(['ping', 'hidden', 'copy', 'paste']);
app.post('/api/events', {
  ...participant,
  config: { rateLimit: { max: 60, timeWindow: '1 minute' } },
  schema: { body: { type: 'object', required: ['events'], properties: { events: { type: 'array', maxItems: 50, items: { type: 'object', properties: { kind: str(20), detail: str(120) }, required: ['kind'], additionalProperties: false } } }, additionalProperties: false } },
}, async (req) => {
  for (const e of req.body.events) {
    if (e.kind === 'ping') notePing(req.user.id);
    else if (PING_KINDS.has(e.kind)) logEvent(req.user.id, e.kind, e.detail ?? null);
  }
  return { ok: true };
});

app.get('/api/scoreboard', participant, async (req) => {
  const hide = suspectSet(HUMAN_MIN_MS);
  const raw = stmt.scoreboard.all();
  // A suspect sees themselves in place (never told), but is hidden from everyone else.
  const rows = raw.filter((r) => !hide.has(r.id) || r.id === req.user.id)
    .map((r, i) => ({ rank: i + 1, name: r.name, score: r.score, solved: r.solved, me: r.id === req.user.id }));
  return { rows: rows.slice(0, 100), removed: [...hide.values()].length };
});

// --- Admin ---
app.post('/api/admin/login', {
  config: { rateLimit: { max: 20, timeWindow: '1 minute', keyGenerator: (req) => 'alogin:' + req.ip } },
  schema: { body: { type: 'object', required: ['token'], properties: { token: str(200) }, additionalProperties: false } },
}, async (req, reply) => {
  if (!safeEqual(req.body.token, config.adminToken)) { await new Promise((r) => setTimeout(r, 400)); return reply.code(401).send({ error: 'Jeton invalide' }); }
  const token = randomToken();
  const now = Date.now();
  stmt.sessionInsert.run(sha256Hex(token), null, 1, now, now + SESSION_TTL, 0, req.ip, '');
  reply.setCookie(ADMIN_COOKIE, token, cookieOpts(SESSION_TTL));
  return { ok: true };
});

app.post('/api/admin/invites', {
  ...admin,
  schema: { body: { type: 'object', required: ['names'], properties: { names: { type: 'array', maxItems: 500, items: str(40) } }, additionalProperties: false } },
}, async (req) => {
  const now = Date.now();
  const invites = req.body.names.map((name) => {
    const code = inviteCode();
    stmt.userInsert.run(name, sha256Hex('invite:' + code.replace(/-/g, '')), now);
    return { name, code };
  });
  return { invites };
});

app.get('/api/admin/overview', admin, async () => {
  const hide = suspectSet(HUMAN_MIN_MS);
  const now = Date.now();
  const users = db.prepare(`SELECT u.id, u.name, u.disabled, u.trusted, u.nonbrowser, u.pings, u.join_ip, u.banned_until, u.first_login_at,
      (SELECT COALESCE(SUM(points),0) FROM solves WHERE user_id = u.id) AS score,
      (SELECT COUNT(*) FROM events WHERE user_id = u.id AND kind = 'honeypot') AS honeypots,
      (SELECT COUNT(*) FROM events WHERE user_id = u.id AND kind = 'rafale') AS bursts
    FROM users u ORDER BY score DESC, u.id`).all();
  for (const u of users) { u.hidden = hide.has(u.id); u.reason = hide.get(u.id) || null; u.banned = u.banned_until > now; }
  return { turnstile: TURNSTILE, users };
});

app.post('/api/admin/user/:id/trust', {
  ...admin,
  schema: { body: { type: 'object', properties: { trusted: { type: 'boolean' } }, additionalProperties: false } },
}, async (req) => { stmt.setTrust.run(req.body.trusted ? 1 : 0, Number(req.params.id)); return { ok: true }; });

if (!settingGet('ready')) settingSet('ready', '1');
await app.listen({ port: config.port, host: config.host });
