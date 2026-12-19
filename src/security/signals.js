import { db } from '../db.js';

// --- Tunable thresholds (document these; defaults are deliberately conservative) ---
export const BAN_MS = 10 * 60_000;      // length of a temporary suspension
export const BURST_PER_SEC = 40;        // more than this many actions in 1s = a script
export const NONBROWSER_LIMIT = 3;      // this many non-browser requests = flagged
export const MAX_ACCOUNTS_PER_IP = 2;   // more than this from one public IP = flagged (NAT-friendly)

const stmt = {
  banSet: db.prepare('UPDATE users SET banned_until = ? WHERE id = ? AND banned_until < ?'),
  nonBrowserAdd: db.prepare('UPDATE users SET nonbrowser = nonbrowser + 1 WHERE id = ?'),
  pingAdd: db.prepare('UPDATE users SET pings = pings + 1 WHERE id = ?'),
  eventInsert: db.prepare('INSERT INTO events(user_id, kind, at, detail) VALUES (?,?,?,?)'),
  openInsert: db.prepare('INSERT OR IGNORE INTO opens(user_id, challenge, at) VALUES (?,?,?)'),
  openGet: db.prepare('SELECT at FROM opens WHERE user_id = ? AND challenge = ?'),
  solveInsert: db.prepare('INSERT OR IGNORE INTO solves(user_id, challenge, points, solved_at, took_ms) VALUES (?,?,?,?,?)'),
};

export const logEvent = (uid, kind, detail = null, now = Date.now()) =>
  stmt.eventInsert.run(uid, kind, now, detail == null ? null : String(detail));

export const banUser = (uid, now = Date.now()) => stmt.banSet.run(now + BAN_MS, uid, now + BAN_MS);

export const isLocalIp = (ip) => !ip || ip === '127.0.0.1' || ip === '::1'
  || ip.startsWith('10.') || ip.startsWith('192.168.') || /^172\.(1[6-9]|2\d|3[01])\./.test(ip);

// A real browser sends a "Mozilla/..." user-agent and (except very old Safari) a Sec-Fetch-Site
// header. curl / python / node do not. This is a signal, never a hard block -- see the README note.
export const isBrowserish = (req) => {
  const ua = String(req.headers['user-agent'] || '');
  return ua.startsWith('Mozilla/') && (req.headers['sec-fetch-site'] || /AppleWebKit/.test(ua));
};

export const noteNonBrowser = (uid) => stmt.nonBrowserAdd.run(uid);
export const notePing = (uid) => stmt.pingAdd.run(uid);

export const recordOpen = (uid, challenge, now = Date.now()) => stmt.openInsert.run(uid, challenge, now);
export function recordSolve(uid, challenge, points, now = Date.now()) {
  const open = stmt.openGet.get(uid, challenge);
  stmt.solveInsert.run(uid, challenge, points, now, open ? now - open.at : null);
}

// Burst detection: > BURST_PER_SEC actions within a rolling second. Logged once per (user,key),
// then the account is suspended. This is the ONE signal that triggers a ban, because it is "loud"
// by nature (no human reaches 40 actions/second) and protects no silent trap.
const actTimes = new Map();
const burstLogged = new Set();
export function noteAct(uid, key, now = Date.now()) {
  const t = (actTimes.get(uid) || []).filter((x) => now - x < 1000);
  t.push(now);
  actTimes.set(uid, t);
  if (t.length > BURST_PER_SEC && !burstLogged.has(`${uid}:${key}`)) {
    burstLogged.add(`${uid}:${key}`);
    logEvent(uid, 'rafale', `${key}:${t.length}/s`, now);
    banUser(uid, now);
  }
}

// Suspect accounts are masked from everyone else's leaderboard (a "shadowban"). They keep seeing
// themselves in place and are never told, so a bot cannot learn which signal caught it. Reveal at
// the end of the event if you like. Returns Map(userId -> 'auto' | 'multi').
export function computeSuspects(humanMinMs = {}, opts = {}) {
  const { runMinCount = 0, runMinMs = 0 } = opts;
  const s = new Map();

  const byIp = new Map();
  for (const r of db.prepare('SELECT id, join_ip FROM users WHERE join_ip IS NOT NULL').all())
    if (!isLocalIp(r.join_ip)) byIp.set(r.join_ip, [...(byIp.get(r.join_ip) || []), r.id]);
  for (const ids of byIp.values()) if (ids.length > MAX_ACCOUNTS_PER_IP) for (const id of ids) s.set(id, 'multi');

  const fast = new Map();
  for (const r of db.prepare('SELECT user_id, challenge, took_ms FROM solves').all())
    if (r.took_ms !== null && r.took_ms < (humanMinMs[r.challenge] ?? 0)) fast.set(r.user_id, (fast.get(r.user_id) || 0) + 1);
  for (const [id, n] of fast) if (n >= 3) s.set(id, 'auto');

  if (runMinCount && runMinMs) {
    for (const r of db.prepare(`SELECT s.user_id AS id, COUNT(*) AS n, MAX(s.solved_at) - MIN(o.at) AS ms
        FROM solves s JOIN opens o ON o.user_id = s.user_id AND o.challenge = s.challenge GROUP BY s.user_id`).all())
      if (r.n >= runMinCount && r.ms !== null && r.ms < runMinMs) s.set(r.id, 'auto');
  }

  for (const r of db.prepare("SELECT DISTINCT user_id FROM events WHERE kind IN ('honeypot','rafale')").all()) s.set(r.user_id, 'auto');
  for (const r of db.prepare(`SELECT id FROM users WHERE nonbrowser >= ${NONBROWSER_LIMIT}`).all()) s.set(r.id, 'auto');
  for (const r of db.prepare('SELECT id FROM users u WHERE pings = 0 AND EXISTS (SELECT 1 FROM solves WHERE user_id = u.id)').all()) s.set(r.id, 'auto');

  for (const r of db.prepare('SELECT id FROM users WHERE trusted = 1').all()) s.delete(r.id); // admin whitelist wins
  return s;
}

let cache = { at: 0, set: new Map() };
export function suspectSet(humanMinMs, opts) {
  if (Date.now() - cache.at > 5000) cache = { at: Date.now(), set: computeSuspects(humanMinMs, opts) };
  return cache.set;
}
