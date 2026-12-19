import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { config } from './config.js';

fs.mkdirSync(config.dataDir, { recursive: true });
export const db = new DatabaseSync(path.join(config.dataDir, 'app.db'));

// WAL lets many readers run while one writer commits; busy_timeout avoids "database is locked" under load.
db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY,
  name          TEXT,
  code_hash     TEXT UNIQUE,          -- sha256 of the invite code; the raw code is shown once, never stored
  device_hash   TEXT,                 -- one account per browser (hashed cookie)
  join_ip       TEXT,
  created_at     INTEGER,
  first_login_at INTEGER,
  disabled      INTEGER NOT NULL DEFAULT 0,
  trusted       INTEGER NOT NULL DEFAULT 0,   -- admin whitelist: never flagged as suspect
  nonbrowser    INTEGER NOT NULL DEFAULT 0,   -- count of non-browser requests
  pings         INTEGER NOT NULL DEFAULT 0,   -- liveness pings from the page
  banned_until  INTEGER NOT NULL DEFAULT 0    -- temporary suspension (ms epoch)
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash     TEXT PRIMARY KEY,    -- sha256 of the cookie token; raw token only in the cookie
  user_id        INTEGER,
  is_admin       INTEGER NOT NULL DEFAULT 0,
  created_at     INTEGER,
  expires_at     INTEGER,
  verified_until INTEGER NOT NULL DEFAULT 0,  -- Turnstile proof valid until this time
  ip             TEXT,
  ua             TEXT
);

CREATE TABLE IF NOT EXISTS solves (
  user_id   INTEGER,
  challenge TEXT,
  points    INTEGER,
  solved_at INTEGER,
  took_ms   INTEGER,                  -- time from first open to solve, measured server-side
  PRIMARY KEY (user_id, challenge)
);

CREATE TABLE IF NOT EXISTS opens (
  user_id INTEGER, challenge TEXT, at INTEGER,
  PRIMARY KEY (user_id, challenge)
);

CREATE TABLE IF NOT EXISTS attempts (
  id INTEGER PRIMARY KEY, user_id INTEGER, challenge TEXT, at INTEGER,
  correct INTEGER, honeypot INTEGER, answer TEXT
);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, user_id INTEGER, kind TEXT, at INTEGER, detail TEXT
);

CREATE TABLE IF NOT EXISTS settings ( key TEXT PRIMARY KEY, value TEXT );
`);

export const settingGet = (k) => db.prepare('SELECT value FROM settings WHERE key = ?').get(k)?.value ?? null;
export const settingSet = (k, v) => db.prepare('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(k, String(v));
