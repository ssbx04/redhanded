import fs from 'node:fs';
import path from 'node:path';

// Minimal .env loader (no dependency). Only sets vars that are not already in the environment.
const envPath = path.resolve(process.cwd(), '.env');
if (fs.existsSync(envPath)) {
  for (const line of fs.readFileSync(envPath, 'utf8').split('\n')) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
    if (m && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
  }
}

function required(name, minLen) {
  const v = process.env[name];
  if (!v || v.length < minLen) {
    console.error(`[config] ${name} is required and must be at least ${minLen} chars. See .env.example.`);
    process.exit(1);
  }
  return v;
}

export const config = {
  secret: required('APP_SECRET', 32),
  adminToken: required('ADMIN_TOKEN', 24),
  port: Number(process.env.PORT || 3000),
  host: process.env.HOST || '127.0.0.1',
  dataDir: process.env.DATA_DIR || path.resolve(process.cwd(), 'data'),
  cookieSecure: process.env.COOKIE_SECURE !== '0',
  trustProxy: process.env.TRUST_PROXY === '1',
  turnstileSiteKey: process.env.TURNSTILE_SITE_KEY || '',
  turnstileSecret: process.env.TURNSTILE_SECRET || '',
};

export const TURNSTILE = Boolean(config.turnstileSiteKey && config.turnstileSecret);
