import crypto from 'node:crypto';
import { config } from './config.js';

export const sha256Hex = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');

// Keyed with the server secret, so values derived from it (session lookups, per-user seeds)
// cannot be reproduced by anyone who doesn't hold APP_SECRET.
export const hmacHex = (...parts) => crypto.createHmac('sha256', config.secret).update(parts.join('\u0000')).digest('hex');

export const randomToken = () => crypto.randomBytes(32).toString('base64url');

// Timing-safe compare, to avoid leaking secrets through response-time differences.
export function safeEqual(a, b) {
  const A = Buffer.from(String(a)); const B = Buffer.from(String(b));
  return A.length === B.length && crypto.timingSafeEqual(A, B);
}

// A human-friendly invite code, e.g. 7Q2K-9F4M-X1BT (~60 bits, not brute-forceable online).
export function inviteCode() {
  const alpha = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // no ambiguous 0/O/1/I
  const g = () => Array.from({ length: 4 }, () => alpha[crypto.randomInt(alpha.length)]).join('');
  return `${g()}-${g()}-${g()}`;
}
