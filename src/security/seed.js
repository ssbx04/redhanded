import { hmacHex } from '../crypto.js';

// Per-user deterministic content.
// The seed is HMAC(secret, userId, salt): the same user always gets the same puzzle (so state is
// reproducible server-side without storing it), every user gets a DIFFERENT puzzle (so sharing an
// answer with a neighbour is useless), and nobody can precompute it without APP_SECRET.
export function rngFor(userId, salt = '') {
  const h = hmacHex('seed', String(userId), salt);
  let a = parseInt(h.slice(0, 8), 16) >>> 0;
  let b = parseInt(h.slice(8, 16), 16) >>> 0;
  let c = parseInt(h.slice(16, 24), 16) >>> 0;
  let d = parseInt(h.slice(24, 32), 16) >>> 0;
  // sfc32: small, fast, well-distributed PRNG.
  return function next() {
    a >>>= 0; b >>>= 0; c >>>= 0; d >>>= 0;
    let t = (a + b) >>> 0;
    a = b ^ (b >>> 9);
    b = (c + (c << 3)) >>> 0;
    c = ((c << 21) | (c >>> 11)) >>> 0;
    d = (d + 1) >>> 0;
    t = (t + d) >>> 0;
    c = (c + t) >>> 0;
    return (t >>> 0) / 4294967296;
  };
}

export const int = (rng, lo, hi) => lo + Math.floor(rng() * (hi - lo + 1));
export const pick = (rng, arr) => arr[Math.floor(rng() * arr.length)];

// Deterministic shuffle (Fisher-Yates driven by the per-user rng).
export function shuffle(rng, arr) {
  const a = arr.slice();
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}
