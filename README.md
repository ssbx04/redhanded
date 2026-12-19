# Red-handed

*Catch them red-handed.*

A small boilerplate for web apps where people try to game the scoreboard with scripts and AI: quizzes, contests, CTFs. Plain Fastify + `node:sqlite`, no build step, and every protection is a few lines you can actually read and tune.

## What it stops

- **Bots and scripts.** Cloudflare Turnstile (fails open if Cloudflare is down, so your event never freezes), rate limits, and a honeypot answer hidden in the page that only a scraper or LLM would submit.
- **Sharing answers.** Every player gets a different puzzle, derived from a per-user seed. Your neighbour's answer is useless.
- **Speedrunners and automation.** Server-side timing, burst detection, non-browser checks. Suspects are quietly hidden from everyone else's leaderboard and never told why; blatant scripts get a short ban.
- **The usual web stuff.** Strict CSP (no inline), anti-CSRF, SameSite cookies, hardened sessions.

## Run it

```bash
npm install
cp .env.example .env     # add APP_SECRET and ADMIN_TOKEN (the file shows you how)
npm run dev              # http://127.0.0.1:3000
```

Turnstile stays off until you add keys, so it works out of the box. Players log in with invite codes you mint from the admin (`POST /api/admin/invites`).

## Make it yours

Swap the demo in `src/demo/challenge.js`. A challenge is three small functions: show a per-user question, check the answer on the server, set a minimum human time. Never send the solution to the browser.

## Ship it

```bash
sudo bash deploy/setup-vm.sh     # dedicated user, locked-down dirs, 600 secrets
bash deploy/audit.sh             # check SSH, firewall, open ports, hardening
```

Caddy (`deploy/Caddyfile`) handles HTTPS; the app listens on localhost only and runs under a hardened systemd unit (`deploy/app.service`).

## Fair warning

A determined attacker driving a real headless browser can pass Turnstile. The timing, per-user puzzles and shadowban are what catch those. Tune the thresholds in `src/security/signals.js` for your event, and read the code, it's short.

MIT.
