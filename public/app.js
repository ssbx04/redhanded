const $ = (id) => document.getElementById(id);
let me = null, lockUntil = 0, clockOffset = 0;
const serverNow = () => Date.now() + clockOffset;

let verifying = null;
function reverify() {
  verifying ??= window.human.token()
    .then((cf) => (cf ? fetch('/api/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ cf }) }) : null))
    .catch(() => null).finally(() => { verifying = null; });
  return verifying;
}

async function api(path, opts = {}, retried = false) {
  const r = await fetch(path, { ...opts, headers: opts.body ? { 'Content-Type': 'application/json' } : undefined, body: opts.body ? JSON.stringify(opts.body) : undefined });
  if (r.status === 428 && !retried) { await reverify(); return api(path, opts, true); } // Turnstile expired: renew + replay
  const data = await r.json().catch(() => ({}));
  if (r.status === 423) applyLock(data.bannedUntil);
  return { ok: r.ok, status: r.status, data };
}

function applyLock(until) { lockUntil = until && until > serverNow() ? until : 0; $('locked').classList.toggle('hidden', !lockUntil); }

async function post(path, body) {
  const cf = await window.human.token().catch(() => null);
  if (cf) body = { ...body, cf };
  return api(path, { method: 'POST', body });
}

// --- Login ---
$('loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('loginErr').textContent = '';
  const { ok, data } = await post('/api/login', { code: $('code').value });
  if (ok) boot(); else $('loginErr').textContent = data.error || 'Connexion impossible.';
});

// --- Tabs ---
$('tabChal').addEventListener('click', () => setTab('chal'));
$('tabBoard').addEventListener('click', () => setTab('board'));
function setTab(t) {
  $('tabChal').classList.toggle('on', t === 'chal');
  $('tabBoard').classList.toggle('on', t === 'board');
  $('challenge').classList.toggle('hidden', t !== 'chal');
  $('board').classList.toggle('hidden', t !== 'board');
  if (t === 'board') loadBoard();
  if (t === 'chal') loadChallenge();
}

async function loadChallenge() {
  const { data } = await api('/api/challenge');
  if (!data || !data.html) return;
  $('statement').innerHTML = data.html;
  const solved = data.solved;
  $('answer').disabled = solved;
  if (solved) { $('msg').textContent = 'Déjà résolue, bravo.'; $('msg').className = 'msg ok'; }
}

$('answerForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const { ok, data } = await post('/api/submit', { challenge: me.challenges[0].id, answer: $('answer').value });
  if (!ok) { $('msg').textContent = data.error || 'Erreur.'; $('msg').className = 'msg bad'; return; }
  if (data.correct) { $('msg').textContent = `Correct ! +${data.points} points.`; $('msg').className = 'msg ok'; refresh(); }
  else { $('msg').textContent = 'Mauvaise réponse.'; $('msg').className = 'msg bad'; }
});

async function loadBoard() {
  const { data } = await api('/api/scoreboard');
  $('boardBody').replaceChildren(...(data.rows || []).map((r) => {
    const tr = document.createElement('tr'); if (r.me) tr.className = 'me';
    for (const v of [r.rank, r.name, r.score]) { const td = document.createElement('td'); td.textContent = v; tr.appendChild(td); }
    return tr;
  }));
}

async function refresh() {
  const { data, status } = await api('/api/me');
  if (status === 401) { $('app').classList.add('hidden'); $('login').classList.remove('hidden'); return false; }
  me = data; applyLock(data.bannedUntil);
  $('who').textContent = data.name;
  $('score').textContent = `${data.score} / ${data.maxPoints} pts`;
  return true;
}

async function boot() {
  if (!(await refresh())) return;
  $('login').classList.add('hidden'); $('app').classList.remove('hidden');
  setTab('chal');
}

// liveness ping + Turnstile renewal + lock countdown
setInterval(() => { if (me && !document.hidden) fetch('/api/events', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ events: [{ kind: 'ping' }] }) }).catch(() => {}); }, 20_000);
setInterval(() => { if (me && !document.hidden) reverify(); }, 150_000);
setInterval(() => {
  if (!lockUntil) return;
  const left = lockUntil - serverNow();
  $('lockCountdown').textContent = left > 0 ? `${Math.floor(left / 60000)}:${String(Math.floor(left / 1000) % 60).padStart(2, '0')}` : '0:00';
  if (left <= 0) { lockUntil = 0; location.reload(); }
}, 500);

boot();
