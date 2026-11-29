// Merchant consent page app (external so CSP script-src 'self' allows it).
const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
const challengeId = params.get('challenge_id') ?? '';
let siteKey = params.get('site_key') ?? '';
const expiresIn = Number(params.get('expires_in') ?? 180);
let approved = false;
let recaptchaToken = null;

// Absolute deadline persisted per challenge so reloads don't reset the clock.
const DEADLINE_KEY = `consent-deadline-${challengeId}`;
let deadline = Number(sessionStorage.getItem(DEADLINE_KEY) || 0);
if (!deadline || deadline <= Date.now()) {
  deadline = Date.now() + expiresIn * 1000;
  sessionStorage.setItem(DEADLINE_KEY, String(deadline));
}
function renderTimer() {
  const remaining = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
  if (remaining <= 0) {
    $('timer').textContent = 'expired';
    $('approve').disabled = true;
  } else {
    $('timer').textContent = remaining + 's';
  }
}
renderTimer();
setInterval(renderTimer, 1000);

async function ensureRecaptcha() {
  for (let i = 0; i < 50; i++) {
    if (typeof window.grecaptcha !== 'undefined' && typeof window.grecaptcha.render === 'function') return window.grecaptcha;
    await new Promise((r) => setTimeout(r, 100));
  }
  return null;
}
let infoCache = {};

async function load() {
  const res = await fetch('/api/consent/info?challenge_id=' + encodeURIComponent(challengeId));
  infoCache = await res.json();
  $('merchant').textContent = infoCache.merchant ?? '—';
  $('capability').textContent = infoCache.capability ?? '—';
  $('summary').textContent = infoCache.summary ?? '—';
  $('agent').textContent = infoCache.agent_id ? infoCache.agent_id.slice(0, 24) + '…' : '—';
}

async function boot() {
  await load();
  if (!siteKey && infoCache.site_key) siteKey = infoCache.site_key;
  if (!siteKey) {
    $('note').textContent = 'reCAPTCHA not configured — dev mode.';
    return;
  }
  const api = await ensureRecaptcha();
  if (!api) {
    $('note').textContent = 'reCAPTCHA failed to load.';
    return;
  }
  api.render('recaptcha', {
    sitekey: siteKey,
    size: 'normal',
    callback: (token) => { recaptchaToken = token; },
    'expired-callback': () => { recaptchaToken = null; },
  });
}

$('approve').addEventListener('click', async () => {
  if (approved) return;
  if (siteKey && !recaptchaToken) {
    $('note').textContent = 'Please complete the reCAPTCHA check first.';
    return;
  }
  approved = true;
  $('approve').disabled = true;
  const res = await fetch('/api/consent/verify', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ challenge_id: challengeId, recaptcha_token: recaptchaToken }),
  });
  const data = await res.json();
  if (!data.delegation_token) {
    $('approve').textContent = 'Failed';
    $('note').textContent = data.error?.code ?? 'Verification failed';
    return;
  }
  const targetOrigin = params.get('origin') || location.origin;
  const target = window.opener ?? window.parent;
  target.postMessage({ type: 'tls-agent-gate:delegated', challenge_id: challengeId, delegation_token: data.delegation_token }, targetOrigin);
  $('approve').textContent = 'Delegated ✓ — you can close this window.';
  $('note').textContent = 'You can also close this window; the caller will finalize.';
});

boot();
