// Merchant consent page app (external so CSP script-src 'self' allows it).
const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
const challengeId = params.get('challenge_id') ?? '';
const siteKey = params.get('site_key') ?? '';
const expiresIn = 180;
let countdown = expiresIn;
let approved = false;
let recaptchaToken = null;

$('timer').textContent = countdown + 's';
setInterval(() => {
  countdown--;
  if (countdown <= 0) {
    $('timer').textContent = 'expired';
    $('approve').disabled = true;
  } else {
    $('timer').textContent = countdown + 's';
  }
}, 1000);

async function ensureRecaptcha() {
  for (let i = 0; i < 50; i++) {
    if (typeof window.grecaptcha !== 'undefined' && typeof window.grecaptcha.render === 'function') return window.grecaptcha;
    await new Promise((r) => setTimeout(r, 100));
  }
  return null;
}
(async function initCaptcha() {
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
})();

async function load() {
  const res = await fetch('/api/consent/info?challenge_id=' + encodeURIComponent(challengeId));
  const info = await res.json();
  $('merchant').textContent = info.merchant ?? '—';
  $('capability').textContent = info.capability ?? '—';
  $('summary').textContent = info.summary ?? '—';
  $('agent').textContent = info.agent_id ? info.agent_id.slice(0, 24) + '…' : '—';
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

load();
