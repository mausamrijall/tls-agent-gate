
import {
  AgentRuntime, PromptConsentGate, TrustInspector,
} from '/vendor/@tls-agent-gate/browser/index.js';
import { createBoundedAgent } from '/vendor/@tls-agent-gate/sdk/index.js';

const $ = (id) => document.getElementById(id);
const HISTORY_KEY = 'showcase-caller:toolcalls';
const CALLER_DID = "did:key:z6Mki1jqmpv3hme2i6bLVEpVkq2NYmp8cmjEZR8mdAXYh1jY";
const RECAPTCHA_SITE_KEY = ''; // set your Google reCAPTCHA site key for bot detection (empty = dev mode)
let captchaApiPromise = null;
function loadCaptchaApi() {
  if (!RECAPTCHA_SITE_KEY) return Promise.resolve(null);
  if (window.grecaptcha) return Promise.resolve(window.grecaptcha);
  if (captchaApiPromise) return captchaApiPromise;
  captchaApiPromise = new Promise((resolve) => {
    const script = document.createElement('script');
    script.src = `https://www.google.com/recaptcha/api.js?render=${encodeURIComponent(RECAPTCHA_SITE_KEY)}`;
    script.async = true;
    script.onload = () => resolve(window.grecaptcha ?? null);
    script.onerror = () => resolve(null);
    document.head.appendChild(script);
  });
  return captchaApiPromise;
}
async function getCaptchaToken() {
  const api = await loadCaptchaApi();
  if (!api) return '';
  try {
    const t = await api.execute(RECAPTCHA_SITE_KEY, { action: 'agent_call' });
    return typeof t === 'string' ? t : '';
  } catch {
    return '';
  }
}

const history = JSON.parse(localStorage.getItem(HISTORY_KEY) ?? '[]');
function renderHistory() {
  $('history').textContent = history.length
    ? history.map((h) => `[${h.at}] ${h.tier} ${h.capability} → ${h.target} status=${h.status} verified=${h.verified} delegated=${h.delegated}`).join('\n')
    : '(none)';
}
function remember(h) { history.unshift(h); if (history.length > 50) history.length = 50; localStorage.setItem(HISTORY_KEY, JSON.stringify(history)); renderHistory(); }

const manifest = { schemaVersion: 'agent-manifest-v1', agent: `https://${location.host}/agent`, name: 'Showcase Caller', capabilities: [{ id: 'search', name: 'Search' }, { id: 'quote', name: 'Quote' }, { id: 'summarize', name: 'Summarize' }, { id: 'checkout', name: 'Checkout' }] };
let runtime; let bounded; let currentMode = 'tier1';

async function boot() {
  try {
    $('status').textContent = 'booting…';
    const key = await (await fetch('/dev-key.json')).json();
    const manifestResp = await fetch('/agent-manifest.json');
    const manifestText = await manifestResp.text();
    const inspector = new TrustInspector();
    runtime = await AgentRuntime.create({
      identityUrl: `https://${location.host}/.well-known/agent-identity.json`,
      manifestUrl: `https://${location.host}/agent-manifest.json`,
      manifest, manifestText, privateKeyJwk: key,
      consentGate: new PromptConsentGate(), requireConsent: true,
    });
    inspector.renderInto($('inspector'));
    const gate = new PromptConsentGate();
    bounded = await createBoundedAgent({
      agentId: 'showcase-caller', manifest,
      identitySigner: { identityUrl: runtime.identityUrl, keyId: runtime.agentKeyId, algorithm: 'Ed25519', manifestSha256: runtime.manifestSha256Hex, sign: (r) => runtime.signOutboundRequest(r.url, r.method, r.body) },
      policy: { requireConsentFor: [{ type: 'cross-site' }], maxCallsPerTurn: 20, executionTimeoutMs: 10000 },
      tools: [], commands: {}, onConsentRequired: (r) => gate.requestApproval({ targetDomain: new URL(r.origin).host }),
    });
    $('status').textContent = 'ready';
  } catch (e) { $('status').textContent = 'boot failed: ' + e.message; }
}

// Tier mode hints.
const HINTS = {
  tier1: 'Uses the domain-anchored identity (https://' + location.host + '/.well-known/agent-identity.json).',
  tier2: 'Uses a self-certifying did:key identity (no domain needed). Host: ' + CALLER_DID.slice(0, 22) + '…',
};
function setMode() {
  currentMode = document.querySelector('input[name=tier]:checked').value;
  $('tier-hint').textContent = HINTS[currentMode];
}
document.querySelectorAll('input[name=tier]').forEach((el) => el.addEventListener('change', setMode));

async function signWithMode(url, method, body) {
  if (currentMode === 'tier2') {
    // Tier 2: identity is our did:key; signature is over the same canonical.
    return bounded.identitySigner.sign({ url, method, body });
  }
  return runtime.signOutboundRequest(url, method, body);
}

function openConsentModal(consentUrl) {
  $('consent-modal').classList.add('open');
  $('consent-frame').src = consentUrl;
}
function closeConsentModal() {
  $('consent-modal').classList.remove('open');
  $('consent-frame').src = 'about:blank';
}
$('close-modal').addEventListener('click', closeConsentModal);
$('open-window').addEventListener('click', () => window.open($('consent-frame').src, '_blank', 'noopener'));

// Listen for delegation postMessage from the provider consent iframe.
let pendingDelegation = null;
let currentConsentBase = '';
let consentPollTimer = null;
function stopConsentPoll() { if (consentPollTimer) { clearInterval(consentPollTimer); consentPollTimer = null; } }
function extractChallengeId(urlStr) { try { return new URL(urlStr).searchParams.get('challenge_id') ?? ''; } catch { return ''; } }
function pollConsentStatus(challengeId) {
  stopConsentPoll();
  const started = Date.now();
  consentPollTimer = setInterval(async () => {
    if (Date.now() - started > 200000) { stopConsentPoll(); return; }
    try {
      const res = await fetch(`${currentConsentBase}/api/consent/status?challenge_id=${encodeURIComponent(challengeId)}`);
      const j = await res.json();
      if (j.status === 'approved' && j.delegation_token) {
        stopConsentPoll();
        pendingDelegation = j.delegation_token;
        closeConsentModal();
        if (pendingRun) pendingRun();
      }
    } catch { /* ignore */ }
  }, 1500);
}
function openConsentWithPoll(consentUrl, base) {
  currentConsentBase = base;
  const challengeId = extractChallengeId(consentUrl);
  openConsentModal(consentUrl);
  if (challengeId) pollConsentStatus(challengeId);
  $('status').textContent = 'consent requested — awaiting human approval';
}
window.addEventListener('message', (ev) => {
  const data = ev.data ?? {};
  if (data.type === 'tls-agent-gate:delegated' && data.delegation_token) {
    pendingDelegation = data.delegation_token;
    stopConsentPoll();
    closeConsentModal();
    if (pendingRun) pendingRun();
  }
});
let pendingRun = null;

async function runCapability(skipConsent = false) {
  if (!bounded) return;
  const base = $('provider-url').value.trim().replace(/\/$/, '');
  const cap = $('cap').value;
  const payload = cap === 'search' ? { q: 'showcase' } : cap === 'quote' ? { topic: 'agents' } : cap === 'summarize' ? { text: 'short demo text' } : { item: 'widget', amount: 19 };
  const path = `/api/agent/${cap}`;
  if (currentMode === 'tier2' && cap === 'checkout' && !skipConsent && pendingDelegation === null) {
    // First attempt → expect 403 CONSENT_REQUIRED → open modal.
    const r = await bounded.callAgent({ baseUrl: base, path }, { method: 'POST', body: payload, caps: [cap] });
    let body403 = null;
    if (!r.ok && r.value && typeof r.value.text === 'string') {
      try { body403 = JSON.parse(r.value.text); } catch { /* ignore */ }
    }
    if (body403?.error?.code === 'CONSENT_REQUIRED' && body403.error.consent_url) {
      pendingRun = () => runCapability(true);
      openConsentWithPoll(body403.error.consent_url, base);
      return;
    }
    finishCall(r, cap, base, payload);
    return;
  }
  const headers = await signWithMode(`${base}${path}`, 'POST', JSON.stringify(payload));
  if (pendingDelegation && cap === 'checkout' && currentMode === 'tier2') {
    headers['X-Agent-Delegation'] = pendingDelegation;
  }
  const capToken = await getCaptchaToken();
  if (capToken) headers['X-Captcha-Token'] = capToken;
  const res = await fetch(`${base}${path}`, { method: 'POST', headers, body: JSON.stringify(payload) });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch { /* ignore */ }
  if (res.status === 403 && json?.error?.code === 'CONSENT_REQUIRED' && !skipConsent) {
    pendingRun = () => runCapability(true);
    openConsentWithPoll(json.error.consent_url, base);
    return;
  }
  const verified = res.headers.get('x-verified-agent');
  const tier = res.headers.get('x-verified-tier');
  $('result').textContent = JSON.stringify(json ?? text, null, 2);
  remember({ at: new Date().toISOString(), tier: currentMode, capability: cap, target: base, status: res.status, verified, delegated: tier === 'tier2-delegated' });
  $('status').textContent = `HTTP ${res.status} verified=${verified} tier=${tier ?? 'tier1'}`;
  if (pendingDelegation) pendingDelegation = null;
}

$('run').addEventListener('click', () => runCapability());

renderHistory();
setMode();
boot();
