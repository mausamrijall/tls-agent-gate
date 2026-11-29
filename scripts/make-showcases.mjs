#!/usr/bin/env node
/**
 * Scaffolds two self-contained Vercel showcase landing pages
 * (dual-tier: Tier 1 domain agents + Tier 2 did:key personal agents):
 *
 *   examples/showcase-caller    — static caller site (public/), Tier 1/Tier
 *                                2 mode toggle, dummy capability calls signed
 *                                via the bounded SDK, local tool-call history,
 *                                interactive consent modal iframe.
 *   examples/showcase-provider  — Vercel serverless API verifying signed agent
 *                                requests (Tier 1 + Tier 2), executing dummy
 *                                capabilities (search/quote/summarize +
 *                                human-consent checkout), merchant consent page,
 *                                and tool-call logging.
 *
 * Each showcase vendors the built packages (core/verifier/sdk dist/esm) under
 * vendor/@tls-agent-gate/* with bare workspace imports rewritten to relative
 * paths so Vercel functions run standalone.
 */
import { cpSync, mkdirSync, rmSync, writeFileSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  generateKeyPair,
  jwkToDidKey,
} from '@tls-agent-gate/core';

const ROOT = join(fileURLToPath(new URL('.', import.meta.url)), '..');
const PKGS = join(ROOT, 'packages');
const PARTNERS = ['core', 'verifier', 'sdk'];

function rmrf(p) { rmSync(p, { recursive: true, force: true }); }
function copyDir(src, dest) { mkdirSync(dest, { recursive: true }); cpSync(src, dest, { recursive: true }); }

function vendorPackage(pkg, vendorRoot) {
  const src = join(PKGS, pkg, 'dist', 'esm');
  const dest = join(vendorRoot, '@tls-agent-gate', pkg, 'dist', 'esm');
  copyDir(src, dest);
  const walk = (dir, depth) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) walk(full, depth + 1);
      else if (entry.name.endsWith('.js')) {
        const text = readFileSync(full, 'utf8');
        const prefix = '../'.repeat(depth + 3) + 'core/dist/esm/index.js';
        writeFileSync(full, text.replace(/from '@tls-agent-gate\/core'/g, `from '${prefix}'`).replace(/import '@tls-agent-gate\/core'/g, `import '${prefix}'`));
      }
    }
  };
  walk(dest, 0);
}

// ---------------------------------------------------------------------------
// Dummy capabilities (read-only + human-consent checkout)
// ---------------------------------------------------------------------------
const CAPS = [
  { id: 'search', name: 'Search', description: 'Dummy full-text search.', inputSchema: { type: 'object', properties: { q: { type: 'string' } }, required: ['q'], additionalProperties: false } },
  { id: 'quote', name: 'Quote', description: 'Return a canned quote.', inputSchema: { type: 'object', properties: { topic: { type: 'string' } }, required: ['topic'], additionalProperties: false } },
  { id: 'summarize', name: 'Summarize', description: 'Dummy summarizer.', inputSchema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'], additionalProperties: false } },
  { id: 'checkout', name: 'Checkout', description: 'Dummy purchase action — requires human consent + reCAPTCHA for Tier 2 agents.', requires_human_consent_for_tier2: true, requires_recaptcha: true, inputSchema: { type: 'object', properties: { item: { type: 'string' }, amount: { type: 'number' } }, required: ['item', 'amount'], additionalProperties: false } },
];

const EXECUTORS = {
  search: (args) => ({ hits: [`result for "${args.q}"`, 'another hit'] }),
  quote: (args) => ({ quote: `“${args.topic} is the future.” — demo` }),
  summarize: (args) => ({ summary: args.text.slice(0, 120) }),
  checkout: (args) => ({ order: `ORDER-${String(Math.floor(Math.random() * 100000)).padStart(5, '0')}`, item: args.item, amount: args.amount, status: 'confirmed' }),
};

function dummyManifest(agentId, name, description) {
  return {
    schemaVersion: 'agent-manifest-v1',
    agent: agentId,
    name,
    description,
    version: '1.0.0',
    capabilities: CAPS,
  };
}

async function identityDoc(domain, keyPair) {
  return {
    schemaVersion: 'agent-identity-v1',
    subject: `https://${domain}/agent`,
    createdAt: new Date().toISOString(),
    manifestUrl: `https://${domain}/agent-manifest.json`,
    keys: { primary: { alg: keyPair.alg, kid: keyPair.kid, publicKeyJwk: keyPair.publicKeyJwk, use: 'sig' } },
    policy: { allowLocalAgents: false, requireSignedRequests: true },
  };
}

// ---------------------------------------------------------------------------
// Build both showcases
// ---------------------------------------------------------------------------
const CALLER_DIR = join(ROOT, 'examples', 'showcase-caller');
const PROVIDER_DIR = join(ROOT, 'examples', 'showcase-provider');
rmrf(CALLER_DIR);
rmrf(PROVIDER_DIR);

// --- Caller ----------------------------------------------------------------
const callerKey = await generateKeyPair('Ed25519');
const callerDomain = 'caller-showcase.vercel.app';
const callerDid = await jwkToDidKey(callerKey.publicKeyJwk);

mkdirSync(join(CALLER_DIR, 'public', '.well-known'), { recursive: true });
writeFileSync(join(CALLER_DIR, 'public', '.well-known', 'agent-identity.json'), JSON.stringify(await identityDoc(callerDomain, callerKey), null, 2) + '\n');
writeFileSync(join(CALLER_DIR, 'public', 'agent-manifest.json'), JSON.stringify(dummyManifest(`https://${callerDomain}/agent`, 'Showcase Caller', 'Dummy caller landing for the agent showcase.'), null, 2) + '\n');
writeFileSync(join(CALLER_DIR, 'public', 'dev-key.json'), JSON.stringify(callerKey.privateKeyJwk, null, 2) + '\n');
writeFileSync(join(CALLER_DIR, 'public', 'runtime.js'), "export * from '/vendor/@tls-agent-gate/browser/index.js';\n");
writeFileSync(join(CALLER_DIR, 'package.json'), JSON.stringify({ name: 'showcase-caller', version: '0.1.0', private: true, type: 'module', description: 'Vercel static landing (caller) for the tls-agent-gate showcase.', scripts: { start: 'node server.js', build: 'echo static' } }, null, 2) + '\n');
writeFileSync(join(CALLER_DIR, 'vercel.json'), JSON.stringify({ version: 2, outputDirectory: 'public', cleanUrls: true }, null, 2) + '\n');

writeFileSync(join(CALLER_DIR, 'server.js'), `import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
const PUBLIC = join(fileURLToPath(new URL('.', import.meta.url)), 'public');
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.json': 'application/json', '.svg': 'image/svg+xml' };
const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://x');
  const path = url.pathname === '/' ? '/index.html' : url.pathname;
  try {
    const body = await readFile(join(PUBLIC, path));
    const ext = path.slice(path.lastIndexOf('.'));
    res.writeHead(200, { 'content-type': MIME[ext] ?? 'application/octet-stream' });
    res.end(body);
  } catch {
    res.writeHead(404); res.end('not found');
  }
});
server.listen(Number(process.env.PORT || 4273), () => console.log('[showcase-caller] http://localhost:' + (process.env.PORT || 4273)));
`);

writeFileSync(join(CALLER_DIR, 'public', 'index.html'), `<!doctype html>
<html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Caller Showcase — tls-agent-gate</title>
<style>
 body{font-family:system-ui,sans-serif;margin:0;background:#f6f8fa;color:#0f172a}
 header{background:#0b6e4f;color:#fff;padding:20px 28px}
 main{max-width:900px;margin:24px auto;padding:0 20px}
 .card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:18px;margin-bottom:18px}
 .row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
 label{font-weight:600;font-size:13px}
 input,select{box-sizing:border-box;padding:9px 10px;margin:6px 0 10px;border:1px solid #cbd5e1;border-radius:8px}
 input[type=text]{width:100%}
 button{background:#0b6e4f;color:#fff;border:0;border-radius:8px;padding:10px 16px;cursor:pointer;font-size:14px}
 button.secondary{background:#64748b}
 pre{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;overflow:auto;font-size:12px;max-height:300px}
 .muted{color:#64748b;font-size:12px}
 .badge{display:inline-block;background:#ecfdf5;color:#065f46;border:1px solid #a7f3d0;border-radius:999px;padding:2px 10px;font-size:12px}
 .modal{display:none;position:fixed;inset:0;background:rgba(0,0,0,.5);z-index:999;align-items:center;justify-content:center}
 .modal.open{display:flex}
 .frame{background:#fff;border-radius:12px;width:min(560px,94vw);padding:16px}
 .frame iframe{width:100%;height:420px;border:1px solid #e2e8f0;border-radius:8px}
</style></head><body>
<header><h1>Caller Showcase</h1><p>Dual-tier agent demonstration — Tier 1 (domain) &amp; Tier 2 (did:key) with human-consent delegation.</p></header>
<main>
 <section class="card"><h2>1 · Mode</h2>
  <div class="row">
   <label><input type="radio" name="tier" value="tier1" checked/> Tier 1 — Domain Agent (https://…)</label>
   <label><input type="radio" name="tier" value="tier2"/> Tier 2 — Personal Agent (did:key, no domain)</label>
  </div>
  <p class="muted" id="tier-hint"></p>
 </section>
 <section class="card"><h2>2 · Capability</h2>
  <label for="provider-url">Provider base URL</label><input id="provider-url" value="https://showcase-provider.vercel.app"/>
  <label for="cap">Dummy capability</label>
  <select id="cap"><option value="search">search (read-only)</option><option value="quote">quote (read-only)</option><option value="summarize">summarize (read-only)</option><option value="checkout">checkout (requires human consent — Tier 2)</option></select>
  <div class="row"><button id="run">Sign & call capability</button><span class="badge" id="status">idle</span></div>
 </section>
 <section class="card"><h2>3 · Response (sanitized)</h2><pre id="result">—</pre></section>
 <section class="card"><h2>4 · Trust Inspector</h2><div id="inspector"></div></section>
 <section class="card"><h2>5 · Caller tool-call history (localStorage)</h2><pre id="history">(none)</pre></section>
</main>
<div class="modal" id="consent-modal">
 <div class="frame">
  <div class="row" style="justify-content:space-between"><strong>Merchant consent</strong><button class="secondary" id="close-modal">✕</button></div>
  <iframe id="consent-frame" title="Provider consent" sandbox="allow-scripts allow-same-origin"></iframe>
  <div class="row" style="margin-top:10px"><button class="secondary" id="open-window">Open consent in new window</button></div>
 </div>
</div>
<script type="module" src="/app.js"></script>
</body></html>
`);

writeFileSync(join(CALLER_DIR, 'public', 'app.js'), `
import {
  AgentRuntime, PromptConsentGate, TrustInspector,
} from '/vendor/@tls-agent-gate/browser/index.js';
import { createBoundedAgent } from '/vendor/@tls-agent-gate/sdk/index.js';

const $ = (id) => document.getElementById(id);
const HISTORY_KEY = 'showcase-caller:toolcalls';
const CALLER_DID = ${JSON.stringify(callerDid)};
const RECAPTCHA_SITE_KEY = ''; // set your Google reCAPTCHA site key for bot detection (empty = dev mode)
let captchaApiPromise = null;
function loadCaptchaApi() {
  if (!RECAPTCHA_SITE_KEY) return Promise.resolve(null);
  if (window.grecaptcha) return Promise.resolve(window.grecaptcha);
  if (captchaApiPromise) return captchaApiPromise;
  captchaApiPromise = new Promise((resolve) => {
    const script = document.createElement('script');
    script.src = \`https://www.google.com/recaptcha/api.js?render=\${encodeURIComponent(RECAPTCHA_SITE_KEY)}\`;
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
    ? history.map((h) => \`[\${h.at}] \${h.tier} \${h.capability} → \${h.target} status=\${h.status} verified=\${h.verified} delegated=\${h.delegated}\`).join('\\n')
    : '(none)';
}
function remember(h) { history.unshift(h); if (history.length > 50) history.length = 50; localStorage.setItem(HISTORY_KEY, JSON.stringify(history)); renderHistory(); }

const manifest = { schemaVersion: 'agent-manifest-v1', agent: \`https://\${location.host}/agent\`, name: 'Showcase Caller', capabilities: [{ id: 'search', name: 'Search' }, { id: 'quote', name: 'Quote' }, { id: 'summarize', name: 'Summarize' }, { id: 'checkout', name: 'Checkout' }] };
let runtime; let bounded; let currentMode = 'tier1';

async function boot() {
  try {
    $('status').textContent = 'booting…';
    const key = await (await fetch('/dev-key.json')).json();
    const manifestResp = await fetch('/agent-manifest.json');
    const manifestText = await manifestResp.text();
    const inspector = new TrustInspector();
    runtime = await AgentRuntime.create({
      identityUrl: \`https://\${location.host}/.well-known/agent-identity.json\`,
      manifestUrl: \`https://\${location.host}/agent-manifest.json\`,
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
      const res = await fetch(\`\${currentConsentBase}/api/consent/status?challenge_id=\${encodeURIComponent(challengeId)}\`);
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
  const base = $('provider-url').value.trim().replace(/\\/$/, '');
  const cap = $('cap').value;
  const payload = cap === 'search' ? { q: 'showcase' } : cap === 'quote' ? { topic: 'agents' } : cap === 'summarize' ? { text: 'short demo text' } : { item: 'widget', amount: 19 };
  const path = \`/api/agent/\${cap}\`;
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
  const headers = await signWithMode(\`\${base}\${path}\`, 'POST', JSON.stringify(payload));
  if (pendingDelegation && cap === 'checkout' && currentMode === 'tier2') {
    headers['X-Agent-Delegation'] = pendingDelegation;
  }
  const capToken = await getCaptchaToken();
  if (capToken) headers['X-Captcha-Token'] = capToken;
  const res = await fetch(\`\${base}\${path}\`, { method: 'POST', headers, body: JSON.stringify(payload) });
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
  $('status').textContent = \`HTTP \${res.status} verified=\${verified} tier=\${tier ?? 'tier1'}\`;
  if (pendingDelegation) pendingDelegation = null;
}

$('run').addEventListener('click', () => runCapability());

renderHistory();
setMode();
boot();
`);

// --- Provider ----------------------------------------------------------------
const providerKey = await generateKeyPair('Ed25519');
const providerDomain = 'showcase-provider.vercel.app';
mkdirSync(join(PROVIDER_DIR, 'public', '.well-known'), { recursive: true });
mkdirSync(join(PROVIDER_DIR, 'api', 'agent'), { recursive: true });
mkdirSync(join(PROVIDER_DIR, 'api', 'consent'), { recursive: true });

writeFileSync(join(PROVIDER_DIR, 'public', '.well-known', 'agent-identity.json'), JSON.stringify(await identityDoc(providerDomain, providerKey), null, 2) + '\n');
const providerManifest = dummyManifest(`https://${providerDomain}/agent`, 'Showcase Provider', 'Dummy capability provider for the agent showcase.');
writeFileSync(join(PROVIDER_DIR, 'public', 'agent-manifest.json'), JSON.stringify(providerManifest, null, 2) + '\n');
// Public discovery: also serve under /.well-known/agent-manifest.json.
writeFileSync(join(PROVIDER_DIR, 'public', '.well-known', 'agent-manifest.json'), JSON.stringify(providerManifest, null, 2) + '\n');
writeFileSync(join(PROVIDER_DIR, 'package.json'), JSON.stringify({ name: 'showcase-provider', version: '0.1.0', private: true, type: 'module', description: 'Vercel serverless landing (agent provider) for the tls-agent-gate showcase.', scripts: { start: 'node server.js', build: 'echo serverless', test: 'node --test ../../tests/showcase-provider.features.test.mjs' }, engines: { node: '>=22' } }, null, 2) + '\n');

const DELEGATION_SECRET = 'showcase-provider-delegation-secret';
const ENTRY = `https://${providerDomain}`;

// Shared tool-call log + pending consent context.
const apiAgent = `import { verifyAgentRequest } from '../../vendor/@tls-agent-gate/verifier/dist/esm/verify.js';
import { VerificationError } from '../../vendor/@tls-agent-gate/verifier/dist/esm/types.js';
import { MemoryNonceStore } from '../../vendor/@tls-agent-gate/verifier/dist/esm/nonce.js';
import { MemoryFetchCache } from '../../vendor/@tls-agent-gate/verifier/dist/esm/cache.js';
import { createBoundedAgent } from '../../vendor/@tls-agent-gate/sdk/dist/esm/sdk.js';
import { formatManifestHeader, randomHexNonce } from '../../vendor/@tls-agent-gate/core/dist/esm/index.js';
import { enforceCaptchaHeader } from '../../vendor/@tls-agent-gate/verifier/dist/esm/recaptcha.js';

const nonceStore = new MemoryNonceStore();
const fetchCache = new MemoryFetchCache();
const toolCalls = globalThis.__showcaseToolCalls ?? (globalThis.__showcaseToolCalls = []);
const consentCtx = globalThis.__showcaseConsentCtx ?? (globalThis.__showcaseConsentCtx = new Map());
const DELEGATION_SECRET = 'showcase-provider-delegation-secret';
const ENTRY = 'https://showcase-provider.vercel.app';

const CAP_EXECUTORS = {
  search: (args) => ({ hits: [ \`result for "\${args.q}"\`, 'another hit' ] }),
  quote: (args) => ({ quote: \`“\${args.topic} is the future.” — demo\` }),
  summarize: (args) => ({ summary: args.text.slice(0, 120) }),
  checkout: (args) => ({ order: 'ORDER-' + String(Math.floor(Math.random() * 100000)).padStart(5, '0'), item: args.item, amount: args.amount, status: 'confirmed' }),
};
const CAP_SCHEMAS = {
  search: { type: 'object', properties: { q: { type: 'string' } }, required: ['q'], additionalProperties: false },
  quote: { type: 'object', properties: { topic: { type: 'string' } }, required: ['topic'], additionalProperties: false },
  summarize: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'], additionalProperties: false },
  checkout: { type: 'object', properties: { item: { type: 'string' }, amount: { type: 'number' } }, required: ['item', 'amount'], additionalProperties: false },
};
const PROTECTED = ['checkout'];

async function handle(req, context) {
  const parsedCap = context?.params?.cap;
  const urlObj0 = new URL(req.url, 'https://x');
  const pathCap = urlObj0.pathname.split('/').pop() ?? '';
  const cap = (parsedCap && parsedCap !== 'index') ? parsedCap : (pathCap || 'search');
  const headers = {};
  for (const [k, v] of req.headers.entries()) headers[k.toLowerCase()] = v;
  const origin = headers.host ? \`https://\${headers.host}\` : ENTRY;
  const urlObj = new URL(req.url, origin);
  // Vercel appends the dynamic segment as ?cap=<capability> — strip it so
  // the signed canonical (path+query) matches what the caller signed.
  urlObj.searchParams.delete('cap');
  const url = urlObj.toString();
  const body = await req.arrayBuffer().then((b) => new Uint8Array(b));

  try {
    const result = await verifyAgentRequest({ method: req.method, url, headers, body }, {
      nonceStore, cache: fetchCache, fetchTimeoutMs: 4000, fetchMaxBytes: 65536,
      checkManifest: 'if-present', allowLocalAgents: false, requireSignedRequests: true,
      tier2ProtectedCapabilities: PROTECTED,
      delegationSecret: DELEGATION_SECRET,
      delegationNonceStore: nonceStore,
      consentBaseUrl: ENTRY,
      requiredCapability: cap,
      tier2RateLimit: { perMinute: 60 },
      consentChallengeIssuer: (info) => {
        const challenge_id = randomHexNonce(16);
        // Same-origin as the request, so consent works on whichever domain the
        // caller actually reached (custom domain or .vercel.app alias).
        const url = new URL('/consent', origin);
        url.searchParams.set('challenge_id', challenge_id);
        url.searchParams.set('capability', info.capability);
        url.searchParams.set('agent_id', info.agentId);
        const siteKey = process.env.RECAPTCHA_SITE_KEY ?? '';
        if (siteKey) url.searchParams.set('site_key', siteKey);
        return { challenge_id, consent_url: url.toString(), expires_in: 180 };
      },
    });

    // Bot detection (Google reCAPTCHA v3) — opt-in via RECAPTCHA_GATE=1
    // plus RECAPTCHA_SECRET_KEY. (v2 keys power the consent page only.)
    if (process.env.RECAPTCHA_GATE === '1' && process.env.RECAPTCHA_SECRET_KEY) {
      const captcha = await enforceCaptchaHeader(headers, {
        secret: process.env.RECAPTCHA_SECRET_KEY,
        minScore: process.env.RECAPTCHA_MIN_SCORE ? Number(process.env.RECAPTCHA_MIN_SCORE) : undefined,
        expectedAction: 'agent_call',
        expectedHostname: headers.host ?? 'tls-agent-gate-provider.vercel.app',
      });
      if (!captcha.ok) {
        return Response.json(
          { error: { code: captcha.reason === 'missing-token' ? 'ERR_CAPTCHA_REQUIRED' : 'ERR_CAPTCHA_FAILED', message: \`Bot check failed (\${captcha.reason})\` } },
          { status: 403, headers: { 'access-control-allow-origin': '*' } },
        );
      }
    }

    const agent = await createBoundedAgent({
      agentId: 'showcase-provider', manifest: { schemaVersion: 'agent-manifest-v1', name: 'Showcase Provider', capabilities: Object.keys(CAP_EXECUTORS).map((id) => ({ id, name: id })) },
      identitySigner: { identityUrl: ENTRY + '/.well-known/agent-identity.json', keyId: 'provider', algorithm: 'Ed25519', sign: async () => ({}) },
      policy: { allowedTools: Object.keys(CAP_EXECUTORS).map((id) => ({ name: id, argSchema: CAP_SCHEMAS[id] })), requireConsentFor: [], maxCallsPerTurn: 20, executionTimeoutMs: 5000 },
      tools: Object.entries(CAP_EXECUTORS).map(([name, executor]) => ({ name, executor })),
      commands: {},
    });
    let parsed = {};
    try { parsed = body.length ? JSON.parse(new TextDecoder().decode(body)) : {}; } catch { /* ignore */ }
    const executed = await agent.runTool(cap, parsed);
    if (!executed.ok) {
      return Response.json({ error: { code: executed.reason ?? 'ERR_CAPABILITY_DENIED', message: 'Capability denied by bounded provider' } }, { status: 403 });
    }

    const tier = result.tier ?? 1;
    const delegated = result.delegated ?? false;
    await appendToolCall({ at: new Date().toISOString(), callerDomain: result.domain, identity: result.didKey ?? result.identityUrl, capability: cap, kid: result.keyId, authMethod: result.authMethod, tier, delegated, decision: 'allowed', executed: true });
    const currentLog = await listToolCalls();

    // Persist consent context for the merchant consent page (Tier 2 checkout).
    if (tier === 2 && cap === 'checkout' && !delegated) {
      consentCtx.set(result.keyId, { capability: cap, agent_id: result.didKey, payload_sha256: '', summary: \`\${parsed.item} — $\${parsed.amount}\` });
    }

    const answer = { verifiedDomain: result.domain, capability: cap, tier, toolcallsLen: currentLog.length, ...(executed.value ?? {}) };
    const respHeaders = {
      'content-type': 'application/json',
      'x-verified-agent': result.domain,
      ...(tier === 2 ? { 'x-verified-tier': delegated ? 'tier2-delegated' : 'tier2' } : {}),
      'access-control-allow-origin': '*',
      'access-control-expose-headers': 'X-Agent-Identity, X-Agent-Manifest, X-Verified-Agent, X-Verified-Tier',
    };
    return Response.json({ ok: true, ...answer }, { status: 200, headers: respHeaders });
  } catch (err) {
    if (err instanceof VerificationError) {
      if (err.code === 'CONSENT_REQUIRED' && err.details?.challenge_id) {
        // Store context for the merchant consent page.
        const bodyText = new TextDecoder().decode(body);
        let parsed = {};
        try { parsed = body.length ? JSON.parse(bodyText) : {}; } catch { /* ignore */ }
        consentCtx.set(err.details.challenge_id, {
          capability: cap,
          agent_id: err.details.agent_id ?? headers['x-agent-identity'] ?? '',
          payload_sha256: err.details.payload_sha256 ?? '',
          summary: cap === 'checkout' ? \`\${parsed.item} — $\${parsed.amount}\` : cap,
        });
        return Response.json({ error: { code: 'CONSENT_REQUIRED', challenge_id: err.details.challenge_id, consent_url: err.details.consent_url, expires_in: err.details.expires_in } }, {
          status: 403,
          headers: { 'access-control-allow-origin': '*', 'access-control-expose-headers': 'X-Agent-Identity, X-Agent-Manifest, X-Verified-Agent, X-Verified-Tier' },
        });
      }
      return Response.json({ error: { code: err.code, message: err.message } }, { status: err.statusCode, headers: { 'access-control-allow-origin': '*' } });
    }
    console.error('[showcase-provider] verify error', err);
    return Response.json({ error: { code: 'ERR_INTERNAL', message: 'Internal error' } }, { status: 500, headers: { 'access-control-allow-origin': '*' } });
  }
}
export const POST = handle;
export const GET = handle;
`;
writeFileSync(join(PROVIDER_DIR, 'api', 'agent', '[cap].mjs'), apiAgent);

// Consent info (human-readable summary) + approve (mints delegation token).
const apiConsentInfo = `const consentCtx = globalThis.__showcaseConsentCtx ?? (globalThis.__showcaseConsentCtx = new Map());
export async function GET(req) {
  const url = new URL(req.url, 'https://x');
  const challenge_id = url.searchParams.get('challenge_id') ?? '';
  const ctx = consentCtx.get(challenge_id);
  if (!ctx) return Response.json({ error: 'unknown challenge' }, { status: 404, headers: { 'access-control-allow-origin': '*' } });
  return Response.json({ challenge_id, merchant: 'showcase-provider.vercel.app', capability: ctx.capability, agent_id: ctx.agent_id, summary: ctx.summary, expires_in: 180 }, { headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' } });
}
`;
writeFileSync(join(PROVIDER_DIR, 'api', 'consent', 'info.mjs'), apiConsentInfo);

// Server-hosted consent: verify reCAPTCHA (when configured), mint a single-use
// delegation token bound to challenge_id + payload_sha256, and store approval
// so mobile/web clients can poll /api/consent/status.
const apiConsentVerify = `import { verifyRecaptchaToken } from '../../vendor/@tls-agent-gate/verifier/dist/esm/recaptcha.js';
import { issueDelegationToken } from '../../vendor/@tls-agent-gate/core/dist/esm/delegation.js';
const consentCtx = globalThis.__showcaseConsentCtx ?? (globalThis.__showcaseConsentCtx = new Map());
const consentStatus = globalThis.__showcaseConsentStatus ?? (globalThis.__showcaseConsentStatus = new Map());
const DELEGATION_SECRET = 'showcase-provider-delegation-secret';
function cors(headers = {}) { return { 'access-control-allow-origin': '*', ...headers }; }
export async function GET(req) {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors({ 'access-control-allow-methods': 'POST,OPTIONS', 'access-control-allow-headers': 'content-type' }) });
  let parsed = {};
  try { parsed = await req.json(); } catch { /* ignore */ }
  const challenge_id = parsed.challenge_id ?? '';

  // Server-side reCAPTCHA verification first (bypassed in dev when no secret).
  const recaptcha = await verifyRecaptchaToken(parsed.recaptcha_token, { secret: process.env.RECAPTCHA_SECRET_KEY });
  if (!recaptcha.ok) {
    return Response.json({ error: { code: 'RECAPTCHA_FAILED', message: 'reCAPTCHA verification failed' } }, { status: 403, headers: cors() });
  }

  const ctx = consentCtx.get(challenge_id);
  if (!ctx || !ctx.agent_id) return Response.json({ error: 'unknown challenge' }, { status: 404, headers: cors() });

  const { token, nonce, exp } = await issueDelegationToken({
    challenge_id, agent_id: ctx.agent_id, capability: ctx.capability, payload_sha256: ctx.payload_sha256,
  }, { secret: DELEGATION_SECRET });
  consentStatus.set(challenge_id, { approved: true, delegation_token: token, expires_at: exp });
  return Response.json({ ok: true, challenge_id, delegation_token: token, expires_at: exp }, { headers: cors({ 'content-type': 'application/json' }) });
}
`;
writeFileSync(join(PROVIDER_DIR, 'api', 'consent', 'verify.mjs'), apiConsentVerify);

const apiConsentStatus = `const consentStatus = globalThis.__showcaseConsentStatus ?? (globalThis.__showcaseConsentStatus = new Map());
export async function GET(req) {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET,OPTIONS' } });
  const url = new URL(req.url, 'https://x');
  const challenge_id = url.searchParams.get('challenge_id') ?? '';
  const st = consentStatus.get(challenge_id);
  const body = st
    ? { challenge_id, status: 'approved', delegation_token: st.delegation_token, expires_at: st.expires_at }
    : { challenge_id, status: 'pending', delegation_token: null };
  return Response.json(body, { headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' } });
}
`;
writeFileSync(join(PROVIDER_DIR, 'api', 'consent', 'status.mjs'), apiConsentStatus);

// Backward-compatible alias.
const apiConsentApprove = `import { POST } from './verify.mjs';
export { POST };
`;
writeFileSync(join(PROVIDER_DIR, 'api', 'consent', 'approve.mjs'), apiConsentApprove);

const apiToolCalls = `import { listToolCalls } from './_store.mjs';

export async function GET(req) {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET,OPTIONS' } });
  const list = await listToolCalls();
  return Response.json(list, { headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' } });
}
`;
writeFileSync(join(PROVIDER_DIR, 'api', 'toolcalls.mjs'), apiToolCalls);

writeFileSync(join(PROVIDER_DIR, 'public', 'index.html'), `<!doctype html>
<html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Provider Showcase — tls-agent-gate</title>
<style>
 body{font-family:system-ui,sans-serif;margin:0;background:#f6f8fa;color:#0f172a}
 header{background:#7f1d1d;color:#fff;padding:20px 28px}
 main{max-width:860px;margin:24px auto;padding:0 20px}
 .card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:18px;margin-bottom:18px}
 pre{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;overflow:auto;font-size:12px;max-height:320px}
 .muted{color:#64748b;font-size:13px}
 code{background:#f1f5f9;padding:2px 6px;border-radius:6px}
</style></head><body>
<header><h1>Provider Showcase</h1><p>Passive capability provider — verifies Tier 1 (domain) &amp; Tier 2 (did:key) signed requests and executes dummy capabilities, with human-consent delegation for <code>checkout</code>.</p></header>
<main>
 <section class="card"><h2>Declared dummy capabilities</h2><p class="muted">search · quote · summarize (read-only) — checkout (requires human consent for Tier 2)</p></section>
 <section class="card"><h2>Incoming verified caller tool calls</h2><pre id="log">loading…</pre></section>
</main>
<script type="module">
const log = document.getElementById('log');
async function refresh() {
  try {
    const r = await fetch('/api/toolcalls'); const j = await r.json();
    log.textContent = j.length ? j.map((t) => \`[\${t.at}] \${t.tier === 2 ? 'T2:' + t.identity.slice(0,18) + '…' : 'T1:' + t.callerDomain} → \${t.capability} delegated=\${t.delegated}\`).join('\\n') : '(none yet)';
  } catch { log.textContent = '(unavailable)'; }
}
refresh(); setInterval(refresh, 3000);
</script>
</body></html>
`);

writeFileSync(join(PROVIDER_DIR, 'vercel.json'), JSON.stringify({ version: 2, rewrites: [{ source: '/consent', destination: '/consent.html' }] }, null, 2) + '\n');
writeFileSync(join(PROVIDER_DIR, 'public', 'consent.html'), `<!doctype html>
<html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Authorize Agent — Merchant Consent</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; frame-ancestors 'none'; script-src 'self' https://www.google.com https://www.gstatic.com; img-src 'self' https://www.google.com https://www.gstatic.com; style-src 'self' 'unsafe-inline'">
<style>
 body{font-family:system-ui,sans-serif;margin:0;background:#f8fafc;color:#0f172a}
 .wrap{max-width:480px;margin:40px auto;padding:0 20px}
 .card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:22px}
 h1{font-size:18px;margin:0 0 4px}
 .row{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #f1f5f9;font-size:14px}
 .row dt{color:#64748b}
 .row dd{margin:0;font-weight:600}
 .timer{color:#b45309;font-weight:600}
 button{width:100%;background:#0b6e4f;color:#fff;border:0;border-radius:8px;padding:12px;font-size:15px;cursor:pointer;margin-top:18px}
 button:disabled{opacity:.5}
 #recaptcha{margin-top:14px;display:flex;justify-content:center}
</style></head><body>
<div class="wrap"><div class="card">
 <h1>Authorize Agent</h1>
 <p class="muted">A personal agent is requesting a merchant action on your behalf.</p>
 <dl>
  <div class="row"><dt>Merchant</dt><dd id="merchant">…</dd></div>
  <div class="row"><dt>Action</dt><dd id="capability">…</dd></div>
  <div class="row"><dt>Summary</dt><dd id="summary">…</dd></div>
  <div class="row"><dt>Requesting agent</dt><dd id="agent">…</dd></div>
  <div class="row"><dt>Decision expires in</dt><dd class="timer" id="timer">180s</dd></div>
 </dl>
 <div id="recaptcha"></div>
 <button id="approve">Approve &amp; Authorize Agent</button>
 <p class="muted" id="note" style="margin-top:10px">The caller will be notified automatically on approval (or you can close this window).</p>
</div></div>
<script src="https://www.google.com/recaptcha/api.js?render=explicit" async defer></script>
<script type="module">
const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
const challengeId = params.get('challenge_id') ?? '';
const siteKey = params.get('site_key') ?? '';
const expiresIn = 180;
let countdown = expiresIn;
let approved = false;
let recaptchaToken = null;
$('timer').textContent = countdown + 's';
setInterval(() => { countdown--; if (countdown <= 0) { $('timer').textContent = 'expired'; $('approve').disabled = true; } else $('timer').textContent = countdown + 's'; }, 1000);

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
  if (siteKey && !recaptchaToken) { $('note').textContent = 'Please complete the reCAPTCHA check first.'; return; }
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
  // Notify the opener (caller page) — or the parent if we are a framed iframe.
  const target = window.opener ?? window.parent;
  target.postMessage({ type: 'tls-agent-gate:delegated', challenge_id: challengeId, delegation_token: data.delegation_token }, targetOrigin);
  $('approve').textContent = 'Delegated ✓ — you can close this window.';
  $('note').textContent = 'You can also close this window; the caller will finalize.';
});
load();
</script>
</body></html>
`);

// --- Vendor ---------------------------------------------------------------
for (const dir of [CALLER_DIR, PROVIDER_DIR]) {
  const vendorRoot = join(dir, 'vendor');
  rmrf(vendorRoot);
  for (const pkg of PARTNERS) vendorPackage(pkg, vendorRoot);
  if (dir === CALLER_DIR) vendorPackage('browser', vendorRoot);
}

console.log('showcases scaffolded (dual-tier):');
console.log('  ' + CALLER_DIR);
console.log('  ' + PROVIDER_DIR);
