import {
  AgentRuntime, PromptConsentGate, TrustInspector,
} from '/vendor/@tls-agent-gate/browser/index.js';
import { createBoundedAgent } from '/vendor/@tls-agent-gate/sdk/index.js';

const $ = (id) => document.getElementById(id);
const HISTORY_KEY = 'showcase-caller:toolcalls';
const history = JSON.parse(localStorage.getItem(HISTORY_KEY) ?? '[]');
function renderHistory() {
  $('history').textContent = history.length
    ? history.map((h) => `[${h.at}] ${h.capability} → ${h.target} status=${h.status} verified=${h.verified}`).join('\n')
    : '(none)';
}
function remember(h) { history.unshift(h); if (history.length > 50) history.length = 50; localStorage.setItem(HISTORY_KEY, JSON.stringify(history)); renderHistory(); }

const manifest = { schemaVersion: 'agent-manifest-v1', agent: `https://${location.host}/agent`, name: 'Showcase Caller', capabilities: [{ id: 'search', name: 'Search' }, { id: 'quote', name: 'Quote' }, { id: 'summarize', name: 'Summarize' }] };
let runtime; let bounded;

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

$('run').addEventListener('click', async () => {
  if (!bounded) return;
  const base = $('provider-url').value.trim().replace(/\/$/, '');
  const cap = $('cap').value;
  const payload = cap === 'search' ? { q: 'showcase' } : cap === 'quote' ? { topic: 'agents' } : { text: 'short demo text' };
  $('status').textContent = 'calling…';
  const r = await bounded.callAgent({ baseUrl: base, path: `/api/agent/${cap}` }, { method: 'POST', body: payload, caps: [cap] });
  if (!r.ok) { $('status').textContent = 'blocked: ' + (r.reason ?? 'denied'); return; }
  const v = r.value;
  $('result').textContent = JSON.stringify(v.text ? JSON.parse(v.text) : v, null, 2);
  remember({ at: new Date().toISOString(), capability: cap, target: base, status: v.status, verified: v.verifiedByTarget ? v.verifiedByTarget.domain : null });
  $('status').textContent = `HTTP ${v.status} verified=${v.verifiedByTarget ? v.verifiedByTarget.domain : 'no'}`;
});

renderHistory();
boot();
