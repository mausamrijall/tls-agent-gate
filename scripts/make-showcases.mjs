#!/usr/bin/env node
/**
 * Scaffolds two self-contained Vercel showcase landing pages:
 *
 *   examples/showcase-caller    — static caller site (public/), configurable
 *                                agent + dummy capability calls, signed via the
 *                                bounded SDK, local tool-call history.
 *   examples/showcase-provider  — Vercel serverless API verifying incoming
 *                                signed agent requests, executing dummy
 *                                capabilities, and logging caller tool calls.
 *
 * Each showcase vendors the built packages (core/verifier/sdk dist/esm) under
 * vendor/@tls-agent-gate/* with bare workspace imports rewritten to relative
 * paths so Vercel functions run standalone (no monorepo resolution needed).
 */
import { cpSync, mkdirSync, rmSync, writeFileSync, readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  generateKeyPair,
  thumbprintOfJwk,
} from '@tls-agent-gate/core';

const ROOT = join(fileURLToPath(new URL('.', import.meta.url)), '..');
const PKGS = join(ROOT, 'packages');

const PARTNERS = ['core', 'verifier', 'sdk'];

function rmrf(p) {
  rmSync(p, { recursive: true, force: true });
}

function copyDir(src, dest) {
  mkdirSync(dest, { recursive: true });
  cpSync(src, dest, { recursive: true });
}

/** Copy dist/esm of a package into vendor/<pkg>/dist/esm, rewriting imports. */
function vendorPackage(pkg, vendorRoot) {
  const src = join(PKGS, pkg, 'dist', 'esm');
  const dest = join(vendorRoot, '@tls-agent-gate', pkg, 'dist', 'esm');
  copyDir(src, dest);

  // Rewrite bare workspace imports to relative paths (within the vendor tree).
  // From a file at depth d below <dest> (= …/@tls-agent-gate/<pkg>/dist/esm),
  // the path up to @tls-agent-gate/core is (d+3) ".." segments.
  const walk = (dir, depth) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) walk(full, depth + 1);
      else if (entry.name.endsWith('.js')) {
        let text = readFileSync(full, 'utf8');
        const prefix = '../'.repeat(depth + 3) + 'core/dist/esm/index.js';
        text = text.replace(/from '@tls-agent-gate\/core'/g, `from '${prefix}'`);
        text = text.replace(/import '@tls-agent-gate\/core'/g, `import '${prefix}'`);
        writeFileSync(full, text);
      }
    }
  };
  walk(dest, 0);
}

// ---------------------------------------------------------------------------
// Shared dummy manifest shape
// ---------------------------------------------------------------------------
const DUMMY_CAPS = [
  { id: 'search', name: 'Search', description: 'Dummy full-text search over a demo corpus.', inputSchema: { type: 'object', properties: { q: { type: 'string' } }, required: ['q'], additionalProperties: false } },
  { id: 'quote', name: 'Quote', description: 'Return a canned quote.', inputSchema: { type: 'object', properties: { topic: { type: 'string' } }, required: ['topic'], additionalProperties: false } },
  { id: 'summarize', name: 'Summarize', description: 'Dummy summarizer (echoes input).', inputSchema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'], additionalProperties: false } },
];

function dummyManifest(agentId, name, description) {
  return {
    schemaVersion: 'agent-manifest-v1',
    agent: agentId,
    name,
    description,
    version: '1.0.0',
    capabilities: DUMMY_CAPS,
  };
}

async function identityDoc(domain, keyPair) {
  return {
    schemaVersion: 'agent-identity-v1',
    subject: `https://${domain}/agent`,
    createdAt: new Date().toISOString(),
    manifestUrl: `https://${domain}/agent-manifest.json`,
    keys: {
      primary: { alg: keyPair.alg, kid: keyPair.kid, publicKeyJwk: keyPair.publicKeyJwk, use: 'sig' },
    },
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

// --- Caller (static landing) ----------------------------------------------
const callerKey = await generateKeyPair('Ed25519');
const callerDomain = 'caller-showcase.vercel.app';
mkdirSync(join(CALLER_DIR, 'public', '.well-known'), { recursive: true });

writeFileSync(join(CALLER_DIR, 'public', '.well-known', 'agent-identity.json'), JSON.stringify(await identityDoc(callerDomain, callerKey), null, 2) + '\n');
writeFileSync(join(CALLER_DIR, 'public', 'agent-manifest.json'), JSON.stringify(dummyManifest(`https://${callerDomain}/agent`, 'Showcase Caller', 'Dummy caller landing for the agent showcase.'), null, 2) + '\n');
writeFileSync(join(CALLER_DIR, 'public', 'dev-key.json'), JSON.stringify(callerKey.privateKeyJwk, null, 2) + '\n');
writeFileSync(join(CALLER_DIR, 'public', 'runtime.js'), "export * from '/vendor/@tls-agent-gate/browser/index.js';\n");

writeFileSync(join(CALLER_DIR, 'package.json'), JSON.stringify({
  name: 'showcase-caller', version: '0.1.0', private: true, type: 'module',
  description: 'Vercel static landing (caller) for the tls-agent-gate showcase.',
  scripts: { start: 'node server.js', build: 'echo static' },
}, null, 2) + '\n');

writeFileSync(join(CALLER_DIR, 'vercel.json'), JSON.stringify({ version: 2, outputDirectory: 'public', cleanUrls: true }, null, 2) + '\n');

// Tiny local preview server (Vercel uses public/ directly).
const callerServer = `import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
const PUBLIC = join(fileURLToPath(new URL('.', import.meta.url)), 'public');
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.json': 'application/json', '.svg': 'image/svg+xml' };
const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://x');
  const path = url.pathname === '/' ? '/index.html' : url.pathname;
  try {
    const body = await readFile(join(PUBLIC, path === '/runtime.js' ? 'runtime.js' : path));
    const ext = path.slice(path.lastIndexOf('.'));
    res.writeHead(200, { 'content-type': MIME[ext] ?? 'application/octet-stream' });
    res.end(body);
  } catch {
    res.writeHead(404); res.end('not found');
  }
});
server.listen(Number(process.env.PORT || 4273), () => console.log('[showcase-caller] http://localhost:' + (process.env.PORT || 4273)));
`;
writeFileSync(join(CALLER_DIR, 'server.js'), callerServer);

writeFileSync(join(CALLER_DIR, 'public', 'index.html'), `<!doctype html>
<html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Caller Showcase — tls-agent-gate</title>
<style>
 body{font-family:system-ui,sans-serif;margin:0;background:#f6f8fa;color:#0f172a}
 header{background:#0b6e4f;color:#fff;padding:20px 28px}
 main{max-width:860px;margin:24px auto;padding:0 20px}
 .card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:18px;margin-bottom:18px}
 label{font-weight:600;font-size:13px}
 input,select{width:100%;box-sizing:border-box;padding:9px 10px;margin:6px 0 10px;border:1px solid #cbd5e1;border-radius:8px}
 button{background:#0b6e4f;color:#fff;border:0;border-radius:8px;padding:10px 16px;cursor:pointer;font-size:14px}
 pre{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;overflow:auto;font-size:12px;max-height:320px}
 .muted{color:#64748b;font-size:12px}
 .badge{display:inline-block;background:#ecfdf5;color:#065f46;border:1px solid #a7f3d0;border-radius:999px;padding:2px 10px;font-size:12px}
</style></head><body>
<header><h1>Caller Showcase</h1><p>Configure an agent target, then fire dummy capability calls that are signed by the bounded SDK and logged locally.</p></header>
<main>
 <section class="card"><h2>Agent configuration</h2>
  <label for="provider-url">Provider base URL</label><input id="provider-url" value="https://showcase-provider.vercel.app"/>
  <label for="cap">Dummy capability</label><select id="cap"><option value="search">search</option><option value="quote">quote</option><option value="summarize">summarize</option></select>
  <div style="display:flex;gap:10px;align-items:center">
   <button id="run">Sign & call capability</button><span class="badge" id="status">idle</span>
  </div>
 </section>
 <section class="card"><h2>Response (sanitized)</h2><pre id="result">—</pre></section>
 <section class="card"><h2>Trust Inspector</h2><div id="inspector"></div></section>
 <section class="card"><h2>Caller tool-call history (localStorage)</h2><pre id="history">(none)</pre></section>
</main>
<script type="module" src="/app.js"></script>
</body></html>
`);

const callerApp = `import {
  AgentRuntime, PromptConsentGate, TrustInspector,
} from '/vendor/@tls-agent-gate/browser/index.js';
import { createBoundedAgent } from '/vendor/@tls-agent-gate/sdk/index.js';

const $ = (id) => document.getElementById(id);
const HISTORY_KEY = 'showcase-caller:toolcalls';
const history = JSON.parse(localStorage.getItem(HISTORY_KEY) ?? '[]');
function renderHistory() {
  $('history').textContent = history.length
    ? history.map((h) => \`[\${h.at}] \${h.capability} → \${h.target} status=\${h.status} verified=\${h.verified}\`).join('\\n')
    : '(none)';
}
function remember(h) { history.unshift(h); if (history.length > 50) history.length = 50; localStorage.setItem(HISTORY_KEY, JSON.stringify(history)); renderHistory(); }

const manifest = { schemaVersion: 'agent-manifest-v1', agent: \`https://\${location.host}/agent\`, name: 'Showcase Caller', capabilities: [{ id: 'search', name: 'Search' }, { id: 'quote', name: 'Quote' }, { id: 'summarize', name: 'Summarize' }] };
let runtime; let bounded;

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

$('run').addEventListener('click', async () => {
  if (!bounded) return;
  const base = $('provider-url').value.trim().replace(/\\/$/, '');
  const cap = $('cap').value;
  const payload = cap === 'search' ? { q: 'showcase' } : cap === 'quote' ? { topic: 'agents' } : { text: 'short demo text' };
  $('status').textContent = 'calling…';
  const r = await bounded.callAgent({ baseUrl: base, path: \`/api/agent/\${cap}\` }, { method: 'POST', body: payload, caps: [cap] });
  if (!r.ok) { $('status').textContent = 'blocked: ' + (r.reason ?? 'denied'); return; }
  const v = r.value;
  $('result').textContent = JSON.stringify(v.text ? JSON.parse(v.text) : v, null, 2);
  remember({ at: new Date().toISOString(), capability: cap, target: base, status: v.status, verified: v.verifiedByTarget ? v.verifiedByTarget.domain : null });
  $('status').textContent = \`HTTP \${v.status} verified=\${v.verifiedByTarget ? v.verifiedByTarget.domain : 'no'}\`;
});

renderHistory();
boot();
`;
writeFileSync(join(CALLER_DIR, 'public', 'app.js'), callerApp);

// --- Provider (Vercel serverless) ------------------------------------------
const providerKey = await generateKeyPair('Ed25519');
const providerDomain = 'showcase-provider.vercel.app';
mkdirSync(join(PROVIDER_DIR, 'public', '.well-known'), { recursive: true });
mkdirSync(join(PROVIDER_DIR, 'api', 'agent'), { recursive: true });

writeFileSync(join(PROVIDER_DIR, 'public', '.well-known', 'agent-identity.json'), JSON.stringify(await identityDoc(providerDomain, providerKey), null, 2) + '\n');
writeFileSync(join(PROVIDER_DIR, 'public', 'agent-manifest.json'), JSON.stringify(dummyManifest(`https://${providerDomain}/agent`, 'Showcase Provider', 'Dummy capability provider for the agent showcase.'), null, 2) + '\n');

writeFileSync(join(PROVIDER_DIR, 'package.json'), JSON.stringify({
  name: 'showcase-provider', version: '0.1.0', private: true, type: 'module',
  description: 'Vercel serverless landing (agent provider) for the tls-agent-gate showcase.',
  scripts: { start: 'node server.js', build: 'echo serverless' },
  engines: { node: '>=22' },
}, null, 2) + '\n');

// In-memory shared tool-call store (module global; persists per warm instance).
const TOOLCALLS = [];

const apiAgent = `import { verifyAgentRequest } from '../../vendor/@tls-agent-gate/verifier/dist/esm/verify.js';
import { VerificationError } from '../../vendor/@tls-agent-gate/verifier/dist/esm/types.js';
import { MemoryNonceStore } from '../../vendor/@tls-agent-gate/verifier/dist/esm/nonce.js';
import { MemoryFetchCache } from '../../vendor/@tls-agent-gate/verifier/dist/esm/cache.js';
import { createBoundedAgent } from '../../vendor/@tls-agent-gate/sdk/dist/esm/sdk.js';
import { formatManifestHeader } from '../../vendor/@tls-agent-gate/core/dist/esm/headers.js';

const nonceStore = new MemoryNonceStore();
const fetchCache = new MemoryFetchCache();
const toolCalls = globalThis.__showcaseToolCalls ?? (globalThis.__showcaseToolCalls = []);
const ENTRY = 'https://showcase-provider.vercel.app';

const CAP_EXECUTORS = {
  search: (args) => ({ hits: [ \`result for "\${args.q}"\`, 'another hit' ] }),
  quote: (args) => ({ quote: \`“\${args.topic} is the future.” — demo\` }),
  summarize: (args) => ({ summary: args.text.slice(0, 120) }),
};
const CAP_SCHEMAS = {
  search: { type: 'object', properties: { q: { type: 'string' } }, required: ['q'], additionalProperties: false },
  quote: { type: 'object', properties: { topic: { type: 'string' } }, required: ['topic'], additionalProperties: false },
  summarize: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'], additionalProperties: false },
};

export default async function handler(req, context) {
  const cap = context?.params?.cap ?? 'search';
  const headers = {};
  for (const [k, v] of req.headers.entries()) headers[k.toLowerCase()] = v;
  const origin = headers.host ? \`https://\${headers.host}\` : ENTRY;
  const url = new URL(req.url, origin).toString();

  try {
    const body = await req.arrayBuffer().then((b) => new Uint8Array(b));
    const result = await verifyAgentRequest({ method: req.method, url, headers, body }, {
      nonceStore, cache: fetchCache, fetchTimeoutMs: 4000, fetchMaxBytes: 65536,
      checkManifest: 'if-present', allowLocalAgents: false, requireSignedRequests: true,
    });

    const agent = await createBoundedAgent({
      agentId: 'showcase-provider', manifest: { schemaVersion: 'agent-manifest-v1', name: 'Showcase Provider', capabilities: Object.keys(CAP_EXECUTORS).map((id) => ({ id, name: id })) },
      identitySigner: { identityUrl: ENTRY + '/.well-known/agent-identity.json', keyId: 'provider', algorithm: 'Ed25519', sign: async () => ({}) },
      policy: { allowedTools: Object.keys(CAP_EXECUTORS).map((id) => ({ name: id, argSchema: CAP_SCHEMAS[id] })), requireConsentFor: [], maxCallsPerTurn: 20, executionTimeoutMs: 5000 },
      tools: Object.entries(CAP_EXECUTORS).map(([name, executor]) => ({ name, executor })),
      commands: {},
    });
    let parsed = {};
    try { parsed = body.length ? JSON.parse(new TextDecoder().decode(body)) : {}; } catch { /* ignore */ }
    const executed = cap === 'search' ? await agent.runTool('search', parsed) : cap === 'quote' ? await agent.runTool('quote', parsed) : await agent.runTool('summarize', parsed);

    if (!executed.ok) {
      return Response.json({ error: { code: executed.reason ?? 'ERR_CAPABILITY_DENIED', message: 'Capability denied by bounded provider' } }, { status: 403 });
    }

    toolCalls.push({ at: new Date().toISOString(), callerDomain: result.domain, capability: cap, kid: result.keyId, authMethod: result.authMethod, decision: 'allowed', executed: true });
    const answer = { verifiedDomain: result.domain, capability: cap, ...(executed.value ?? {}) };
    return Response.json({ ok: true, ...answer }, {
      status: 200,
      headers: {
        'content-type': 'application/json',
        'x-verified-agent': result.domain,
        ...(result.manifest ? { 'x-agent-manifest': formatManifestHeader({ url: result.manifest.url, sha256: result.manifest.sha256, caps: result.manifest.caps }) } : {}),
        'access-control-allow-origin': '*',
        'access-control-expose-headers': 'X-Agent-Identity, X-Agent-Manifest, X-Verified-Agent',
      },
    });
  } catch (err) {
    if (err instanceof VerificationError) {
      return Response.json({ error: { code: err.code, message: err.message } }, { status: err.statusCode, headers: { 'access-control-allow-origin': '*' } });
    }
    console.error('[showcase-provider] verify error', err);
    return Response.json({ error: { code: 'ERR_INTERNAL', message: 'Internal error' } }, { status: 500, headers: { 'access-control-allow-origin': '*' } });
  }
}
`;
writeFileSync(join(PROVIDER_DIR, 'api', 'agent', '[cap].mjs'), apiAgent);

const apiToolCalls = `const toolCalls = globalThis.__showcaseToolCalls ?? (globalThis.__showcaseToolCalls = []);
export default async function handler(req) {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET,OPTIONS' } });
  return Response.json(toolCalls, { headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' } });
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
 code{background:#f1f5f9;padding:2px 6px;border-radius:6px}
 pre{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;overflow:auto;font-size:12px;max-height:320px}
 .muted{color:#64748b;font-size:13px}
</style></head><body>
<header><h1>Provider Showcase</h1><p>Passive capability provider — verifies signed caller requests and executes dummy capabilities (search / quote / summarize).</p></header>
<main>
 <section class="card"><h2>Declared dummy capabilities</h2><p class="muted">search · quote · summarize — all executed through a bounded, deny-by-default agent.</p></section>
 <section class="card"><h2>Incoming verified caller tool calls</h2><pre id="log">loading…</pre></section>
</main>
<script type="module">
const log = document.getElementById('log');
async function refresh() {
  try { const r = await fetch('/api/toolcalls'); const j = await r.json(); log.textContent = j.length ? j.map((t) => \`[\${t.at}] \${t.callerDomain} → \${t.capability} (auth=\${t.authMethod})\`).join('\\n') : '(none yet)'; }
  catch { log.textContent = '(unavailable)'; }
}
refresh(); setInterval(refresh, 3000);
</script>
</body></html>
`);

// --- Vendor packages into both showcases ------------------------------------
for (const dir of [CALLER_DIR, PROVIDER_DIR]) {
  const vendorRoot = join(dir, 'vendor');
  rmrf(vendorRoot);
  for (const pkg of PARTNERS) vendorPackage(pkg, vendorRoot);
  // Caller also uses the browser runtime (static) — vendor it too.
  if (dir === CALLER_DIR) vendorPackage('browser', vendorRoot);
}

console.log('showcases scaffolded:');
console.log('  ' + CALLER_DIR);
console.log('  ' + PROVIDER_DIR);
