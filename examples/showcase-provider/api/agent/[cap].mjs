import { verifyAgentRequest } from '../../vendor/@tls-agent-gate/verifier/dist/esm/verify.js';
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
  search: (args) => ({ hits: [ `result for "${args.q}"`, 'another hit' ] }),
  quote: (args) => ({ quote: `“${args.topic} is the future.” — demo` }),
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
  const origin = headers.host ? `https://${headers.host}` : ENTRY;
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
