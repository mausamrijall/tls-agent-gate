import { verifyAgentRequest } from '../../vendor/@tls-agent-gate/verifier/dist/esm/verify.js';
import { VerificationError } from '../../vendor/@tls-agent-gate/verifier/dist/esm/types.js';
import { MemoryNonceStore } from '../../vendor/@tls-agent-gate/verifier/dist/esm/nonce.js';
import { MemoryFetchCache } from '../../vendor/@tls-agent-gate/verifier/dist/esm/cache.js';
import { createBoundedAgent } from '../../vendor/@tls-agent-gate/sdk/dist/esm/sdk.js';
import { formatManifestHeader, randomHexNonce } from '../../vendor/@tls-agent-gate/core/dist/esm/index.js';
import { enforceCaptchaHeader } from '../../vendor/@tls-agent-gate/verifier/dist/esm/recaptcha.js';
import { appendToolCall, listToolCalls, setConsentChallenge } from '../../api/_store.mjs';

const nonceStore = new MemoryNonceStore();
const fetchCache = new MemoryFetchCache();
const consentCtx = globalThis.__showcaseConsentCtx ?? (globalThis.__showcaseConsentCtx = new Map());
const DELEGATION_SECRET = 'showcase-provider-delegation-secret';
const ENTRY = 'https://democtnepal.ctnepal.com';

const CAP_EXECUTORS = {
  search: (args) => ({ hits: [ `result for "${args.q}"`, 'another hit' ] }),
  quote: (args) => ({ quote: `“${args.topic} is the future.” — demo` }),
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
  const origin = headers.host ? `https://${headers.host}` : ENTRY;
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
        expectedHostname: headers.host ?? 'democtnepal.ctnepal.com',
      });
      if (!captcha.ok) {
        return Response.json(
          { error: { code: captcha.reason === 'missing-token' ? 'ERR_CAPTCHA_REQUIRED' : 'ERR_CAPTCHA_FAILED', message: `Bot check failed (${captcha.reason})` } },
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
      consentCtx.set(result.keyId, { capability: cap, agent_id: result.didKey, payload_sha256: '', summary: `${parsed.item} — $${parsed.amount}` });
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
        // Store context for the merchant consent page (persistent via Supabase).
        const bodyText = new TextDecoder().decode(body);
        let parsed = {};
        try { parsed = body.length ? JSON.parse(bodyText) : {}; } catch { /* ignore */ }
        await setConsentChallenge({
          challenge_id: err.details.challenge_id,
          capability: cap,
          agent_id: err.details.agent_id ?? headers['x-agent-identity'] ?? '',
          payload_sha256: err.details.payload_sha256 ?? '',
          summary: cap === 'checkout' ? `${parsed.item} — $${parsed.amount}` : cap,
        });
        return Response.json({ error: { code: 'CONSENT_REQUIRED', challenge_id: err.details.challenge_id, consent_url: err.details.consent_url, expires_in: err.details.expires_in } }, {
          status: 403,
          headers: { 'access-control-allow-origin': '*', 'access-control-expose-headers': 'X-Agent-Identity, X-Agent-Manifest, X-Verified-Agent, X-Verified-Tier' },
        });
      }
      return Response.json({ error: { code: err.code, message: err.message, diag: { url, method: req.method, host: headers.host ?? null } } }, { status: err.statusCode, headers: { 'access-control-allow-origin': '*' } });
    }
    console.error('[showcase-provider] verify error', err);
    return Response.json({ error: { code: 'ERR_INTERNAL', message: 'Internal error' } }, { status: 500, headers: { 'access-control-allow-origin': '*' } });
  }
}

export const POST = handle;
export const GET = handle;
