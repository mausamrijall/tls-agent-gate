import { verifyRecaptchaToken } from '../../vendor/@tls-agent-gate/verifier/dist/esm/recaptcha.js';
import { issueDelegationToken } from '../../vendor/@tls-agent-gate/core/dist/esm/delegation.js';
const consentCtx = globalThis.__showcaseConsentCtx ?? (globalThis.__showcaseConsentCtx = new Map());
const consentStatus = globalThis.__showcaseConsentStatus ?? (globalThis.__showcaseConsentStatus = new Map());
const DELEGATION_SECRET = 'showcase-provider-delegation-secret';
function cors(headers = {}) { return { 'access-control-allow-origin': '*', ...headers }; }
export default async function handler(req) {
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
