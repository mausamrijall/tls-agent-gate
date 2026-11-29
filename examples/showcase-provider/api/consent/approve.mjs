import { issueDelegationToken } from '../../vendor/@tls-agent-gate/core/dist/esm/delegation.js';
const consentCtx = globalThis.__showcaseConsentCtx ?? (globalThis.__showcaseConsentCtx = new Map());
const DELEGATION_SECRET = 'showcase-provider-delegation-secret';
export default async function handler(req) {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'POST,OPTIONS', 'access-control-allow-headers': 'content-type' } });
  let parsed = {};
  try { parsed = await req.json(); } catch { /* ignore */ }
  const challenge_id = parsed.challenge_id ?? '';
  const ctx = consentCtx.get(challenge_id);
  if (!ctx || !ctx.agent_id) return Response.json({ error: 'unknown challenge' }, { status: 404, headers: { 'access-control-allow-origin': '*' } });
  const { token, nonce, exp } = await issueDelegationToken({
    challenge_id, agent_id: ctx.agent_id, capability: ctx.capability, payload_sha256: ctx.payload_sha256,
  }, { secret: DELEGATION_SECRET });
  return Response.json({ ok: true, challenge_id, delegation_token: token, expires_at: exp }, { headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' } });
}
