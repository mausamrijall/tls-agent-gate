const consentCtx = globalThis.__showcaseConsentCtx ?? (globalThis.__showcaseConsentCtx = new Map());
export default async function handler(req) {
  const url = new URL(req.url, 'https://x');
  const challenge_id = url.searchParams.get('challenge_id') ?? '';
  const ctx = consentCtx.get(challenge_id);
  if (!ctx) return Response.json({ error: 'unknown challenge' }, { status: 404, headers: { 'access-control-allow-origin': '*' } });
  return Response.json({ challenge_id, merchant: 'tls-agent-gate-provider.vercel.app', capability: ctx.capability, agent_id: ctx.agent_id, summary: ctx.summary, expires_in: 180 }, { headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' } });
}
