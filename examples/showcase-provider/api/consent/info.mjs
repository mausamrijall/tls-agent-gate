import { getConsentChallenge } from '../_store.mjs';

export async function GET(req) {
  const url = new URL(req.url, 'https://x');
  const challenge_id = url.searchParams.get('challenge_id') ?? '';
  const ctx = await getConsentChallenge(challenge_id);
  if (!ctx) return Response.json({ error: 'unknown challenge' }, { status: 404, headers: { 'access-control-allow-origin': '*' } });
  return Response.json(
    {
      challenge_id,
      merchant: 'showcase-provider.vercel.app',
      capability: ctx.capability,
      agent_id: ctx.agent_id,
      summary: ctx.summary,
      expires_in: 180,
      site_key: process.env.RECAPTCHA_SITE_KEY ?? '',
    },
    { headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' } },
  );
}
