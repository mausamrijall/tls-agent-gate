const consentStatus = globalThis.__showcaseConsentStatus ?? (globalThis.__showcaseConsentStatus = new Map());
export default async function handler(req) {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET,OPTIONS' } });
  const url = new URL(req.url, 'https://x');
  const challenge_id = url.searchParams.get('challenge_id') ?? '';
  const st = consentStatus.get(challenge_id);
  const body = st
    ? { challenge_id, status: 'approved', delegation_token: st.delegation_token, expires_at: st.expires_at }
    : { challenge_id, status: 'pending', delegation_token: null };
  return Response.json(body, { headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' } });
}
