import { kvList } from './_kv.mjs';

export async function GET(req) {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET,OPTIONS' } });
  const list = await kvList();
  return Response.json(list, { headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' } });
}
