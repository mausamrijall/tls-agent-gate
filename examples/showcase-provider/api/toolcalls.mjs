const toolCalls = globalThis.__showcaseToolCalls ?? (globalThis.__showcaseToolCalls = []);
export async function GET(req) {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET,OPTIONS' } });
  return Response.json(toolCalls, { headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' } });
}
