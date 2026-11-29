/**
 * Tiny KV persistence helper for the showcase provider.
 *
 * Uses Vercel KV (Upstash REST API) when configured via
 *   VERCEL_KV_REST_API_URL / VERCEL_KV_REST_API_TOKEN
 * and falls back to per-instance in-memory storage otherwise.
 *
 * Tool-call records are appended to a capped list key `toolcalls`
 * (latest 50). Each record is stored as a JSON string.
 */
const KV_URL = process.env.VERCEL_KV_REST_API_URL || '';
const KV_TOKEN = process.env.VERCEL_KV_REST_API_TOKEN || '';
export const kvEnabled = !!(KV_URL && KV_TOKEN);

const LOCAL = globalThis.__showcaseToolCalls ?? (globalThis.__showcaseToolCalls = []);
const MAX_LOCAL = 50;

async function kvCmd(path, body) {
  if (!kvEnabled) return null;
  try {
    const res = await fetch(`${KV_URL}${path}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${KV_TOKEN}`, 'content-type': 'application/json' },
      body: JSON.stringify(body ?? {}),
    });
    return res.json().catch(() => null);
  } catch {
    return null;
  }
}

/** Append a tool-call record (persistent when KV is configured). */
export async function kvAppend(entry) {
  if (kvEnabled) {
    await kvCmd('/rpush/toolcalls', JSON.stringify(entry));
    await kvCmd('/ltrim/toolcalls', { start: 0, stop: -51 });
  }
  LOCAL.push(entry);
  if (LOCAL.length > MAX_LOCAL) LOCAL.shift();
}

/** Read the tool-call list (latest first). */
export async function kvList() {
  if (kvEnabled) {
    const r = await kvCmd('/lrange/toolcalls', { start: 0, stop: -1 });
    if (Array.isArray(r?.result)) {
      return r.result.map((s) => {
        try {
          return typeof s === 'string' ? JSON.parse(s) : s;
        } catch {
          return s;
        }
      });
    }
  }
  return [...LOCAL].reverse();
}
