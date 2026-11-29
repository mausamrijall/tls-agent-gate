/**
 * Persistent store adapter for the provider's tool-call log.
 *
 * Priority:
 *   1. Supabase (PostgREST) when SUPABASE_URL + SUPABASE_ANON_KEY are set —
 *      table `public.toolcalls` (see supabase/toolcalls.sql), anon RLS.
 *   2. Vercel KV (Upstash REST) when VERCEL_KV_REST_API_URL/_TOKEN are set.
 *   3. Per-instance in-memory fallback.
 */
const SB_URL = process.env.SUPABASE_URL || '';
const SB_KEY = process.env.SUPABASE_ANON_KEY || '';
const SB_ENABLED = !!(SB_URL && SB_KEY);

const KV_URL = process.env.VERCEL_KV_REST_API_URL || '';
const KV_TOKEN = process.env.VERCEL_KV_REST_API_TOKEN || '';
const KV_ENABLED = !!(KV_URL && KV_TOKEN);

const LOCAL = globalThis.__showcaseToolCalls ?? (globalThis.__showcaseToolCalls = []);
const MAX_LOCAL = 50;

function rowToEntry(row) {
  return {
    at: row.created_at,
    callerDomain: row.caller_domain,
    identity: row.identity,
    capability: row.capability,
    kid: row.kid,
    authMethod: row.auth_method,
    tier: row.tier,
    delegated: row.delegated,
    decision: row.decision,
    executed: row.executed,
  };
}

async function kvCmd(path, body) {
  if (!KV_ENABLED) return null;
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

/** Append a tool-call record (persistent when Supabase/KV configured). */
export async function appendToolCall(entry) {
  if (SB_ENABLED) {
    try {
      const res = await fetch(`${SB_URL}/rest/v1/toolcalls`, {
        method: 'POST',
        headers: {
          apikey: SB_KEY,
          authorization: `Bearer ${SB_KEY}`,
          'content-type': 'application/json',
          prefer: 'return=minimal',
        },
        body: JSON.stringify({
          caller_domain: entry.callerDomain,
          identity: entry.identity,
          capability: entry.capability,
          kid: entry.kid,
          auth_method: entry.authMethod,
          tier: entry.tier,
          delegated: entry.delegated,
          decision: entry.decision,
          executed: entry.executed,
        }),
      });
      if (!res.ok) {
        const txt = await res.text().catch(() => '');
        console.error('[toolcalls] supabase append failed', res.status, txt.slice(0, 160));
      }
    } catch (err) {
      console.error('[toolcalls] supabase append threw', err?.message ?? String(err));
    }
  } else if (KV_ENABLED) {
    await kvCmd('/rpush/toolcalls', JSON.stringify(entry));
    await kvCmd('/ltrim/toolcalls', { start: 0, stop: -51 });
  }
  LOCAL.push(entry);
  if (LOCAL.length > MAX_LOCAL) LOCAL.shift();
}

const CONSENT_LOCAL = globalThis.__showcaseConsentCtx ?? (globalThis.__showcaseConsentCtx = new Map());

/** Persist a consent challenge (cross-instance when Supabase configured). */
export async function setConsentChallenge(ctx) {
  if (SB_ENABLED) {
    try {
      await fetch(`${SB_URL}/rest/v1/consent_challenges`, {
        method: 'POST',
        headers: {
          apikey: SB_KEY,
          authorization: `Bearer ${SB_KEY}`,
          'content-type': 'application/json',
          prefer: 'return=minimal',
        },
        body: JSON.stringify({
          challenge_id: ctx.challenge_id,
          capability: ctx.capability,
          agent_id: ctx.agent_id,
          payload_sha256: ctx.payload_sha256,
          summary: ctx.summary,
        }),
      });
    } catch {
      /* fall through to local */
    }
  }
  CONSENT_LOCAL.set(ctx.challenge_id, ctx);
}

/** Read a consent challenge (Supabase first, local fallback). */
export async function getConsentChallenge(challengeId) {
  if (SB_ENABLED) {
    try {
      const q = `${SB_URL}/rest/v1/consent_challenges?select=*&challenge_id=eq.${encodeURIComponent(challengeId)}&limit=1`;
      const res = await fetch(q, { headers: { apikey: SB_KEY, authorization: `Bearer ${SB_KEY}` } });
      if (res.ok) {
        const rows = await res.json();
        if (Array.isArray(rows) && rows.length) {
          const r = rows[0];
          return { challenge_id: r.challenge_id, capability: r.capability, agent_id: r.agent_id, payload_sha256: r.payload_sha256, summary: r.summary };
        }
      }
    } catch {
      /* fall through */
    }
  }
  return CONSENT_LOCAL.get(challengeId) ?? null;
}

/** Read the tool-call list (newest first). */
export async function listToolCalls() {
  if (SB_ENABLED) {
    try {
      const q = `${SB_URL}/rest/v1/toolcalls?select=*&order=created_at.desc&limit=50`;
      const res = await fetch(q, {
        headers: { apikey: SB_KEY, authorization: `Bearer ${SB_KEY}` },
      });
      if (res.ok) {
        const rows = await res.json();
        if (Array.isArray(rows)) return rows.map(rowToEntry);
      }
    } catch {
      /* fall through */
    }
  }
  if (KV_ENABLED) {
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
