/**
 * React/SPA-friendly adapter for the bounded-agent SDK.
 *
 * Gives any React (or any browser) project a tiny surface to:
 *   - list a provider's declared capabilities,
 *   - call any capability signed as Tier 1 (domain identity) or Tier 2
 *     (did:key personal identity),
 *   - persist every tool call to Supabase (or any PostgREST endpoint) with a
 *     one-liner.
 *
 * Example:
 *   const agent = await createReactAgent({
 *     manifest,
 *     privateKeyJwk,
 *     identity: { mode: 'tier2' },
 *     providerBaseUrl: 'https://provider.example',
 *     supabase: { url: SB_URL, anonKey: SB_ANON, table: 'toolcalls' },
 *   });
 *   const caps = agent.listCapabilities();          // [{ id, name, ... }]
 *   const res = await agent.callCapability('quote', { topic: 'agents' });
 *   // res.verifiedTier === 'tier2'
 */
import { buildCanonicalPayload, formatSignatureHeader, generateNonce, importPrivateKeyFromJwk, jwkToDidKey, sha256Hex, signCanonical, thumbprintOfJwk, unixNowSeconds, validateManifest, type AgentManifest, type AgentKeyJwk, type Capability } from '@tls-agent-gate/core';

export type ReactIdentity =
  | { mode: 'tier1'; identityUrl: string }
  | { mode: 'tier2'; did?: string };

export interface ReactAgentOptions {
  /** The provider's Open Agentic Web manifest. */
  manifest: AgentManifest;
  /** The caller's Ed25519 private key (JWK). */
  privateKeyJwk: AgentKeyJwk;
  identity: ReactIdentity;
  /** Provider base URL (e.g. https://provider.example). */
  providerBaseUrl: string;
  /** Optional auto-logging to Supabase/PostgREST. */
  supabase?: { url: string; anonKey: string; table?: string };
  /**
   * Fully configurable store hook. When provided it takes precedence over
   * `supabase` for persistence decisions.
   */
  store?: (record: Record<string, unknown>) => Promise<boolean> | boolean;
  /** Default store flag for callCapability (default true when a store exists). */
  storeByDefault?: boolean;
}

export interface CapabilityCallResult {
  status: number;
  ok: boolean;
  json: Record<string, unknown> | null;
  text: string;
  verifiedAgent: string | null;
  verifiedTier: string | null; // 'tier2' | 'tier2-delegated' | null (tier1)
  capability: string;
}

export interface ReactAgent {
  listCapabilities(): Capability[];
  callCapability<TArgs extends Record<string, unknown>>(capability: string, args: TArgs, opts?: { store?: boolean }): Promise<CapabilityCallResult>;
  storeToolCall(record: Record<string, unknown>): Promise<boolean>;
  dispose(): void;
}

function joinUrl(base: string, path: string): string {
  return `${base.replace(/\/+$/, '')}/${path.replace(/^\/+/, '')}`;
}

/** List the capabilities advertised by a manifest. */
export function listCapabilities(manifest: AgentManifest): Capability[] {
  return manifest.capabilities ?? [];
}

/** Validate a manifest without throwing (returns the error list). */
export function validateReactManifest(manifest: AgentManifest): string[] {
  const r = validateManifest(manifest);
  return r.errors.map((e) => (e.path ? `${e.path}: ${e.message}` : e.message));
}

/** Minimal Supabase/PostgREST insert for a tool-call record. */
export async function storeToolCallSupa(
  record: Record<string, unknown>,
  sb: { url: string; anonKey: string; table?: string },
): Promise<boolean> {
  const table = sb.table ?? 'toolcalls';
  try {
    const res = await fetch(`${sb.url.replace(/\/+$/, '')}/rest/v1/${table}`, {
      method: 'POST',
      headers: {
        apikey: sb.anonKey,
        authorization: `Bearer ${sb.anonKey}`,
        'content-type': 'application/json',
        prefer: 'return=minimal',
      },
      body: JSON.stringify({
        caller_domain: record.callerDomain ?? record.caller_domain ?? null,
        identity: record.identity ?? null,
        capability: record.capability,
        kid: record.kid ?? null,
        auth_method: record.authMethod ?? record.auth_method ?? 'signature',
        tier: record.tier ?? 1,
        delegated: record.delegated ?? false,
        decision: record.decision ?? 'allowed',
        executed: record.executed ?? true,
      }),
    });
    return res.ok;
  } catch {
    return false;
  }
}

/** Build the identity header for a request. */
export async function resolveIdentityHeader(identity: ReactIdentity, privateKeyJwk: AgentKeyJwk): Promise<string> {
  if (identity.mode === 'tier1') return identity.identityUrl;
  if (identity.did) return identity.did;
  const jwk = privateKeyJwk as { kty?: string; crv?: string; x?: string };
  return jwkToDidKey({ kty: jwk.kty, crv: jwk.crv, x: jwk.x } as AgentKeyJwk);
}

/** Create a React-agent handle. */
export async function createReactAgent(options: ReactAgentOptions): Promise<ReactAgent> {
  const manifest = options.manifest;
  const identityHeader = await resolveIdentityHeader(options.identity, options.privateKeyJwk);
  const keyId = await thumbprintOfJwk({
    kty: options.privateKeyJwk.kty,
    crv: options.privateKeyJwk.crv,
    x: options.privateKeyJwk.x,
  } as AgentKeyJwk);
  const privateKey = await importPrivateKeyFromJwk(options.privateKeyJwk);

  async function signAndCall(capability: string, args: Record<string, unknown>): Promise<CapabilityCallResult> {
    const url = joinUrl(options.providerBaseUrl, `/api/agent/${capability}`);
    const body = JSON.stringify(args);
    const target = new URL(url);
    const created = unixNowSeconds();
    const nonce = generateNonce();
    const canonical = buildCanonicalPayload({
      method: 'POST',
      urlPathAndQuery: `${target.pathname}${target.search}`,
      host: target.host.toLowerCase(),
      created,
      nonce,
      bodySha256: await sha256Hex(body),
      manifestSha256: '',
    });
    const sig = await signCanonical(privateKey, canonical);
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        host: target.host,
        'content-type': 'application/json',
        'x-agent-identity': identityHeader,
        'x-agent-signature': formatSignatureHeader({
          keyid: keyId,
          alg: 'ed25519',
          created: String(created),
          nonce,
          sig,
        }),
      },
      body,
    });
    const text = await res.text();
    let json: Record<string, unknown> | null = null;
    try {
      json = JSON.parse(text);
    } catch {
      /* non-json */
    }
    return {
      status: res.status,
      ok: res.ok,
      json,
      text,
      verifiedAgent: res.headers.get('x-verified-agent'),
      verifiedTier: res.headers.get('x-verified-tier'),
      capability,
    };
  }

  async function callCapability(capability: string, args: Record<string, unknown>, opts?: { store?: boolean }): Promise<CapabilityCallResult> {
    const result = await signAndCall(capability, args);
    const shouldStore = opts?.store ?? options.storeByDefault ?? !!(options.supabase || options.store);
    if (shouldStore && result.ok) {
      const record = {
        callerDomain: result.verifiedAgent ?? identityHeader,
        identity: identityHeader,
        capability,
        kid: keyId,
        authMethod: 'signature',
        tier: result.verifiedTier === 'tier2' || result.verifiedTier === 'tier2-delegated' ? 2 : 1,
        delegated: result.verifiedTier === 'tier2-delegated',
        decision: 'allowed',
        executed: true,
      };
      if (options.store) await options.store(record);
      else if (options.supabase) await storeToolCallSupa(record, options.supabase);
    }
    return result;
  }

  return {
    listCapabilities: () => listCapabilities(manifest),
    callCapability,
    storeToolCall: (record) => storeToolCallSupa(record, options.supabase!),
    dispose: () => {
      /* nothing to tear down */
    },
  };
}
