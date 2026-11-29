/**
 * Strict server-side adoption (Node only).
 *
 * In production, the caller's private key must NEVER appear in browser JS or
 * LLM prompts. This module lets a CMS/server/tool-call endpoint own the key:
 *
 *   - `createServerAgentClient` loads the caller's Ed25519 key from server
 *     secrets and builds an `AgentRequestSigner`.
 *   - `executeCapability` is the single bridging function an LLM/tool layer
 *     can call with just `capability + payload` — it signs and dispatches.
 *
 * The LLM/tool layer stays completely ignorant of keys and signatures.
 */
import { createCoreSigner, type AgentRequestSigner } from './signer.ts';

export interface ServerAgentClientOptions {
  /** Caller's identity document URL (https://<domain>/.well-known/agent-identity.json). */
  identityUrl: string;
  /** Caller's manifest URL. */
  manifestUrl: string;
  /** Caller's Ed25519 private key (JWK) — load from env/secrets, never bundle. */
  privateKeyJwk: JsonWebKey;
  /** Exact bytes served at manifestUrl (used for the manifest SHA-256). */
  manifestText?: string;
  /** Explicit manifest SHA-256 (overrides manifestText). */
  manifestSha256?: string;
}

export interface ExecuteCapabilityOptions {
  /** Capability id (used by the verifier for Tier 2 consent/scope checks). */
  capability?: string;
  method?: string;
  /** Absolute target URL on the provider (e.g. https://site-b.example/api/agent/quote). */
  url: string;
  /** Payload object; JSON-serialized and included in the canonical body hash. */
  payload?: unknown;
  /** Human-consent delegation token (Tier 2 action retries). */
  delegationToken?: string;
  /** Extra headers (merged before the agent headers). */
  headers?: Record<string, string>;
}

export interface ServerAgentClient {
  signer: AgentRequestSigner;
  /** Sign and dispatch a capability call. Returns the raw Response. */
  executeCapability(opts: ExecuteCapabilityOptions): Promise<Response>;
}

/** Build a server-side agent client (keys stay server-side). */
export async function createServerAgentClient(options: ServerAgentClientOptions): Promise<ServerAgentClient> {
  const signer = await createCoreSigner({
    identityUrl: options.identityUrl,
    manifestUrl: options.manifestUrl,
    privateKeyJwk: options.privateKeyJwk,
    manifestText: options.manifestText,
    manifestSha256: options.manifestSha256,
  });

  async function executeCapability(opts: ExecuteCapabilityOptions): Promise<Response> {
    const method = opts.method ?? 'POST';
    const body = opts.payload !== undefined ? JSON.stringify(opts.payload) : undefined;

    const headers: Record<string, string> = { ...(opts.headers ?? {}) };
    if (body !== undefined && !headers['content-type']) headers['content-type'] = 'application/json';

    const signed = await signer.sign({ url: opts.url, method, body });
    Object.assign(headers, signed);
    if (opts.delegationToken) headers['X-Agent-Delegation'] = opts.delegationToken;

    return fetch(opts.url, { method, headers, body });
  }

  return { signer, executeCapability };
}

export { createCoreSigner, type AgentRequestSigner };
