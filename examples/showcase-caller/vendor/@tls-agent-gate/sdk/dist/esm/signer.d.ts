/**
 * Identity signer abstraction.
 *
 * The SDK never touches private keys directly — an `AgentRequestSigner` is
 * injected (either the browser `AgentRuntime` or a core-based signer). It
 * returns the `X-Agent-Identity` / `X-Agent-Manifest` /
 * `X-Agent-Signature` headers for an outbound request.
 */
import { type KeyAlgorithm } from '@tls-agent-gate/core';
export interface OutboundRequest {
    url: string;
    method: string;
    body?: string | Uint8Array | null;
}
export interface AgentRequestSigner {
    readonly identityUrl: string;
    readonly keyId: string;
    readonly algorithm: string;
    /** Manifest SHA-256 the signer will advertise (optional). */
    readonly manifestSha256?: string;
    /** Return headers to attach to the outbound request. */
    sign(req: OutboundRequest): Promise<Record<string, string>>;
}
export interface CoreSignerOptions {
    identityUrl: string;
    manifestUrl: string;
    privateKeyJwk: JsonWebKey;
    algorithm?: KeyAlgorithm;
    /** Exact manifest bytes served at manifestUrl (used for the SHA-256). */
    manifestText?: string;
    /** Explicit manifest SHA-256 (overrides manifestText). */
    manifestSha256?: string;
}
/** Build a signer directly from core WebCrypto primitives (Node/browser). */
export declare function createCoreSigner(opts: CoreSignerOptions): Promise<AgentRequestSigner>;
//# sourceMappingURL=signer.d.ts.map