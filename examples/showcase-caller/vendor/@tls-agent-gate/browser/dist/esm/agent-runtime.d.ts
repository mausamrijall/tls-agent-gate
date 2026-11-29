/**
 * AgentRuntime — browser-side runtime for calling peer agents.
 *
 * The runtime:
 *   - loads the caller's private signing key (WebCrypto)
 *   - signs outbound requests with the canonical tls-agent-gate payload
 *   - attaches X-Agent-Identity / X-Agent-Manifest / X-Agent-Signature
 *   - funnels peer fetching through the sandboxed WebWorker
 *   - enforces a user-consent gate before cross-origin calls
 *   - reflects verification results into a Trust Inspector
 */
import { parseManifestHeader, type AgentManifest, type KeyAlgorithm } from '@tls-agent-gate/core';
import { type ConsentGate } from './consent.ts';
import { TrustInspector } from './trust-inspector.ts';
export interface AgentRuntimeConfig {
    /** Absolute URL of this agent's identity document. */
    identityUrl: string;
    /** Absolute URL of this agent's manifest. */
    manifestUrl: string;
    /** This agent's manifest (validated at startup). */
    manifest: AgentManifest;
    /** Private signing key (JWK). Never publish this. */
    privateKeyJwk: JsonWebKey;
    algorithm?: KeyAlgorithm;
    /** Consent gate; defaults to a fail-closed DenyConsentGate. */
    consentGate?: ConsentGate;
    /** Trust inspector (optional). */
    inspector?: TrustInspector;
    /** Require consent before cross-origin calls (default true). */
    requireConsent?: boolean;
    /** URL of the worker module; defaults to ./worker.js next to the runtime. */
    workerUrl?: string;
    /** Force inline fetch instead of the WebWorker (testing / non-browser). */
    useWorker?: boolean;
    fetchTimeoutMs?: number;
    maxResponseBytes?: number;
    /** Override the fetch implementation (tests). */
    dispatchFetch?: typeof fetch | null;
    /**
     * Exact text served at `manifestUrl`. Used to compute the manifest
     * SHA-256 that is signed. When omitted the runtime tries to fetch the
     * manifest bytes itself; if that fails it falls back to serializing the
     * `manifest` object (which must match the deployed bytes).
     */
    manifestText?: string;
}
export interface CallAgentOptions {
    method?: string;
    body?: string | Uint8Array | null;
    /** Capability ids being invoked (shown in the consent dialog). */
    caps?: string[];
    description?: string;
    /** Override the default consent requirement for this call. */
    requireConsent?: boolean;
}
export interface AgentResult {
    ok: boolean;
    status: number;
    headers: Record<string, string>;
    text: string;
    sanitizedText: string;
    error?: string;
    /** True when the call was blocked by the consent gate. */
    declined: boolean;
    /** Set when the target echoed a verified caller identity. */
    verifiedByTarget: {
        domain: string;
    } | null;
    /** Manifest the target echoed back (if any). */
    manifestFromTarget: ReturnType<typeof parseManifestHeader> | null;
}
export declare class AgentRuntime {
    private config;
    private consentGate;
    readonly inspector: TrustInspector;
    private privateKey;
    private keyId;
    private manifestSha256;
    private worker;
    private seq;
    private pending;
    private constructor();
    static create(config: AgentRuntimeConfig): Promise<AgentRuntime>;
    get agentKeyId(): string;
    /** This agent's identity URL (used for X-Agent-Identity). */
    get identityUrl(): string;
    /** Manifest SHA-256 advertised by this agent (hex). */
    get manifestSha256Hex(): string;
    /**
     * Sign an outbound request and return the X-Agent-* headers to attach.
     * Exposed so the bounded-agent SDK (or any caller) can use this runtime as
     * an `AgentRequestSigner`.
     */
    signOutboundRequest(url: string, method: string, body?: string | Uint8Array | null): Promise<Record<string, string>>;
    private buildSignedHeaders;
    private isSameOrigin;
    callAgent(target: {
        baseUrl: string;
        path: string;
    }, opts?: CallAgentOptions): Promise<AgentResult>;
    private runInSandbox;
    private getWorker;
    dispose(): void;
}
//# sourceMappingURL=agent-runtime.d.ts.map