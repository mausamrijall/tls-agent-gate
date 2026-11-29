/**
 * Shared types for the verifier package.
 */
import type { AgentKeyJwk } from '@tls-agent-gate/core';
/** Normalized request shape consumed by `verifyAgentRequest`. */
export interface VerifierRequest {
    /** HTTP method (case-insensitive). */
    method: string;
    /**
     * Absolute or root-relative URL. When relative, the `host` header is
     * used to complete it for canonical payload construction.
     */
    url: string;
    /** Lowercase header names. Values may be strings or arrays. */
    headers: Record<string, string | string[] | undefined>;
    /**
     * Raw request body bytes. Must be provided whenever the request carries
     * a body (the caller signs its SHA-256). Omit/undefined when empty.
     */
    body?: Uint8Array | ArrayBuffer | string | null;
}
export interface VerifiedManifest {
    url: string;
    sha256?: string;
    caps?: string[];
}
export interface VerificationResult {
    /** True when the request passed all checks. */
    verified: boolean;
    /** Canonical hostname of the caller (from its identity URL). */
    domain: string;
    /** Absolute URL of the caller's identity document. */
    identityUrl: string;
    /** Key id of the verified signing key. */
    keyId: string;
    /** Signature algorithm ('Ed25519' | 'ES256'). */
    algorithm: string;
    /** ISO-8601 timestamp of verification. */
    verifiedAt: string;
    /** Parsed manifest header (when present). */
    manifest: VerifiedManifest | null;
    /** Caller-declared policy (from its identity document). */
    callerPolicy: {
        allowLocalAgents?: boolean;
        allowedDevKeyThumbprints?: string[];
        requireSignedRequests?: boolean;
    } | null;
    /** True when the caller used a localhost/private-network identity that was explicitly allowlisted. */
    usedLocalAllowlist: boolean;
    /** How this request was authenticated. */
    authMethod?: 'signature' | 'capability-token' | 'unsigned';
    /** Identity tier: 1 = domain-anchored (https), 2 = domainless did:key. */
    tier?: 1 | 2;
    /** True when a Tier 2 request was authorized by a human-consent delegation. */
    delegated?: boolean;
    /** The did:key identity (Tier 2 only). */
    didKey?: string;
}
/** Store used to reject replayed nonces (single-use). */
export interface NonceStore {
    /**
     * Atomically record a nonce. Returns `false` when the nonce is already
     * known (replay) — verification must then fail.
     * `expiresAtMs` is the absolute expiry timestamp.
     */
    checkAndSet(nonce: string, expiresAtMs: number): Promise<boolean>;
    /** Optional best-effort eviction of expired entries. */
    cleanup?(): Promise<void>;
}
/** Fetch cache for identity documents / manifests. */
export interface FetchCache {
    get(url: string): Promise<string | null>;
    set(url: string, body: string, ttlMs: number): Promise<void>;
}
/** Result of fetching a remote document. */
export interface FetchedDocument {
    ok: boolean;
    status: number;
    contentType: string;
    body: string;
}
export type FetchImpl = (url: string, init?: {
    signal?: AbortSignal;
}) => Promise<Response>;
export interface VerifyOptions {
    /** Clock to use for skew checks (defaults to `Date.now`). */
    now?: number;
    /** Allowed clock skew in seconds (default 60). Set to Infinity to disable. */
    skewSeconds?: number;
    /**
     * Require the request to be signed. When `false`, unsigned requests with a
     * valid identity header are still verified (signature optional). Default true.
     */
    requireSignedRequests?: boolean;
    /**
     * Allow callers that identify via localhost / private-network origins.
     * Default false. When true, private origins are only accepted when the
     * verified signing key's thumbprint is in `allowedDevKeyThumbprints`.
     */
    allowLocalAgents?: boolean;
    /** Dev key thumbprints (RFC 7638 base64url) permitted for private origins. */
    allowedDevKeyThumbprints?: string[];
    /** Require the identity document `subject` to share the identity URL's origin. */
    requireSubjectMatch?: boolean;
    /** Enforce identity document `expiresAt` when present. */
    checkIdentityExpiry?: boolean;
    /** Manifest hash policy: 'off' (ignore), 'if-present' (default), 'required'. */
    checkManifest?: 'off' | 'if-present' | 'required';
    /** Verify advertised manifest capability ids exist in the fetched manifest (only when manifest is fetched). */
    checkManifestCaps?: boolean;
    /**
     * Accept pre-shared capability tokens (`X-Agent-Token`) as authentication
     * when the signature header is absent — a fallback/alongside mode for
     * environments without WAF/edge signature verification.
     */
    allowCapabilityTokens?: boolean;
    /** Shared secret for HMAC-SHA-256 capability tokens. */
    capabilityTokenSecret?: string;
    /** Store used to enforce single-use `jti` token replay protection. */
    capabilityTokenStore?: NonceStore;
    /** When set, token-based requests MUST authorize this capability. */
    requiredCapability?: string;
    /** Clock skew tolerance for token expiration (seconds, default 30). */
    capabilityTokenSkewSeconds?: number;
    /**
     * Tier 2 (did:key) protected capabilities that require human consent via a
     * delegation token (e.g. "checkout"). Read-only capabilities are allowed
     * immediately for Tier 2 agents.
     */
    tier2ProtectedCapabilities?: string[];
    /** Provider secret used to verify X-Agent-Delegation tokens. */
    delegationSecret?: string;
    /** Store for single-use delegation nonces (defaults to nonceStore). */
    delegationNonceStore?: NonceStore;
    /** Base URL used to build merchant-hosted consent_url links. */
    consentBaseUrl?: string;
    /**
     * Issue a consent challenge when a Tier 2 action requires human approval.
     * Defaults to a built-in issuer producing { challenge_id, consent_url,
     * expires_in: 180 }.
     */
    consentChallengeIssuer?: (info: {
        capability: string;
        agentId: string;
        payloadSha256: string;
    }) => {
        challenge_id: string;
        consent_url: string;
        expires_in: number;
    };
    /** Optional per-public-key request limit (e.g. { perMinute: 30 }). */
    tier2RateLimit?: {
        perMinute: number;
    };
    /** Nonce store for anti-replay. Defaults to a MemoryNonceStore. */
    nonceStore?: NonceStore;
    /** Fetch cache for identity/manifest documents. Defaults to MemoryFetchCache. */
    cache?: FetchCache;
    /** Override the global fetch (for tests / edge adapters). */
    fetchImpl?: FetchImpl;
    /** Timeout for identity/manifest fetches (default 5000 ms). */
    fetchTimeoutMs?: number;
    /** Maximum identity/manifest response size (default 65536 bytes). */
    fetchMaxBytes?: number;
    /** TTL for cached identity docs (default 60s). */
    identityCacheTtlMs?: number;
    /** TTL for cached manifests (default 30s). */
    manifestCacheTtlMs?: number;
}
/** Verification failure codes (stable, machine-readable). */
export declare const VerificationErrorCode: {
    readonly MissingIdentityHeader: "ERR_MISSING_IDENTITY_HEADER";
    readonly NotHttps: "ERR_NOT_HTTPS";
    readonly LocalhostBlocked: "ERR_LOCALHOST_BLOCKED";
    readonly MissingSignature: "ERR_MISSING_SIGNATURE";
    readonly MalformedSignature: "ERR_MALFORMED_SIGNATURE";
    readonly Expired: "ERR_EXPIRED";
    readonly FutureTimestamp: "ERR_FUTURE_TIMESTAMP";
    readonly ReplayedNonce: "ERR_REPLAYED_NONCE";
    readonly IdentityFetch: "ERR_IDENTITY_FETCH";
    readonly InvalidIdentity: "ERR_INVALID_IDENTITY";
    readonly IdentityExpired: "ERR_IDENTITY_EXPIRED";
    readonly SubjectMismatch: "ERR_SUBJECT_MISMATCH";
    readonly KeyNotFound: "ERR_KEY_NOT_FOUND";
    readonly InvalidSignature: "ERR_SIGNATURE_INVALID";
    readonly KeyNotAllowlisted: "ERR_KEY_NOT_ALLOWLISTED";
    readonly ManifestRequired: "ERR_MANIFEST_REQUIRED";
    readonly ManifestFetch: "ERR_MANIFEST_FETCH";
    readonly ManifestHashMismatch: "ERR_MANIFEST_HASH_MISMATCH";
    readonly ManifestCapUnknown: "ERR_MANIFEST_CAP_UNKNOWN";
    readonly BodyUnavailable: "ERR_BODY_UNAVAILABLE";
    readonly BadRequest: "ERR_BAD_REQUEST";
    readonly TokenInvalid: "ERR_TOKEN_INVALID";
    readonly TokenExpired: "ERR_TOKEN_EXPIRED";
    readonly TokenScopeDenied: "ERR_TOKEN_SCOPE_DENIED";
    readonly TokenReplayed: "ERR_TOKEN_REPLAYED";
    readonly ConsentRequired: "CONSENT_REQUIRED";
    readonly DelegationInvalid: "ERR_DELEGATION_INVALID";
    readonly DelegationExpired: "ERR_DELEGATION_EXPIRED";
    readonly DelegationReplayed: "ERR_DELEGATION_REPLAYED";
    readonly RateLimited: "ERR_RATE_LIMITED";
};
export type VerificationErrorCodeType = (typeof VerificationErrorCode)[keyof typeof VerificationErrorCode];
/** Error thrown by `verifyAgentRequest` on failure. */
export declare class VerificationError extends Error {
    readonly code: VerificationErrorCodeType;
    readonly statusCode: number;
    readonly details?: Record<string, string | number | boolean>;
    constructor(code: VerificationErrorCodeType, message: string, statusCode?: number, details?: Record<string, string | number | boolean>);
}
export declare function isVerificationError(err: unknown): err is VerificationError;
/** Helper to read a header from a normalized record. */
export declare function getHeader(headers: VerifierRequest['headers'], name: string): string | undefined;
/** Extract canonical request data used by signature verification. */
export interface RequestEssentials {
    method: string;
    host: string;
    pathAndQuery: string;
}
export declare function extractRequestEssentials(req: VerifierRequest): RequestEssentials;
/** Identity document shape consumed by the verifier. */
export interface FetchedIdentity {
    identityUrl: string;
    domain: string;
    doc: {
        subject?: string;
        expiresAt?: string;
        keys: {
            primary: {
                alg: string;
                kid: string;
                publicKeyJwk: AgentKeyJwk;
            };
            secondary?: {
                alg: string;
                kid: string;
                publicKeyJwk: AgentKeyJwk;
            };
        };
        policy?: {
            allowLocalAgents?: boolean;
            allowedDevKeyThumbprints?: string[];
            requireSignedRequests?: boolean;
        };
    };
}
//# sourceMappingURL=types.d.ts.map