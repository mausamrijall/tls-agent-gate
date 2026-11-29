export declare const CAPABILITY_TOKEN_VERSION = "v1";
export interface CapabilityTokenClaims {
    /** Token id (unique). Enables replay detection storing `jti`. */
    jti?: string;
    /** Issuer (optional, e.g. the origin that minted the token). */
    iss?: string;
    /** Audience (optional). */
    aud?: string;
    /** Subject (optional, e.g. the requester domain). */
    sub?: string;
    /** Allowed capability/action names. Empty = no capabilities. */
    cap: string[];
    /** Allowed target origins (exact `scheme://host[:port]`). */
    origins?: string[];
    /** Allowed target path prefixes (e.g. `/api/agent/search`). */
    paths?: string[];
    /** Issued-at (Unix seconds). */
    iat: number;
    /** Expiration (Unix seconds). */
    exp: number;
    /** Not-before (Unix seconds, optional). */
    nbf?: number;
}
export interface IssueCapabilityTokenOptions {
    /** Shared secret (UTF-8) used for HMAC-SHA-256. */
    secret: string;
    /** Token lifetime in seconds (default 300). */
    ttlSeconds?: number;
    jti?: string;
    /** Current time as Unix seconds (defaults to now). */
    now?: number;
}
export interface VerifyCapabilityTokenOptions {
    secret: string;
    /** Current time as Unix seconds. */
    now?: number;
    /** Allowed clock skew in seconds (default 30). */
    skewSeconds?: number;
    /** If provided, the token MUST authorize this capability. */
    requireCapability?: string;
    /** If provided, the token MUST authorize this origin. */
    requireOrigin?: string;
    /** If provided, the token MUST authorize this path prefix. */
    requirePath?: string;
}
export type CapabilityTokenFailureReason = 'malformed' | 'bad-signature' | 'expired' | 'not-yet-valid' | 'scope-capability' | 'scope-origin' | 'scope-path';
export interface CapabilityTokenVerification {
    valid: boolean;
    reason?: CapabilityTokenFailureReason;
    claims?: CapabilityTokenClaims;
}
export declare function serializeCapabilityToken(claims: CapabilityTokenClaims, signatureB64Url: string): string;
/** Sign (mint) a scoped capability token. */
export declare function issueCapabilityToken(claims: Omit<CapabilityTokenClaims, 'iat' | 'exp'> & Partial<Pick<CapabilityTokenClaims, 'iat' | 'exp'>>, options: IssueCapabilityTokenOptions): Promise<string>;
/** Decode without verifying (for debugging/UI). Returns null when malformed. */
export declare function decodeCapabilityToken(token: string): CapabilityTokenClaims | null;
declare function scopeAllowsCapability(claims: CapabilityTokenClaims, capability: string): boolean;
declare function scopeAllowsOrigin(claims: CapabilityTokenClaims, origin: string): boolean;
declare function scopeAllowsPath(claims: CapabilityTokenClaims, path: string): boolean;
/** Verify a token and enforce the requested scope (least privilege). */
export declare function verifyCapabilityToken(token: string, options: VerifyCapabilityTokenOptions): Promise<CapabilityTokenVerification>;
export { scopeAllowsCapability, scopeAllowsOrigin, scopeAllowsPath };
//# sourceMappingURL=capabilityToken.d.ts.map