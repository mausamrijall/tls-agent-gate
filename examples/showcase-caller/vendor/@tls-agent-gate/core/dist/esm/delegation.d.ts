export declare const DELEGATION_VERSION = "v1";
export declare const DEFAULT_DELEGATION_TTL_SECONDS = 180;
export interface DelegationTokenClaims {
    /** Challenge id that produced this delegation. */
    challenge_id: string;
    /** Single-use nonce. */
    nonce: string;
    /** Agent identity that is authorized. */
    agent_id: string;
    /** Capability name being delegated. */
    capability: string;
    /** Lowercase hex SHA-256 of the exact request body. */
    payload_sha256: string;
    /** Expiration (Unix seconds). */
    exp: number;
    /** Issued-at (Unix seconds). */
    iat: number;
}
export interface IssueDelegationTokenOptions {
    secret: string;
    ttlSeconds?: number;
    now?: number;
}
export interface VerifyDelegationTokenOptions {
    secret: string;
    now?: number;
    /** When set, must equal token.agent_id. */
    requireAgentId?: string;
    /** When set, must equal token.capability. */
    requireCapability?: string;
    /** When set, must equal token.payload_sha256. */
    requirePayloadSha256?: string;
}
export type DelegationFailureReason = 'malformed' | 'bad-signature' | 'expired' | 'agent-mismatch' | 'capability-mismatch' | 'payload-mismatch';
export interface DelegationVerification {
    valid: boolean;
    reason?: DelegationFailureReason;
    claims?: DelegationTokenClaims;
}
export declare function serializeDelegationToken(claims: DelegationTokenClaims, signatureB64Url: string): string;
/** Mint a payload-bound delegation token (single-use nonce included). */
export declare function issueDelegationToken(claims: Omit<DelegationTokenClaims, 'nonce' | 'iat' | 'exp'> & Partial<Pick<DelegationTokenClaims, 'nonce' | 'iat' | 'exp'>>, options: IssueDelegationTokenOptions): Promise<{
    token: string;
    nonce: string;
    exp: number;
}>;
/** Decode without verifying (UI/debug). */
export declare function decodeDelegationToken(token: string): DelegationTokenClaims | null;
/** Verify a delegation token and enforce binding (agent/capability/payload). */
export declare function verifyDelegationToken(token: string, options: VerifyDelegationTokenOptions): Promise<DelegationVerification>;
//# sourceMappingURL=delegation.d.ts.map