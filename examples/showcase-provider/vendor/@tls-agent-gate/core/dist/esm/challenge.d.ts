/**
 * Short-lived challenge-response for non-WAF origins.
 *
 * A server issues a random challenge; the requester proves cryptographic
 * possession of its agent key by signing a canonical payload that binds the
 * challenge, issue time, method, path, and host. Challenges are short-lived
 * (default 45s) and single-use (nonce reserve/consume) so responses cannot be
 * replayed.
 */
import { signCanonical } from './crypto.ts';
export declare const CHALLENGE_VERSION = "agent-tls-gate-challenge-v1";
export declare const DEFAULT_CHALLENGE_TTL_MS = 45000;
export interface ChallengeProof {
    challenge: string;
    /** Epoch milliseconds at issue time. */
    issuedAt: number;
    /** Epoch milliseconds when the challenge expires. */
    expiresAt: number;
}
/**
 * Nonce store for challenges. `reserve` records an issued challenge;
 * `consume` marks it used exactly once.
 */
export interface ChallengeNonceStore {
    reserve(nonce: string, expiresAtMs: number): Promise<boolean>;
    consume(nonce: string, expiresAtMs: number): Promise<boolean>;
}
/** In-memory challenge store (single-instance deployments). */
export declare class MemoryChallengeNonceStore implements ChallengeNonceStore {
    private entries;
    private evict;
    reserve(nonce: string, expiresAtMs: number): Promise<boolean>;
    consume(nonce: string, expiresAtMs: number): Promise<boolean>;
    get size(): number;
}
export interface IssueChallengeOptions {
    nonceStore: ChallengeNonceStore;
    ttlMs?: number;
    nowMs?: number;
}
/** Issue a fresh, single-use challenge. */
export declare function issueChallenge(options: IssueChallengeOptions): Promise<ChallengeProof>;
export interface ChallengeCanonicalParts {
    challenge: string;
    /** Issue time in epoch milliseconds. */
    issuedAt: number;
    method: string;
    urlPathAndQuery: string;
    host: string;
}
/** The exact payload a requester signs to prove possession. */
export declare function buildChallengeCanonical(parts: ChallengeCanonicalParts): string;
export interface VerifyChallengeResponseOptions {
    proof: ChallengeProof;
    method: string;
    url: string;
    /** Signature over buildChallengeCanonical(...) using the agent private key. */
    signatureB64Url: string;
    publicKeyJwk: JsonWebKey;
    nonceStore: ChallengeNonceStore;
    /** Max age for responses (default the challenge TTL). */
    ttlMs?: number;
    nowMs?: number;
}
export type ChallengeVerificationReason = 'expired' | 'unknown-or-replayed' | 'bad-signature' | 'malformed-url';
export interface ChallengeVerification {
    valid: boolean;
    reason?: ChallengeVerificationReason;
}
/** Verify a challenge response: freshness, single-use, and signature. */
export declare function verifyChallengeResponse(options: VerifyChallengeResponseOptions): Promise<ChallengeVerification>;
export { signCanonical };
//# sourceMappingURL=challenge.d.ts.map