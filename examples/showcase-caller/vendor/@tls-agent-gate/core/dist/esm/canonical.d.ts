export declare const CANONICAL_VERSION = "agent-tls-gate-signature-v1";
export interface CanonicalParts {
    /** HTTP method (case-insensitive; normalized to uppercase). */
    method: string;
    /** Path and query, e.g. `/api/search?q=x`. No fragment. */
    urlPathAndQuery: string;
    /** Host header value (normalized to lowercase). */
    host: string;
    /** Unix seconds as a string or number. */
    created: string | number;
    /** One-time nonce. */
    nonce: string;
    /** Lowercase hex SHA-256 of the request body; '' when empty. */
    bodySha256: string;
    /** Lowercase hex SHA-256 of the agent manifest; '' when absent. */
    manifestSha256: string;
}
/** Build the exact canonical string to sign/verify. */
export declare function buildCanonicalPayload(parts: CanonicalParts): string;
/** Length of the canonical payload for diagnostic/logging purposes. */
export declare function canonicalPayloadLength(parts: CanonicalParts): number;
//# sourceMappingURL=canonical.d.ts.map