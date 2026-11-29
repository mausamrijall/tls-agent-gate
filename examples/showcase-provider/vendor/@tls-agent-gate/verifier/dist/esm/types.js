/** Verification failure codes (stable, machine-readable). */
export const VerificationErrorCode = {
    MissingIdentityHeader: 'ERR_MISSING_IDENTITY_HEADER',
    NotHttps: 'ERR_NOT_HTTPS',
    LocalhostBlocked: 'ERR_LOCALHOST_BLOCKED',
    MissingSignature: 'ERR_MISSING_SIGNATURE',
    MalformedSignature: 'ERR_MALFORMED_SIGNATURE',
    Expired: 'ERR_EXPIRED',
    FutureTimestamp: 'ERR_FUTURE_TIMESTAMP',
    ReplayedNonce: 'ERR_REPLAYED_NONCE',
    IdentityFetch: 'ERR_IDENTITY_FETCH',
    InvalidIdentity: 'ERR_INVALID_IDENTITY',
    IdentityExpired: 'ERR_IDENTITY_EXPIRED',
    SubjectMismatch: 'ERR_SUBJECT_MISMATCH',
    KeyNotFound: 'ERR_KEY_NOT_FOUND',
    InvalidSignature: 'ERR_SIGNATURE_INVALID',
    KeyNotAllowlisted: 'ERR_KEY_NOT_ALLOWLISTED',
    ManifestRequired: 'ERR_MANIFEST_REQUIRED',
    ManifestFetch: 'ERR_MANIFEST_FETCH',
    ManifestHashMismatch: 'ERR_MANIFEST_HASH_MISMATCH',
    ManifestCapUnknown: 'ERR_MANIFEST_CAP_UNKNOWN',
    BodyUnavailable: 'ERR_BODY_UNAVAILABLE',
    BadRequest: 'ERR_BAD_REQUEST',
    TokenInvalid: 'ERR_TOKEN_INVALID',
    TokenExpired: 'ERR_TOKEN_EXPIRED',
    TokenScopeDenied: 'ERR_TOKEN_SCOPE_DENIED',
    TokenReplayed: 'ERR_TOKEN_REPLAYED',
    ConsentRequired: 'CONSENT_REQUIRED',
    DelegationInvalid: 'ERR_DELEGATION_INVALID',
    DelegationExpired: 'ERR_DELEGATION_EXPIRED',
    DelegationReplayed: 'ERR_DELEGATION_REPLAYED',
    RateLimited: 'ERR_RATE_LIMITED',
};
/** Error thrown by `verifyAgentRequest` on failure. */
export class VerificationError extends Error {
    code;
    statusCode;
    details;
    constructor(code, message, statusCode = 403, details) {
        super(message);
        this.name = 'VerificationError';
        this.code = code;
        this.statusCode = statusCode;
        this.details = details;
    }
}
export function isVerificationError(err) {
    return err instanceof VerificationError;
}
/** Helper to read a header from a normalized record. */
export function getHeader(headers, name) {
    const value = headers[name.toLowerCase()];
    if (value === undefined)
        return undefined;
    if (Array.isArray(value)) {
        const first = value[0];
        return first === undefined ? undefined : first;
    }
    return value;
}
export function extractRequestEssentials(req) {
    const method = req.method.toUpperCase();
    const hostHeader = getHeader(req.headers, 'host');
    let host = '';
    let pathAndQuery = '';
    try {
        const parsed = new URL(req.url, hostHeader ? `https://${hostHeader}` : 'https://invalid.local');
        host = parsed.host.toLowerCase();
        pathAndQuery = `${parsed.pathname}${parsed.search}`;
    }
    catch {
        // Fall back to the host header and manual path extraction.
        host = (hostHeader ?? '').toLowerCase().trim();
        const afterScheme = req.url.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
        const slashIdx = afterScheme.indexOf('/');
        pathAndQuery = slashIdx === -1 ? '/' : afterScheme.slice(slashIdx);
    }
    return { method, host, pathAndQuery: pathAndQuery || '/' };
}
//# sourceMappingURL=types.js.map