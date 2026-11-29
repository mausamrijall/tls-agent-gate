/**
 * Human-Consent Delegation Tokens (Tier 2).
 *
 * When a Tier 2 (did:key) agent wants to execute a capability that requires
 * human consent (e.g. checkout/order/book), the provider issues a short-lived,
 * single-use **Delegation Token**. It is HMAC-SHA-256-signed with the
 * provider's secret and bound to:
 *
 *   - challenge_id (the consent flow that produced it)
 *   - a single-use nonce
 *   - agent_id (the did:key identifier)
 *   - capability (e.g. "checkout")
 *   - payload_sha256 (exact request-body hash → params cannot mutate after approval)
 *   - exp (expiration timestamp, default 180s)
 */
import { base64UrlToBytes, bytesToBase64Url, randomHexNonce, utf8Encode } from "./encoding.js";
export const DELEGATION_VERSION = 'v1';
export const DEFAULT_DELEGATION_TTL_SECONDS = 180;
function constantTimeEqual(a, b) {
    if (a.length !== b.length)
        return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++)
        diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
}
async function hmacSign(secret, data) {
    const key = await crypto.subtle.importKey('raw', utf8Encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const sig = await crypto.subtle.sign('HMAC', key, utf8Encode(data));
    return bytesToBase64Url(new Uint8Array(sig));
}
export function serializeDelegationToken(claims, signatureB64Url) {
    return `${DELEGATION_VERSION}.${bytesToBase64Url(utf8Encode(JSON.stringify(claims)))}.${signatureB64Url}`;
}
/** Mint a payload-bound delegation token (single-use nonce included). */
export async function issueDelegationToken(claims, options) {
    const now = options.now ?? Math.floor(Date.now() / 1000);
    const ttlSeconds = options.ttlSeconds ?? DEFAULT_DELEGATION_TTL_SECONDS;
    const nonce = claims.nonce ?? randomHexNonce(16);
    const iat = claims.iat ?? now;
    const exp = claims.exp ?? iat + ttlSeconds;
    const full = { ...claims, nonce, iat, exp };
    const payloadB64 = bytesToBase64Url(utf8Encode(JSON.stringify(full)));
    const sig = await hmacSign(options.secret, `${DELEGATION_VERSION}.${payloadB64}`);
    return { token: serializeDelegationToken(full, sig), nonce, exp };
}
/** Decode without verifying (UI/debug). */
export function decodeDelegationToken(token) {
    const parts = token.split('.');
    if (parts.length !== 3 || parts[0] !== DELEGATION_VERSION)
        return null;
    try {
        const claims = JSON.parse(new TextDecoder().decode(base64UrlToBytes(parts[1])));
        if (!claims.challenge_id || !claims.nonce || !claims.agent_id || !claims.capability || !claims.payload_sha256)
            return null;
        return claims;
    }
    catch {
        return null;
    }
}
/** Verify a delegation token and enforce binding (agent/capability/payload). */
export async function verifyDelegationToken(token, options) {
    const parts = token.split('.');
    if (parts.length !== 3 || parts[0] !== DELEGATION_VERSION) {
        return { valid: false, reason: 'malformed' };
    }
    const expected = await hmacSign(options.secret, `${DELEGATION_VERSION}.${parts[1]}`);
    if (!constantTimeEqual(expected, parts[2])) {
        return { valid: false, reason: 'bad-signature' };
    }
    const claims = decodeDelegationToken(token);
    if (!claims)
        return { valid: false, reason: 'malformed' };
    const now = options.now ?? Math.floor(Date.now() / 1000);
    if (now > claims.exp)
        return { valid: false, reason: 'expired', claims };
    if (options.requireAgentId !== undefined && claims.agent_id !== options.requireAgentId) {
        return { valid: false, reason: 'agent-mismatch', claims };
    }
    if (options.requireCapability !== undefined && claims.capability !== options.requireCapability) {
        return { valid: false, reason: 'capability-mismatch', claims };
    }
    if (options.requirePayloadSha256 !== undefined && claims.payload_sha256 !== options.requirePayloadSha256) {
        return { valid: false, reason: 'payload-mismatch', claims };
    }
    return { valid: true, claims };
}
//# sourceMappingURL=delegation.js.map