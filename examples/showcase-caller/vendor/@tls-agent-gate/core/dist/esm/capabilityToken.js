/**
 * Pre-Shared Capability Tokens.
 *
 * A lightweight, HMAC-SHA-256-signed token that grants **scoped** access to
 * declared agent capabilities. It is a fallback/auth-alongside mode for
 * environments that do not run a WAF / edge signature-verification layer.
 *
 * Least privilege is enforced by the scope checks:
 *   - a token for one capability can NEVER authorize unrelated capabilities
 *     (`cap` is the only capability allowlist), and
 *   - a token's origin/path scope cannot authorize arbitrary origins or paths.
 *
 * Token format: `v1.<base64url(json claims)>.<base64url(hmac-sha256)>`
 */
import { base64UrlToBytes, bytesToBase64Url, randomHexNonce, utf8Encode } from "./encoding.js";
export const CAPABILITY_TOKEN_VERSION = 'v1';
function constantTimeEqualB64Url(a, b) {
    if (a.length !== b.length)
        return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
}
async function hmacSign(secret, data) {
    const key = await crypto.subtle.importKey('raw', utf8Encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const sig = await crypto.subtle.sign('HMAC', key, utf8Encode(data));
    return bytesToBase64Url(new Uint8Array(sig));
}
export function serializeCapabilityToken(claims, signatureB64Url) {
    return `${CAPABILITY_TOKEN_VERSION}.${bytesToBase64Url(utf8Encode(JSON.stringify(claims)))}.${signatureB64Url}`;
}
/** Sign (mint) a scoped capability token. */
export async function issueCapabilityToken(claims, options) {
    const now = options.now ?? Math.floor(Date.now() / 1000);
    const ttlSeconds = options.ttlSeconds ?? 300;
    const iat = claims.iat ?? now;
    const exp = claims.exp ?? iat + ttlSeconds;
    const full = {
        ...claims,
        jti: claims.jti ?? options.jti ?? randomHexNonce(16),
        iat,
        exp,
    };
    const payloadB64 = bytesToBase64Url(utf8Encode(JSON.stringify(full)));
    const input = `${CAPABILITY_TOKEN_VERSION}.${payloadB64}`;
    const sig = await hmacSign(options.secret, input);
    return serializeCapabilityToken(full, sig);
}
/** Decode without verifying (for debugging/UI). Returns null when malformed. */
export function decodeCapabilityToken(token) {
    const parts = token.split('.');
    if (parts.length !== 3 || parts[0] !== CAPABILITY_TOKEN_VERSION)
        return null;
    try {
        const json = new TextDecoder().decode(base64UrlToBytes(parts[1]));
        const claims = JSON.parse(json);
        if (!Array.isArray(claims.cap))
            return null;
        return claims;
    }
    catch {
        return null;
    }
}
function scopeAllowsCapability(claims, capability) {
    return claims.cap.includes(capability);
}
function scopeAllowsOrigin(claims, origin) {
    if (!claims.origins || claims.origins.length === 0)
        return true;
    const target = origin.toLowerCase();
    return claims.origins.some((o) => o.toLowerCase() === target);
}
function scopeAllowsPath(claims, path) {
    if (!claims.paths || claims.paths.length === 0)
        return true;
    return claims.paths.some((p) => path === p || path.startsWith(p.endsWith('/') ? p : `${p}/`));
}
/** Verify a token and enforce the requested scope (least privilege). */
export async function verifyCapabilityToken(token, options) {
    const parts = token.split('.');
    if (parts.length !== 3 || parts[0] !== CAPABILITY_TOKEN_VERSION) {
        return { valid: false, reason: 'malformed' };
    }
    const payloadB64 = parts[1];
    const sigB64 = parts[2];
    const expected = await hmacSign(options.secret, `${CAPABILITY_TOKEN_VERSION}.${payloadB64}`);
    if (!constantTimeEqualB64Url(expected, sigB64)) {
        return { valid: false, reason: 'bad-signature' };
    }
    const claims = decodeCapabilityToken(token);
    if (!claims)
        return { valid: false, reason: 'malformed' };
    const now = options.now ?? Math.floor(Date.now() / 1000);
    const skew = options.skewSeconds ?? 30;
    if (now > claims.exp + skew)
        return { valid: false, reason: 'expired', claims };
    if (claims.nbf !== undefined && now + skew < claims.nbf) {
        return { valid: false, reason: 'not-yet-valid', claims };
    }
    if (options.requireCapability !== undefined && !scopeAllowsCapability(claims, options.requireCapability)) {
        return { valid: false, reason: 'scope-capability', claims };
    }
    if (options.requireOrigin !== undefined && !scopeAllowsOrigin(claims, options.requireOrigin)) {
        return { valid: false, reason: 'scope-origin', claims };
    }
    if (options.requirePath !== undefined && !scopeAllowsPath(claims, options.requirePath)) {
        return { valid: false, reason: 'scope-path', claims };
    }
    return { valid: true, claims };
}
export { scopeAllowsCapability, scopeAllowsOrigin, scopeAllowsPath };
//# sourceMappingURL=capabilityToken.js.map