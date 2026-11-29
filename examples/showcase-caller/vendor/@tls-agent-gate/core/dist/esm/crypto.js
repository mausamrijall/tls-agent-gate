/**
 * Web Crypto (crypto.subtle) wrappers for Ed25519 (primary) and ECDSA
 * P-256 / ES256 (fallback) agent keys.
 *
 * Everything is built on standard Web APIs, so this module runs unchanged
 * in browsers, edge workers, and modern Node (Node >= 20 exposes WebCrypto
 * globally).
 *
 * Key identifiers (`kid`) default to the RFC 7638 JWK thumbprint
 * (base64url SHA-256 over the lexicographically-sorted required members).
 */
import { bytesToBase64Url, base64UrlToBytes, randomBytes, utf8Encode } from "./encoding.js";
import { sha256 } from "./sha256.js";
const SUBTLE = globalThis.crypto.subtle;
function algorithmForJwk(jwk) {
    if (jwk.kty === 'OKP' && jwk.crv === 'Ed25519') {
        return { name: 'Ed25519' };
    }
    if (jwk.kty === 'EC' && jwk.crv === 'P-256') {
        // `hash` is only needed for sign/verify params, not for key import.
        return { name: 'ECDSA', namedCurve: 'P-256' };
    }
    throw new TypeError(`Unsupported JWK (kty=${jwk.kty}, crv=${jwk.crv})`);
}
function signParamsForKey(key) {
    return key.algorithm.name === 'Ed25519'
        ? { name: 'Ed25519' }
        : { name: 'ECDSA', hash: 'SHA-256' };
}
/**
 * RFC 7638 JWK thumbprint (base64url). For Ed25519 the required members are
 * `crv`, `kty`, `x`; for P-256 also `y`.
 */
export async function thumbprintOfJwk(jwk) {
    const members = [];
    if (typeof jwk.crv === 'string')
        members.push(['crv', jwk.crv]);
    if (typeof jwk.kty === 'string')
        members.push(['kty', jwk.kty]);
    if (typeof jwk.x === 'string')
        members.push(['x', jwk.x]);
    if (typeof jwk.y === 'string')
        members.push(['y', jwk.y]);
    members.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    const canonical = `{${members.map(([k, v]) => `${JSON.stringify(k)}:${JSON.stringify(v)}`).join(',')}}`;
    const digest = await sha256(canonical);
    return bytesToBase64Url(digest);
}
/** Export a CryptoKey's public part as SPKI (DER) base64url. */
export async function exportSpkiB64Url(publicKey) {
    const der = await SUBTLE.exportKey('spki', publicKey);
    return bytesToBase64Url(new Uint8Array(der));
}
/** Generate a fresh agent key pair (Web Crypto). */
export async function generateKeyPair(alg = 'Ed25519') {
    if (alg === 'Ed25519') {
        const pair = await SUBTLE.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
        const publicKeyJwk = (await SUBTLE.exportKey('jwk', pair.publicKey));
        const privateKeyJwk = (await SUBTLE.exportKey('jwk', pair.privateKey));
        const thumbprint = await thumbprintOfJwk(publicKeyJwk);
        return {
            alg,
            kid: thumbprint,
            publicKeyJwk,
            privateKeyJwk,
            publicKeySpkiB64Url: await exportSpkiB64Url(pair.publicKey),
            thumbprint,
        };
    }
    const pair = await SUBTLE.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const publicKeyJwk = (await SUBTLE.exportKey('jwk', pair.publicKey));
    const privateKeyJwk = (await SUBTLE.exportKey('jwk', pair.privateKey));
    publicKeyJwk.alg = 'ES256';
    privateKeyJwk.alg = 'ES256';
    const thumbprint = await thumbprintOfJwk(publicKeyJwk);
    return {
        alg,
        kid: thumbprint,
        publicKeyJwk,
        privateKeyJwk,
        publicKeySpkiB64Url: await exportSpkiB64Url(pair.publicKey),
        thumbprint,
    };
}
/**
 * Import a public key from its JWK representation.
 * Set `extractable` when you need to re-export (e.g. SPKI).
 */
export async function importPublicKeyFromJwk(jwk, extractable = false) {
    const copy = { ...jwk, key_ops: ['verify'], use: 'sig' };
    return SUBTLE.importKey('jwk', copy, algorithmForJwk(jwk), extractable, ['verify']);
}
/** Import a private key from its JWK representation. */
export async function importPrivateKeyFromJwk(jwk) {
    const copy = { ...jwk, key_ops: ['sign'], use: 'sig' };
    return SUBTLE.importKey('jwk', copy, algorithmForJwk(jwk), false, ['sign']);
}
/** Import a public key from raw (32-byte Ed25519 / uncompressed P-256) bytes. */
export async function importPublicKeyFromRaw(alg, raw) {
    const algo = alg === 'Ed25519' ? { name: 'Ed25519' } : { name: 'ECDSA', namedCurve: 'P-256' };
    return SUBTLE.importKey('raw', raw, algo, false, ['verify']);
}
/** Export a public key to its base64url SPKI DER form. */
export async function exportPublicKeyToSpkiB64Url(publicKey) {
    return exportSpkiB64Url(publicKey);
}
/**
 * Sign a canonical string (UTF-8) and return the base64url signature.
 * `key` must be a private CryptoKey (Ed25519 or P-256).
 */
export async function signCanonical(privateKey, canonical) {
    const sig = await SUBTLE.sign(signParamsForKey(privateKey), privateKey, utf8Encode(canonical));
    return bytesToBase64Url(new Uint8Array(sig));
}
/**
 * Verify a base64url signature over a canonical string.
 * `key` must be a public CryptoKey (Ed25519 or P-256).
 */
export async function verifyCanonical(publicKey, canonical, signatureB64Url) {
    let sig;
    try {
        sig = base64UrlToBytes(signatureB64Url);
    }
    catch {
        return false;
    }
    return SUBTLE.verify(signParamsForKey(publicKey), publicKey, sig, utf8Encode(canonical));
}
/** Generate a fresh random nonce (hex, 16 bytes). */
export function generateNonce() {
    return Array.from(randomBytes(16), (b) => b.toString(16).padStart(2, '0')).join('');
}
/** Current time as Unix seconds. */
export function unixNowSeconds() {
    return Math.floor(Date.now() / 1000);
}
//# sourceMappingURL=crypto.js.map