import type { AgentKeyJwk, AgentKeyPair, KeyAlgorithm } from './types.ts';
/**
 * RFC 7638 JWK thumbprint (base64url). For Ed25519 the required members are
 * `crv`, `kty`, `x`; for P-256 also `y`.
 */
export declare function thumbprintOfJwk(jwk: AgentKeyJwk): Promise<string>;
/** Export a CryptoKey's public part as SPKI (DER) base64url. */
export declare function exportSpkiB64Url(publicKey: CryptoKey): Promise<string>;
/** Generate a fresh agent key pair (Web Crypto). */
export declare function generateKeyPair(alg?: KeyAlgorithm): Promise<AgentKeyPair>;
/**
 * Import a public key from its JWK representation.
 * Set `extractable` when you need to re-export (e.g. SPKI).
 */
export declare function importPublicKeyFromJwk(jwk: AgentKeyJwk, extractable?: boolean): Promise<CryptoKey>;
/** Import a private key from its JWK representation. */
export declare function importPrivateKeyFromJwk(jwk: AgentKeyJwk): Promise<CryptoKey>;
/** Import a public key from raw (32-byte Ed25519 / uncompressed P-256) bytes. */
export declare function importPublicKeyFromRaw(alg: KeyAlgorithm, raw: Uint8Array): Promise<CryptoKey>;
/** Export a public key to its base64url SPKI DER form. */
export declare function exportPublicKeyToSpkiB64Url(publicKey: CryptoKey): Promise<string>;
/**
 * Sign a canonical string (UTF-8) and return the base64url signature.
 * `key` must be a private CryptoKey (Ed25519 or P-256).
 */
export declare function signCanonical(privateKey: CryptoKey, canonical: string): Promise<string>;
/**
 * Verify a base64url signature over a canonical string.
 * `key` must be a public CryptoKey (Ed25519 or P-256).
 */
export declare function verifyCanonical(publicKey: CryptoKey, canonical: string, signatureB64Url: string): Promise<boolean>;
/** Generate a fresh random nonce (hex, 16 bytes). */
export declare function generateNonce(): string;
/** Current time as Unix seconds. */
export declare function unixNowSeconds(): number;
//# sourceMappingURL=crypto.d.ts.map