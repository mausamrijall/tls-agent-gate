/**
 * Encoding helpers (base64url, hex, UTF-8) with no dependencies beyond
 * standard Web APIs so this module runs unchanged in browsers, edge
 * workers, and modern Node.
 *
 * `btoa`/`atob` are global in browsers and Node >= 16, and `TextEncoder`/
 * `TextDecoder` are global in both.
 */
declare const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/** Encode bytes as unpadded base64url (RFC 4648 §5). */
export declare function bytesToBase64Url(bytes: Uint8Array): string;
/** Decode unpadded base64url into bytes. Accepts padded input too. */
export declare function base64UrlToBytes(input: string): Uint8Array;
/** Encode bytes as lowercase hex. */
export declare function bytesToHex(bytes: Uint8Array): string;
/** Decode a hex string into bytes. */
export declare function hexToBytes(hex: string): Uint8Array;
/** UTF-8 encode. */
export declare function utf8Encode(value: string): Uint8Array<ArrayBuffer>;
/** UTF-8 decode. Decodes replacement characters for invalid sequences. */
export declare function utf8Decode(bytes: Uint8Array): string;
/** Generate `n` cryptographically random bytes. */
export declare function randomBytes(n: number): Uint8Array;
/** Generate a hex nonce of `nBytes` (default 16). */
export declare function randomHexNonce(nBytes?: number): string;
export { BASE64_ALPHABET };
//# sourceMappingURL=encoding.d.ts.map