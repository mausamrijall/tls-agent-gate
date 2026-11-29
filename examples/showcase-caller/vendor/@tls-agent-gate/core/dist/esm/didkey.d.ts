import type { AgentKeyJwk } from './types.ts';
export declare const DID_KEY_PREFIX = "did:key:";
/** multicodec varint for Ed25519 public key (0xed, 0x01). */
export declare const ED25519_MULTICODEC: Uint8Array<ArrayBuffer>;
export declare const ED25519_PUBLIC_KEY_LENGTH = 32;
/** Decode base58btc (the alphabet used by did:key) into bytes. */
export declare function base58btcDecode(input: string): Uint8Array;
/** Encode bytes as base58btc. */
export declare function base58btcEncode(bytes: Uint8Array): string;
export declare function isDidKey(identity: string): boolean;
export interface DidKeyDecoded {
    /** Full did:key identifier (normalized). */
    did: string;
    /** Raw multicodec payload (prefix + key bytes). */
    multicodecBytes: Uint8Array;
    /** Raw 32-byte Ed25519 public key. */
    publicKeyBytes: Uint8Array;
    /** Public key as a JWK. */
    publicKeyJwk: AgentKeyJwk;
    /** RFC 7638 thumbprint (base64url) of the public key. */
    thumbprint: string;
}
/** Decode a `did:key:z...` identifier into its embedded Ed25519 public key. */
export declare function decodeDidKey(did: string): DidKeyDecoded;
/** Convert a `did:key` identifier directly to an Ed25519 JWK. */
export declare function didKeyToJwk(did: string): AgentKeyJwk;
/** Convert an Ed25519 JWK into its `did:key:z...` identifier. */
export declare function jwkToDidKey(publicKeyJwk: AgentKeyJwk): Promise<string>;
//# sourceMappingURL=didkey.d.ts.map