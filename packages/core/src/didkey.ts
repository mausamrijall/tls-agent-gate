/**
 * Tier 2 — Domainless Personal Agents via `did:key:...`.
 *
 * A `did:key` identifier is self-certifying: the public key is embedded in
 * the identifier itself (multicodec-prefixed, base58btc-encoded). For
 * Ed25519 the multicodec prefix is `0xed 0x01` followed by the raw 32-byte
 * public key. No `.well-known` fetch or TLS anchor is needed to verify a
 * request signed by this key — possession of the private key is the proof.
 */
import { bytesToBase64Url, base64UrlToBytes } from './encoding.ts';
import type { AgentKeyJwk } from './types.ts';

export const DID_KEY_PREFIX = 'did:key:';
/** multicodec varint for Ed25519 public key (0xed, 0x01). */
export const ED25519_MULTICODEC = Uint8Array.of(0xed, 0x01);
export const ED25519_PUBLIC_KEY_LENGTH = 32;

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_LOOKUP = new Map<string, number>();
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_LOOKUP.set(BASE58_ALPHABET[i]!, i);
}

/** Decode base58btc (the alphabet used by did:key) into bytes. */
export function base58btcDecode(input: string): Uint8Array {
  if (!input) return new Uint8Array(0);
  const out: number[] = [];
  for (const ch of input) {
    const digit = BASE58_LOOKUP.get(ch);
    if (digit === undefined) throw new Error(`Invalid base58btc character: ${ch}`);
    let carry = digit;
    for (let j = 0; j < out.length; j++) {
      const x = out[j]! * 58 + carry;
      out[j] = x & 0xff;
      carry = x >> 8;
    }
    while (carry > 0) {
      out.push(carry & 0xff);
      carry >>= 8;
    }
  }
  // Leading '1' characters encode leading zero bytes.
  for (let i = 0; i < input.length && input[i] === '1'; i++) out.push(0);
  return new Uint8Array(out.reverse());
}

/** Encode bytes as base58btc. */
export function base58btcEncode(bytes: Uint8Array): string {
  if (bytes.length === 0) return '';
  const digits: number[] = [];
  for (const byte of bytes) {
    let carry = byte;
    for (let j = 0; j < digits.length; j++) {
      const x = digits[j]! * 256 + carry;
      digits[j] = x % 58;
      carry = Math.floor(x / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }
  let out = '';
  for (const d of digits) out = BASE58_ALPHABET[d]! + out;
  for (let i = 0; i < bytes.length && bytes[i] === 0; i++) out = '1' + out;
  return out;
}

export function isDidKey(identity: string): boolean {
  return typeof identity === 'string' && identity.startsWith(DID_KEY_PREFIX);
}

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
export function decodeDidKey(did: string): DidKeyDecoded {
  if (!isDidKey(did)) {
    throw new Error('Not a did:key identifier');
  }
  // The `z` is the multibase prefix for base58btc.
  let encoded = did.slice(DID_KEY_PREFIX.length);
  if (encoded.startsWith('z')) encoded = encoded.slice(1);
  let multicodecBytes: Uint8Array;
  try {
    multicodecBytes = base58btcDecode(encoded);
  } catch {
    throw new Error('Invalid base58btc in did:key');
  }
  if (
    multicodecBytes.length !== ED25519_MULTICODEC.length + ED25519_PUBLIC_KEY_LENGTH ||
    multicodecBytes[0] !== ED25519_MULTICODEC[0] ||
    multicodecBytes[1] !== ED25519_MULTICODEC[1]
  ) {
    throw new Error('did:key is not an Ed25519 key (expected multicodec 0xed 0x01 + 32 bytes)');
  }
  const publicKeyBytes = multicodecBytes.slice(ED25519_MULTICODEC.length);
  const publicKeyJwk: AgentKeyJwk = {
    kty: 'OKP',
    crv: 'Ed25519',
    x: bytesToBase64Url(publicKeyBytes),
  };
  return {
    did,
    multicodecBytes,
    publicKeyBytes,
    publicKeyJwk,
    thumbprint: '',
  };
}

/** Convert a `did:key` identifier directly to an Ed25519 JWK. */
export function didKeyToJwk(did: string): AgentKeyJwk {
  return decodeDidKey(did).publicKeyJwk;
}

/** Convert an Ed25519 JWK into its `did:key:z...` identifier. */
export async function jwkToDidKey(publicKeyJwk: AgentKeyJwk): Promise<string> {
  const raw = base64UrlToBytes(publicKeyJwk.x ?? '');
  if (raw.length !== ED25519_PUBLIC_KEY_LENGTH) {
    throw new Error('JWK is not a 32-byte Ed25519 public key');
  }
  const multicodec = new Uint8Array(ED25519_MULTICODEC.length + raw.length);
  multicodec.set(ED25519_MULTICODEC, 0);
  multicodec.set(raw, ED25519_MULTICODEC.length);
  // multibase base58btc prefix is 'z'.
  return DID_KEY_PREFIX + 'z' + base58btcEncode(multicodec);
}
