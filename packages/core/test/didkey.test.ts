import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  base58btcDecode,
  base58btcEncode,
  decodeDidKey,
  didKeyToJwk,
  isDidKey,
  jwkToDidKey,
} from '../src/didkey.ts';
import { generateKeyPair } from '../src/crypto.ts';

test('base58btc round-trip', () => {
  const bytes = new Uint8Array([0, 1, 2, 0xab, 0xcd, 0xef, 0xff]);
  assert.deepEqual(base58btcDecode(base58btcEncode(bytes)), bytes);
});

test('base58btc known vector: 0x00 0x00 0x00 -> "111"', () => {
  assert.equal(base58btcEncode(new Uint8Array([0, 0, 0])), '111');
  assert.deepEqual(base58btcDecode('111'), new Uint8Array([0, 0, 0]));
});

test('isDidKey recognizes the did:key prefix', () => {
  assert.equal(isDidKey('did:key:z6Mk...'), true);
  assert.equal(isDidKey('https://example.com'), false);
});

test('did:key ↔ JWK round-trip using a real generated key', async () => {
  const pair = await generateKeyPair('Ed25519');
  const did = await jwkToDidKey(pair.publicKeyJwk);
  assert.ok(did.startsWith('did:key:z'));

  const decoded = decodeDidKey(did);
  assert.deepEqual(
    Array.from(decoded.multicodecBytes.slice(0, 2)),
    [0xed, 0x01],
  );
  assert.equal(decoded.multicodecBytes.length, 34);
  assert.equal(decoded.publicKeyJwk.crv, 'Ed25519');
  assert.equal(decoded.publicKeyJwk.x, pair.publicKeyJwk.x);

  const jwk = didKeyToJwk(did);
  assert.equal(jwk.x, pair.publicKeyJwk.x);
});

test('did:key rejects non-Ed25519 multicodec', () => {
  // Wrong prefix (e.g. 0x01 0x00) → must throw.
  const bad = 'did:key:z' + base58btcEncode(Uint8Array.of(0x01, 0x00, ...new Array(32).fill(0)));
  assert.throws(() => decodeDidKey(bad), /multicodec/);
});

test('did:key rejects invalid base58', () => {
  assert.throws(() => decodeDidKey('did:key:z0OIl'), /Invalid base58btc/);
});
