import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildCanonicalPayload,
  formatSignatureHeader,
  generateKeyPair,
  generateNonce,
  importPrivateKeyFromJwk,
  issueDelegationToken,
  jwkToDidKey,
  sha256Hex,
  signCanonical,
  unixNowSeconds,
} from '@tls-agent-gate/core';
import { MemoryNonceStore } from '../src/nonce.ts';
import { VerificationErrorCode } from '../src/types.ts';
import { verifyAgentRequest } from '../src/verify.ts';

const SECRET = 'delegation-secret';

async function makeTier2Agent() {
  const pair = await generateKeyPair('Ed25519');
  const did = await jwkToDidKey(pair.publicKeyJwk);
  return { pair, did };
}

async function buildTier2Request(opts: {
  pair: Awaited<ReturnType<typeof makeTier2Agent>>['pair'];
  did: string;
  path?: string;
  method?: string;
  body?: string;
  nonce?: string;
  created?: number;
  delegationToken?: string;
}) {
  const { pair, did } = opts;
  const url = `https://provider.example${opts.path ?? '/api/agent/search'}`;
  const target = new URL(url);
  const method = opts.method ?? 'GET';
  const body = opts.body ?? '';
  const bodySha256 = body ? await sha256Hex(body) : '';
  const created = opts.created ?? unixNowSeconds();
  const nonce = opts.nonce ?? generateNonce();
  const canonical = buildCanonicalPayload({
    method,
    urlPathAndQuery: `${target.pathname}${target.search}`,
    host: target.host.toLowerCase(),
    created,
    nonce,
    bodySha256,
    manifestSha256: '',
  });
  const priv = await importPrivateKeyFromJwk(pair.privateKeyJwk);
  const sig = await signCanonical(priv, canonical);
  const headers: Record<string, string> = {
    host: 'provider.example',
    'x-agent-identity': did,
    'x-agent-signature': formatSignatureHeader({ keyid: pair.kid, alg: 'ed25519', created: String(created), nonce, sig }),
  };
  if (opts.delegationToken) headers['x-agent-delegation'] = opts.delegationToken;
  return { method, url, headers, body };
}

function baseOptions() {
  return {
    now: Date.now(),
    tier2ProtectedCapabilities: ['checkout'],
    delegationSecret: SECRET,
    consentBaseUrl: 'https://provider.example',
    delegationNonceStore: new MemoryNonceStore(),
    nonceStore: new MemoryNonceStore(),
  };
}

test('Tier 2 read-only capability is allowed immediately (signature verify)', async () => {
  const { pair, did } = await makeTier2Agent();
  const req = await buildTier2Request({ pair, did, path: '/api/agent/search?q=x' });
  const result = await verifyAgentRequest(req, baseOptions());
  assert.equal(result.verified, true);
  assert.equal(result.tier, 2);
  assert.equal(result.delegated, false);
  assert.equal(result.didKey, did);
  assert.equal(result.authMethod, 'signature');
});

test('Tier 2 protected capability returns 403 CONSENT_REQUIRED with challenge + consent_url', async () => {
  const { pair, did } = await makeTier2Agent();
  const body = JSON.stringify({ item: 'widget', amount: 19 });
  const req = await buildTier2Request({ pair, did, path: '/api/agent/checkout', method: 'POST', body });
  let captured;
  try {
    await verifyAgentRequest(req, baseOptions());
  } catch (err) {
    captured = err as { code: string; statusCode: number; details?: Record<string, unknown> };
  }
  assert.ok(captured);
  assert.equal(captured.code, VerificationErrorCode.ConsentRequired);
  assert.equal(captured.statusCode, 403);
  assert.ok(captured.details);
  assert.equal(captured.details['code'], 'CONSENT_REQUIRED');
  assert.ok(typeof captured.details['challenge_id'] === 'string');
  assert.ok(String(captured.details['consent_url']).includes('/consent.html'));
  assert.equal(captured.details['expires_in'], 180);
});

test('Tier 2 protected capability succeeds with a valid delegation token (tier2-delegated)', async () => {
  const { pair, did } = await makeTier2Agent();
  const body = JSON.stringify({ item: 'widget', amount: 19 });
  const payloadSha256 = await sha256Hex(body);
  const { token } = await issueDelegationToken(
    { challenge_id: 'ch_1', agent_id: did, capability: 'checkout', payload_sha256: payloadSha256 },
    { secret: SECRET },
  );
  const req = await buildTier2Request({ pair, did, path: '/api/agent/checkout', method: 'POST', body, delegationToken: token });
  const result = await verifyAgentRequest(req, baseOptions());
  assert.equal(result.verified, true);
  assert.equal(result.tier, 2);
  assert.equal(result.delegated, true);
  assert.equal(result.didKey, did);
});

test('payload tampering after approval invalidates the delegation', async () => {
  const { pair, did } = await makeTier2Agent();
  const approvedBody = JSON.stringify({ item: 'widget', amount: 19 });
  const payloadSha256 = await sha256Hex(approvedBody);
  const { token } = await issueDelegationToken(
    { challenge_id: 'ch_2', agent_id: did, capability: 'checkout', payload_sha256: payloadSha256 },
    { secret: SECRET },
  );
  // Attacker mutates the amount before retry.
  const tamperedBody = JSON.stringify({ item: 'widget', amount: 9999 });
  const req = await buildTier2Request({ pair, did, path: '/api/agent/checkout', method: 'POST', body: tamperedBody, delegationToken: token });
  let captured;
  try {
    await verifyAgentRequest(req, baseOptions());
  } catch (err) {
    captured = err as { code: string; statusCode: number };
  }
  assert.ok(captured);
  assert.equal(captured.code, VerificationErrorCode.DelegationInvalid);
});

test('replaying the same delegation token is rejected', async () => {
  const { pair, did } = await makeTier2Agent();
  const body = JSON.stringify({ item: 'widget', amount: 19 });
  const payloadSha256 = await sha256Hex(body);
  const { token } = await issueDelegationToken(
    { challenge_id: 'ch_3', agent_id: did, capability: 'checkout', payload_sha256: payloadSha256 },
    { secret: SECRET },
  );
  const opts = baseOptions();
  const first = await verifyAgentRequest(await buildTier2Request({ pair, did, path: '/api/agent/checkout', method: 'POST', body, delegationToken: token }), opts);
  assert.equal(first.delegated, true);
  let second;
  try {
    await verifyAgentRequest(await buildTier2Request({ pair, did, path: '/api/agent/checkout', method: 'POST', body, delegationToken: token }), opts);
  } catch (err) {
    second = err as { code: string; statusCode: number };
  }
  assert.ok(second);
  assert.equal(second.code, VerificationErrorCode.DelegationReplayed);
});

test('expired delegation token is rejected', async () => {
  const { pair, did } = await makeTier2Agent();
  const body = JSON.stringify({ item: 'widget', amount: 19 });
  const payloadSha256 = await sha256Hex(body);
  const { token } = await issueDelegationToken(
    { challenge_id: 'ch_4', agent_id: did, capability: 'checkout', payload_sha256: payloadSha256 },
    { secret: SECRET, now: Math.floor(Date.now() / 1000) - 400 },
  );
  let captured;
  try {
    await verifyAgentRequest(await buildTier2Request({ pair, did, path: '/api/agent/checkout', method: 'POST', body, delegationToken: token }), baseOptions());
  } catch (err) {
    captured = err as { code: string };
  }
  assert.ok(captured);
  assert.equal(captured.code, VerificationErrorCode.DelegationExpired);
});

test('Tier 2 per-key rate limit is enforced for read-only calls', async () => {
  const { pair, did } = await makeTier2Agent();
  const opts = baseOptions();
  opts.tier2RateLimit = { perMinute: 2 };
  await verifyAgentRequest(await buildTier2Request({ pair, did, path: '/api/agent/search?q=1' }), opts);
  await verifyAgentRequest(await buildTier2Request({ pair, did, path: '/api/agent/search?q=2' }), opts);
  let third;
  try {
    await verifyAgentRequest(await buildTier2Request({ pair, did, path: '/api/agent/search?q=3' }), opts);
  } catch (err) {
    third = err as { code: string; statusCode: number };
  }
  assert.ok(third);
  assert.equal(third.code, VerificationErrorCode.RateLimited);
  assert.equal(third.statusCode, 429);
});

test('Tier 2 bad signature is rejected', async () => {
  const { pair, did } = await makeTier2Agent();
  const other = await generateKeyPair('Ed25519');
  const req = await buildTier2Request({ pair: other, did, path: '/api/agent/search' });
  let captured;
  try {
    await verifyAgentRequest(req, baseOptions());
  } catch (err) {
    captured = err as { code: string };
  }
  assert.ok(captured);
  assert.equal(captured.code, VerificationErrorCode.InvalidSignature);
});
