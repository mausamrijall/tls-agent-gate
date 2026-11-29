import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  decodeDelegationToken,
  issueDelegationToken,
  verifyDelegationToken,
} from '../src/delegation.ts';

const SECRET = 'provider-consent-secret';
const NOW = 1_700_000_000;
const AGENT = 'did:key:z6MkXqNVq9ZsN8S4aFqkQnR2mBg7zQnV9NwQyZ8fGqJtA';

test('issue + verify a delegation token', async () => {
  const { token, nonce, exp } = await issueDelegationToken(
    {
      challenge_id: 'ch_123',
      agent_id: AGENT,
      capability: 'checkout',
      payload_sha256: 'ab'.repeat(32),
    },
    { secret: SECRET, now: NOW },
  );
  assert.equal(exp, NOW + 180);
  assert.equal(nonce.length, 32);

  const claims = decodeDelegationToken(token);
  assert.equal(claims?.agent_id, AGENT);
  assert.equal(claims?.capability, 'checkout');
  assert.equal(claims?.challenge_id, 'ch_123');

  const check = await verifyDelegationToken(token, {
    secret: SECRET,
    now: NOW + 60,
    requireAgentId: AGENT,
    requireCapability: 'checkout',
    requirePayloadSha256: 'ab'.repeat(32),
  });
  assert.equal(check.valid, true);
});

test('expired delegation token is rejected', async () => {
  const { token } = await issueDelegationToken(
    { challenge_id: 'c', agent_id: AGENT, capability: 'checkout', payload_sha256: 'aa' },
    { secret: SECRET, now: NOW },
  );
  const check = await verifyDelegationToken(token, { secret: SECRET, now: NOW + 200 });
  assert.equal(check.valid, false);
  assert.equal(check.reason, 'expired');
});

test('bad signature is rejected', async () => {
  const { token } = await issueDelegationToken(
    { challenge_id: 'c', agent_id: AGENT, capability: 'checkout', payload_sha256: 'aa' },
    { secret: SECRET, now: NOW },
  );
  const tampered = token.slice(0, -2) + (token.endsWith('AA') ? 'BB' : 'AA');
  const check = await verifyDelegationToken(tampered, { secret: SECRET, now: NOW });
  assert.equal(check.valid, false);
  assert.equal(check.reason, 'bad-signature');
});

test('agent/capability/payload bindings are enforced', async () => {
  const { token } = await issueDelegationToken(
    { challenge_id: 'c', agent_id: AGENT, capability: 'checkout', payload_sha256: 'aa' },
    { secret: SECRET, now: NOW },
  );
  assert.equal((await verifyDelegationToken(token, { secret: SECRET, now: NOW, requireAgentId: 'did:key:zother' })).reason, 'agent-mismatch');
  assert.equal((await verifyDelegationToken(token, { secret: SECRET, now: NOW, requireCapability: 'order' })).reason, 'capability-mismatch');
  assert.equal((await verifyDelegationToken(token, { secret: SECRET, now: NOW, requirePayloadSha256: 'bb' })).reason, 'payload-mismatch');
});

test('single-use nonce is part of the token', async () => {
  const a = await issueDelegationToken({ challenge_id: 'c', agent_id: AGENT, capability: 'checkout', payload_sha256: 'aa' }, { secret: SECRET, now: NOW });
  const b = await issueDelegationToken({ challenge_id: 'c', agent_id: AGENT, capability: 'checkout', payload_sha256: 'aa' }, { secret: SECRET, now: NOW });
  assert.notEqual(a.nonce, b.nonce);
});
