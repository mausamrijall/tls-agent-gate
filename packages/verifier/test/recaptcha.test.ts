import { test } from 'node:test';
import assert from 'node:assert/strict';
import { enforceCaptchaHeader, normalizeCaptchaHostname, verifyRecaptchaToken } from '../src/recaptcha.ts';

function mockFetch(json: Record<string, unknown>) {
  return async (): Promise<Response> =>
    new Response(JSON.stringify(json), { status: 200, headers: { 'content-type': 'application/json' } });
}

test('valid v2 token passes', async () => {
  const r = await verifyRecaptchaToken('TOKEN-OK', {
    secret: 'secret',
    fetchImpl: mockFetch({ success: true, hostname: 'provider.example' }),
  });
  assert.equal(r.ok, true);
  assert.equal(r.devMode, undefined);
  assert.equal((r.detail as Record<string, unknown>).hostname, 'provider.example');
});

test('invalid token fails', async () => {
  const r = await verifyRecaptchaToken('TOKEN-BAD', {
    secret: 'secret',
    fetchImpl: mockFetch({ success: false, 'error-codes': ['invalid-input-response'] }),
  });
  assert.equal(r.ok, false);
});

test('missing token fails when secret configured', async () => {
  const r = await verifyRecaptchaToken(undefined, { secret: 'secret', fetchImpl: mockFetch({}) });
  assert.equal(r.ok, false);
  assert.deepEqual((r.detail as Record<string, unknown>).error_codes, ['missing-input-response']);
});

test('dev mode (no secret) bypasses', async () => {
  assert.equal((await verifyRecaptchaToken(undefined, { secret: '' })).ok, true);
});

test('network failure treated as failure', async () => {
  const r = await verifyRecaptchaToken('TOKEN', {
    secret: 'secret',
    fetchImpl: async () => {
      throw new Error('boom');
    },
  });
  assert.equal(r.ok, false);
});

test('v3: low score is rejected by enforceCaptchaHeader', async () => {
  const decision = await enforceCaptchaHeader(
    { 'x-captcha-token': 't' },
    {
      secret: 's',
      minScore: 0.5,
      fetchImpl: mockFetch({ success: true, score: 0.2, action: 'agent_call', hostname: 'provider.example' }),
    },
  );
  assert.equal(decision.ok, false);
  assert.equal(decision.reason, 'low-score');
});

test('v3: action mismatch is rejected', async () => {
  const decision = await enforceCaptchaHeader(
    { 'x-captcha-token': 't' },
    {
      secret: 's',
      expectedAction: 'agent_call',
      fetchImpl: mockFetch({ success: true, score: 0.9, action: 'other', hostname: 'provider.example' }),
    },
  );
  assert.equal(decision.ok, false);
  assert.equal(decision.reason, 'action-mismatch');
});

test('v3: hostname mismatch is rejected', async () => {
  const decision = await enforceCaptchaHeader(
    { 'x-captcha-token': 't' },
    {
      secret: 's',
      expectedHostname: 'provider.example',
      fetchImpl: mockFetch({ success: true, score: 0.9, action: 'agent_call', hostname: 'evil.example' }),
    },
  );
  assert.equal(decision.ok, false);
  assert.equal(decision.reason, 'hostname-mismatch');
});

test('v3: good token passes all checks', async () => {
  const decision = await enforceCaptchaHeader(
    { 'X-Captcha-Token': 't' },
    {
      secret: 's',
      minScore: 0.5,
      expectedAction: 'agent_call',
      expectedHostname: 'provider.example:443',
      fetchImpl: mockFetch({ success: true, score: 0.9, action: 'agent_call', hostname: 'provider.example' }),
    },
  );
  assert.equal(decision.ok, true);
});

test('missing header → missing-token reason (secret configured)', async () => {
  const decision = await enforceCaptchaHeader({}, { secret: 's' });
  assert.equal(decision.ok, false);
  assert.equal(decision.reason, 'missing-token');
});

test('no secret → dev mode allow', async () => {
  const decision = await enforceCaptchaHeader({}, { secret: '' });
  assert.equal(decision.ok, true);
  assert.equal(decision.devMode, true);
});

test('normalizeCaptchaHostname strips ports and lowercases', () => {
  assert.equal(normalizeCaptchaHostname('Provider.Example:443'), 'provider.example');
  assert.equal(normalizeCaptchaHostname('example.com'), 'example.com');
});
