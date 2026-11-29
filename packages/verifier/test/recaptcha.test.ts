import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verifyRecaptchaToken } from '../src/recaptcha.ts';

function mockFetch(json: Record<string, unknown>) {
  return async (): Promise<Response> =>
    new Response(JSON.stringify(json), { status: 200, headers: { 'content-type': 'application/json' } });
}

test('valid reCAPTCHA token passes', async () => {
  const r = await verifyRecaptchaToken('TOKEN-OK', {
    secret: 'secret',
    fetchImpl: mockFetch({ success: true, hostname: 'provider.example' }),
  });
  assert.equal(r.ok, true);
  assert.equal(r.devMode, undefined);
  assert.equal((r.detail as Record<string, unknown>).hostname, 'provider.example');
});

test('invalid reCAPTCHA token fails', async () => {
  const r = await verifyRecaptchaToken('TOKEN-BAD', {
    secret: 'secret',
    fetchImpl: mockFetch({ success: false, 'error-codes': ['invalid-input-response'] }),
  });
  assert.equal(r.ok, false);
});

test('missing token fails when a secret is configured', async () => {
  const r = await verifyRecaptchaToken(undefined, { secret: 'secret', fetchImpl: mockFetch({}) });
  assert.equal(r.ok, false);
  assert.deepEqual((r.detail as Record<string, unknown>).error_codes, ['missing-input-response']);
});

test('dev mode (no secret) bypasses verification', async () => {
  const r = await verifyRecaptchaToken(undefined, { secret: '' });
  assert.equal(r.ok, true);
  assert.equal(r.devMode, true);
});

test('network failure is treated as verification failure', async () => {
  const r = await verifyRecaptchaToken('TOKEN', {
    secret: 'secret',
    fetchImpl: async () => {
      throw new Error('boom');
    },
  });
  assert.equal(r.ok, false);
  assert.deepEqual((r.detail as Record<string, unknown>).error_codes, ['network-error']);
});
