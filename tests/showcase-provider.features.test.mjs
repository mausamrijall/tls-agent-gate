/**
 * Feature tests for the Vercel showcase provider (from the repo root).
 *
 * Covers the dual-tier flow + public discovery + server-hosted consent with
 * reCAPTCHA verification:
 *   - public manifest availability (.well-known + root), capability flags
 *   - unauthenticated capability rejection
 *   - Tier 1 signed read allowance
 *   - Tier 2 (did:key) read allowance
 *   - Tier 2 checkout → 403 CONSENT_REQUIRED (challenge + /consent URL)
 *   - server-side reCAPTCHA verification pass/fail
 *   - delegation payload-hash binding (tampered amount rejected)
 *   - status polling reflects approval
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  buildCanonicalPayload,
  formatSignatureHeader,
  generateNonce,
  importPrivateKeyFromJwk,
  jwkToDidKey,
  sha256Hex,
  signCanonical,
  thumbprintOfJwk,
  unixNowSeconds,
} from '@tls-agent-gate/core';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const PROV = join(ROOT, 'examples', 'showcase-provider');
const CALLER = join(ROOT, 'examples', 'showcase-caller');
const PROVIDER_ORIGIN = 'https://tls-agent-gate-provider.vercel.app';
const CALLER_URL = 'https://tls-agent-gate-caller.vercel.app/.well-known/agent-identity.json';

const load = async (rel) => import(pathToFileURL(join(PROV, rel)).href);
const capHandler = () => load('api/agent/[cap].mjs').then((m) => m.default);
const consentVerify = () => load('api/consent/verify.mjs').then((m) => m.default);
const consentStatus = () => load('api/consent/status.mjs').then((m) => m.default);

let callerKey;
let callerKid;
let callerDid;
let callerIdent;

test.before(async () => {
  callerKey = JSON.parse(await readFile(join(CALLER, 'public', 'dev-key.json'), 'utf8'));
  callerKid = await thumbprintOfJwk({ kty: callerKey.kty, crv: callerKey.crv, x: callerKey.x });
  callerDid = await jwkToDidKey({ kty: callerKey.kty, crv: callerKey.crv, x: callerKey.x });
  callerIdent = JSON.parse(await readFile(join(CALLER, 'public', '.well-known', 'agent-identity.json'), 'utf8'));
});

async function installIdentityFetch() {
  const realFetch = globalThis.fetch.bind(globalThis);
  globalThis.fetch = async (u, init) => {
    const str = String(u);
    if (str === CALLER_URL) {
      return new Response(JSON.stringify(callerIdent), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (str.includes('google.com/recaptcha/api/siteverify')) {
      const form = typeof init?.body === 'string' ? init.body : '';
      const token = new URLSearchParams(form).get('response') ?? '';
      const base = { success: true, action: 'agent_call', hostname: 'tls-agent-gate-provider.vercel.app' };
      const payload = token === 'LOW' ? { ...base, score: 0.2 } : { ...base, score: 0.9 };
      return new Response(JSON.stringify(payload), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    return realFetch(u, init);
  };
}

async function buildSigned(mode, cap, bodyObj, extraHeaders = {}) {
  const url = `${PROVIDER_ORIGIN}/api/agent/${cap}`;
  const body = JSON.stringify(bodyObj);
  const target = new URL(url);
  const created = unixNowSeconds();
  const nonce = generateNonce();
  const canonical = buildCanonicalPayload({
    method: 'POST',
    urlPathAndQuery: `${target.pathname}${target.search}`,
    host: target.host.toLowerCase(),
    created,
    nonce,
    bodySha256: await sha256Hex(body),
    manifestSha256: '',
  });
  const priv = await importPrivateKeyFromJwk(callerKey);
  const sig = await signCanonical(priv, canonical);
  const headers = {
    host: 'tls-agent-gate-provider.vercel.app',
    'x-agent-identity': mode === 'tier1' ? CALLER_URL : callerDid,
    'x-agent-signature': formatSignatureHeader({ keyid: callerKid, alg: 'ed25519', created: String(created), nonce, sig }),
    ...extraHeaders,
  };
  return { url, body, headers };
}

test('public discovery: manifest is readable at both paths and marks checkout consent+recaptcha', async () => {
  const rootManifest = JSON.parse(await readFile(join(PROV, 'public', 'agent-manifest.json'), 'utf8'));
  const wkManifest = JSON.parse(await readFile(join(PROV, 'public', '.well-known', 'agent-manifest.json'), 'utf8'));
  assert.deepEqual(wkManifest, rootManifest);
  const checkout = rootManifest.capabilities.find((c) => c.id === 'checkout');
  assert.ok(checkout);
  assert.equal(checkout.requires_human_consent_for_tier2, true);
  assert.equal(checkout.requires_recaptcha, true);
});

test('unauthenticated capability request is rejected (401)', async () => {
  await installIdentityFetch();
  const handler = await capHandler();
  const res = await handler(new Request(`${PROVIDER_ORIGIN}/api/agent/search`, { method: 'POST', body: '{}', headers: { host: 'tls-agent-gate-provider.vercel.app' } }), { params: { cap: 'search' } });
  assert.equal(res.status, 401);
  const body = await res.json();
  assert.equal(body.error.code, 'ERR_MISSING_IDENTITY_HEADER');
});

test('Tier 1 signed read is allowed', async () => {
  const handler = await capHandler();
  const r = await buildSigned('tier1', 'search', { q: 'agents' });
  const res = await handler(new Request(r.url, { method: 'POST', headers: new Headers(r.headers), body: r.body }), { params: { cap: 'search' } });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('x-verified-agent'), 'tls-agent-gate-caller.vercel.app');
});

test('Tier 2 (did:key) read is allowed without consent', async () => {
  const handler = await capHandler();
  const r = await buildSigned('tier2', 'quote', { topic: 'agents' });
  const res = await handler(new Request(r.url, { method: 'POST', headers: new Headers(r.headers), body: r.body }), { params: { cap: 'quote' } });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('x-verified-tier'), 'tier2');
  const body = await res.json();
  assert.equal(body.tier, 2);
});

test('Tier 2 checkout requires consent → 403 CONSENT_REQUIRED', async () => {
  const handler = await capHandler();
  const r = await buildSigned('tier2', 'checkout', { item: 'widget', amount: 19 });
  const res = await handler(new Request(r.url, { method: 'POST', headers: new Headers(r.headers), body: r.body }), { params: { cap: 'checkout' } });
  assert.equal(res.status, 403);
  const body = await res.json();
  assert.equal(body.error.code, 'CONSENT_REQUIRED');
  assert.ok(typeof body.error.challenge_id === 'string');
  assert.ok(body.error.consent_url.includes('/consent'));
  assert.ok(body.error.consent_url.includes(body.error.challenge_id));
});

test('server-side reCAPTCHA: missing token fails when secret configured', async () => {
  await installIdentityFetch();
  const verify = await consentVerify();
  const old = process.env.RECAPTCHA_SECRET_KEY;
  process.env.RECAPTCHA_SECRET_KEY = 'server-secret';
  try {
    const res = await verify(new Request(`${PROVIDER_ORIGIN}/api/consent/verify`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ challenge_id: 'nonexistent' }) }));
    assert.equal(res.status, 403);
    const body = await res.json();
    assert.equal(body.error.code, 'RECAPTCHA_FAILED');
  } finally {
    if (old === undefined) delete process.env.RECAPTCHA_SECRET_KEY;
    else process.env.RECAPTCHA_SECRET_KEY = old;
  }
});

test('server-side reCAPTCHA: valid token passes and mints a delegation token', async () => {
  const handler = await capHandler();
  const verify = await consentVerify();
  // Start a checkout to obtain a challenge + stored context.
  const r = await buildSigned('tier2', 'checkout', { item: 'widget', amount: 19 });
  const first = await handler(new Request(r.url, { method: 'POST', headers: new Headers(r.headers), body: r.body }), { params: { cap: 'checkout' } });
  const challenge = (await first.json()).error.challenge_id;

  const old = process.env.RECAPTCHA_SECRET_KEY;
  process.env.RECAPTCHA_SECRET_KEY = 'server-secret';
  try {
    const res = await verify(new Request(`${PROVIDER_ORIGIN}/api/consent/verify`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ challenge_id: challenge, recaptcha_token: 'GOOGLE-TOKEN' }) }));
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.ok, true);
    assert.equal(data.challenge_id, challenge);
    assert.ok(typeof data.delegation_token === 'string');
  } finally {
    if (old === undefined) delete process.env.RECAPTCHA_SECRET_KEY;
    else process.env.RECAPTCHA_SECRET_KEY = old;
  }
});

test('consent status polling reports approval with the delegation token', async () => {
  const handler = await capHandler();
  const verify = await consentVerify();
  const status = await consentStatus();
  const r = await buildSigned('tier2', 'checkout', { item: 'widget', amount: 19 });
  const first = await handler(new Request(r.url, { method: 'POST', headers: new Headers(r.headers), body: r.body }), { params: { cap: 'checkout' } });
  const challenge = (await first.json()).error.challenge_id;

  const before = await status(new Request(`${PROVIDER_ORIGIN}/api/consent/status?challenge_id=${challenge}`));
  assert.equal((await before.json()).status, 'pending');

  await verify(new Request(`${PROVIDER_ORIGIN}/api/consent/verify`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ challenge_id: challenge, recaptcha_token: 'X' }) }));

  const after = await status(new Request(`${PROVIDER_ORIGIN}/api/consent/status?challenge_id=${challenge}`));
  const afterJson = await after.json();
  assert.equal(afterJson.status, 'approved');
  assert.ok(typeof afterJson.delegation_token === 'string');
});

test('delegated checkout succeeds and payload-hash binding blocks tampering', async () => {
  const handler = await capHandler();
  const verify = await consentVerify();
  const body = { item: 'widget', amount: 19 };
  const r = await buildSigned('tier2', 'checkout', body);
  const first = await handler(new Request(r.url, { method: 'POST', headers: new Headers(r.headers), body: r.body }), { params: { cap: 'checkout' } });
  const challenge = (await first.json()).error.challenge_id;
  const approved = await (await verify(new Request(`${PROVIDER_ORIGIN}/api/consent/verify`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ challenge_id: challenge, recaptcha_token: 'X' }) }))).json();

  // Matching payload → delegated success.
  const retry = await buildSigned('tier2', 'checkout', body, { 'x-agent-delegation': approved.delegation_token });
  const okRes = await handler(new Request(retry.url, { method: 'POST', headers: new Headers(retry.headers), body: retry.body }), { params: { cap: 'checkout' } });
  assert.equal(okRes.status, 200);
  assert.equal(okRes.headers.get('x-verified-tier'), 'tier2-delegated');

  // Tampered payment amount must invalidate the delegation (payload binding).
  const tampered = await buildSigned('tier2', 'checkout', { item: 'widget', amount: 9999 }, { 'x-agent-delegation': approved.delegation_token });
  const badRes = await handler(new Request(tampered.url, { method: 'POST', headers: new Headers(tampered.headers), body: tampered.body }), { params: { cap: 'checkout' } });
  assert.equal(badRes.status, 403);
  const badBody = await badRes.json();
  assert.equal(badBody.error.code, 'ERR_DELEGATION_INVALID');
});

test('bot detection: missing captcha token is rejected when gate + secret configured', async () => {
  await installIdentityFetch();
  const handler = await capHandler();
  const old = process.env.RECAPTCHA_SECRET_KEY;
  const oldGate = process.env.RECAPTCHA_GATE;
  process.env.RECAPTCHA_SECRET_KEY = 'server-secret';
  process.env.RECAPTCHA_GATE = '1';
  try {
    const r = await buildSigned('tier1', 'search', { q: 'x' });
    const res = await handler(new Request(r.url, { method: 'POST', headers: new Headers(r.headers), body: r.body }), { params: { cap: 'search' } });
    assert.equal(res.status, 403);
    const body = await res.json();
    assert.equal(body.error.code, 'ERR_CAPTCHA_REQUIRED');
  } finally {
    if (old === undefined) delete process.env.RECAPTCHA_SECRET_KEY;
    else process.env.RECAPTCHA_SECRET_KEY = old;
    if (oldGate === undefined) delete process.env.RECAPTCHA_GATE;
    else process.env.RECAPTCHA_GATE = oldGate;
  }
});

test('bot detection: low reCAPTCHA score is rejected', async () => {
  await installIdentityFetch();
  const handler = await capHandler();
  const oldSecret = process.env.RECAPTCHA_SECRET_KEY;
  const oldScore = process.env.RECAPTCHA_MIN_SCORE;
  const oldGate = process.env.RECAPTCHA_GATE;
  process.env.RECAPTCHA_SECRET_KEY = 'server-secret';
  process.env.RECAPTCHA_MIN_SCORE = '0.5';
  process.env.RECAPTCHA_GATE = '1';
  try {
    const r = await buildSigned('tier1', 'search', { q: 'x' }, { 'x-captcha-token': 'LOW' });
    const res = await handler(new Request(r.url, { method: 'POST', headers: new Headers(r.headers), body: r.body }), { params: { cap: 'search' } });
    assert.equal(res.status, 403);
    const body = await res.json();
    assert.equal(body.error.code, 'ERR_CAPTCHA_FAILED');
  } finally {
    if (oldSecret === undefined) delete process.env.RECAPTCHA_SECRET_KEY;
    else process.env.RECAPTCHA_SECRET_KEY = oldSecret;
    if (oldScore === undefined) delete process.env.RECAPTCHA_MIN_SCORE;
    else process.env.RECAPTCHA_MIN_SCORE = oldScore;
    if (oldGate === undefined) delete process.env.RECAPTCHA_GATE;
    else process.env.RECAPTCHA_GATE = oldGate;
  }
});

test('bot detection: valid token passes and call succeeds', async () => {
  await installIdentityFetch();
  const handler = await capHandler();
  const old = process.env.RECAPTCHA_SECRET_KEY;
  const oldGate = process.env.RECAPTCHA_GATE;
  process.env.RECAPTCHA_SECRET_KEY = 'server-secret';
  process.env.RECAPTCHA_GATE = '1';
  try {
    const r = await buildSigned('tier1', 'search', { q: 'x' }, { 'x-captcha-token': 'GOOD' });
    const res = await handler(new Request(r.url, { method: 'POST', headers: new Headers(r.headers), body: r.body }), { params: { cap: 'search' } });
    assert.equal(res.status, 200);
  } finally {
    if (old === undefined) delete process.env.RECAPTCHA_SECRET_KEY;
    else process.env.RECAPTCHA_SECRET_KEY = old;
    if (oldGate === undefined) delete process.env.RECAPTCHA_GATE;
    else process.env.RECAPTCHA_GATE = oldGate;
  }
});
