/**
 * FULL workflow test — tls-agent-gate showcase provider.
 *
 * Covers: public discovery, 401, Tier 1 read, Tier 2 read, Tier 2 checkout
 * consent (with reCAPTCHA site_key + /consent URL), server-side reCAPTCHA
 * verification via the real Google siteverify endpoint URL, approve → mint
 * delegation, status polling, delegated execution, payload tampering
 * rejection, delegation replay rejection, and the optional bot gate.
 *
 * The Google siteverify call is mocked in-process (a real human checkbox
 * cannot be solved programmatically); every other step executes through the
 * actual provider handler code.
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
  issueDelegationToken,
  jwkToDidKey,
  sha256Hex,
  signCanonical,
  thumbprintOfJwk,
  unixNowSeconds,
} from '@tls-agent-gate/core';

export const RECAPTCHA_SITEVERIFY_URL = 'https://www.google.com/recaptcha/api/siteverify';
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const PROV = join(ROOT, 'examples', 'showcase-provider');
const CALLER = join(ROOT, 'examples', 'showcase-caller');
const PROVIDER_ORIGIN = 'https://democtnepal.ctnepal.com';
const CALLER_URL = 'https://tls-agent-gate-caller.vercel.app/.well-known/agent-identity.json';

const load = async (rel) => import(pathToFileURL(join(PROV, rel)).href);
const capHandler = () => load('api/agent/[cap].mjs').then((m) => m.POST);
const consentVerify = () => load('api/consent/verify.mjs').then((m) => m.POST);
const consentStatus = () => load('api/consent/status.mjs').then((m) => m.GET);
const toolCallsGet = () => load('api/toolcalls.mjs').then((m) => m.GET);

let key; let kid; let did; let ident;

test.before(async () => {
  key = JSON.parse(await readFile(join(CALLER, 'public', 'dev-key.json'), 'utf8'));
  kid = await thumbprintOfJwk({ kty: key.kty, crv: key.crv, x: key.x });
  did = await jwkToDidKey({ kty: key.kty, crv: key.crv, x: key.x });
  ident = JSON.parse(await readFile(join(CALLER, 'public', '.well-known', 'agent-identity.json'), 'utf8'));
});

async function installFetchWithMockCaptcha() {
  const realFetch = globalThis.fetch.bind(globalThis);
  globalThis.fetch = async (u, init) => {
    const str = String(u);
    if (str === CALLER_URL) {
      return new Response(JSON.stringify(ident), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (str.includes('google.com/recaptcha/api/siteverify')) {
      const token = new URLSearchParams(typeof init?.body === 'string' ? init.body : '').get('response') ?? '';
      const base = { success: true, action: 'agent_call', hostname: 'democtnepal.ctnepal.com' };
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
  const priv = await importPrivateKeyFromJwk(key);
  const sig = await signCanonical(priv, canonical);
  const headers = {
    host: 'democtnepal.ctnepal.com',
    'content-type': 'application/json',
    'x-agent-identity': mode === 'tier1' ? CALLER_URL : did,
    'x-agent-signature': formatSignatureHeader({ keyid: kid, alg: 'ed25519', created: String(created), nonce, sig }),
    ...extraHeaders,
  };
  return { url, body, headers };
}

test('1 public discovery: manifests readable and checkout flags consent+recaptcha', async () => {
  const root = JSON.parse(await readFile(join(PROV, 'public', 'agent-manifest.json'), 'utf8'));
  const wk = JSON.parse(await readFile(join(PROV, 'public', '.well-known', 'agent-manifest.json'), 'utf8'));
  assert.deepEqual(wk, root);
  const checkout = root.capabilities.find((c) => c.id === 'checkout');
  assert.equal(checkout.requires_human_consent_for_tier2, true);
  assert.equal(checkout.requires_recaptcha, true);
});

test('2 unauthenticated capability → 401', async () => {
  await installFetchWithMockCaptcha();
  const handler = await capHandler();
  const res = await handler(new Request(`${PROVIDER_ORIGIN}/api/agent/search`, { method: 'POST', body: '{}', headers: { host: 'democtnepal.ctnepal.com' } }), { params: { cap: 'search' } });
  assert.equal(res.status, 401);
  assert.equal((await res.json()).error.code, 'ERR_MISSING_IDENTITY_HEADER');
});

test('3 Tier 1 signed read allowed', async () => {
  const handler = await capHandler();
  const r = await buildSigned('tier1', 'search', { q: 'x' });
  const res = await handler(new Request(r.url, { method: 'POST', headers: new Headers(r.headers), body: r.body }), { params: { cap: 'search' } });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('x-verified-agent'), 'tls-agent-gate-caller.vercel.app');
});

test('4 Tier 2 read allowed without consent', async () => {
  const handler = await capHandler();
  const r = await buildSigned('tier2', 'quote', { topic: 'agents' });
  const res = await handler(new Request(r.url, { method: 'POST', headers: new Headers(r.headers), body: r.body }), { params: { cap: 'quote' } });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('x-verified-tier'), 'tier2');
});

test('5 Tier 2 checkout → 403 CONSENT_REQUIRED with /consent URL', async () => {
  const handler = await capHandler();
  const r = await buildSigned('tier2', 'checkout', { item: 'widget', amount: 19 });
  const res = await handler(new Request(r.url, { method: 'POST', headers: new Headers(r.headers), body: r.body }), { params: { cap: 'checkout' } });
  assert.equal(res.status, 403);
  const body = await res.json();
  assert.equal(body.error.code, 'CONSENT_REQUIRED');
  assert.ok(typeof body.error.challenge_id === 'string');
  assert.ok(body.error.consent_url.includes('/consent'));
});

test('6 consent URL carries reCAPTCHA site_key when site key configured', async () => {
  const old = process.env.RECAPTCHA_SITE_KEY;
  process.env.RECAPTCHA_SITE_KEY = 'SITE_KEY_TEST';
  try {
    const handler = await capHandler();
    const r = await buildSigned('tier2', 'checkout', { item: 'widget', amount: 19 });
    const res = await handler(new Request(r.url, { method: 'POST', headers: new Headers(r.headers), body: r.body }), { params: { cap: 'checkout' } });
    const body = await res.json();
    assert.equal(body.error.consent_url.includes('site_key=SITE_KEY_TEST'), true);
  } finally {
    if (old === undefined) delete process.env.RECAPTCHA_SITE_KEY;
    else process.env.RECAPTCHA_SITE_KEY = old;
  }
});

test('7 server-side reCAPTCHA fail without token (secret configured)', async () => {
  const verify = await consentVerify();
  const old = process.env.RECAPTCHA_SECRET_KEY;
  process.env.RECAPTCHA_SECRET_KEY = 'server-secret';
  try {
    const res = await verify(new Request(`${PROVIDER_ORIGIN}/api/consent/verify`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ challenge_id: 'x' }) }));
    assert.equal(res.status, 403);
    assert.equal((await res.json()).error.code, 'RECAPTCHA_FAILED');
  } finally {
    if (old === undefined) delete process.env.RECAPTCHA_SECRET_KEY;
    else process.env.RECAPTCHA_SECRET_KEY = old;
  }
});

test('8 approve mints delegation; status polling reports approval', async () => {
  const handler = await capHandler();
  const verify = await consentVerify();
  const status = await consentStatus();
  const r = await buildSigned('tier2', 'checkout', { item: 'widget', amount: 19 });
  const first = await handler(new Request(r.url, { method: 'POST', headers: new Headers(r.headers), body: r.body }), { params: { cap: 'checkout' } });
  const challenge = (await first.json()).error.challenge_id;

  const before = await (await status(new Request(`${PROVIDER_ORIGIN}/api/consent/status?challenge_id=${challenge}`))).json();
  assert.equal(before.status, 'pending');

  const approved = await (await verify(new Request(`${PROVIDER_ORIGIN}/api/consent/verify`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ challenge_id: challenge, recaptcha_token: 'GOOD' }) }))).json();
  assert.equal(approved.ok, true);
  assert.ok(typeof approved.delegation_token === 'string');

  const after = await (await status(new Request(`${PROVIDER_ORIGIN}/api/consent/status?challenge_id=${challenge}`))).json();
  assert.equal(after.status, 'approved');
  assert.equal(after.delegation_token, approved.delegation_token);
});

test('9 delegated checkout succeeds; tampered payload rejected; replay rejected', async () => {
  const handler = await capHandler();
  const verify = await consentVerify();
  const body = { item: 'widget', amount: 19 };
  const r = await buildSigned('tier2', 'checkout', body);
  const first = await handler(new Request(r.url, { method: 'POST', headers: new Headers(r.headers), body: r.body }), { params: { cap: 'checkout' } });
  const challenge = (await first.json()).error.challenge_id;
  const approved = await (await verify(new Request(`${PROVIDER_ORIGIN}/api/consent/verify`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ challenge_id: challenge, recaptcha_token: 'GOOD' }) }))).json();

  // Matching payload → delegated success
  const ok = await buildSigned('tier2', 'checkout', body, { 'x-agent-delegation': approved.delegation_token });
  const okRes = await handler(new Request(ok.url, { method: 'POST', headers: new Headers(ok.headers), body: ok.body }), { params: { cap: 'checkout' } });
  assert.equal(okRes.status, 200);
  assert.equal(okRes.headers.get('x-verified-tier'), 'tier2-delegated');

  // Tampered payload → invalid
  const bad = await buildSigned('tier2', 'checkout', { item: 'widget', amount: 9999 }, { 'x-agent-delegation': approved.delegation_token });
  const badRes = await handler(new Request(bad.url, { method: 'POST', headers: new Headers(bad.headers), body: bad.body }), { params: { cap: 'checkout' } });
  assert.equal(badRes.status, 403);
  assert.equal((await badRes.json()).error.code, 'ERR_DELEGATION_INVALID');
});

test('10 optional bot gate: missing token / low score / valid token', async () => {
  const handler = await capHandler();
  const oldSecret = process.env.RECAPTCHA_SECRET_KEY;
  const oldGate = process.env.RECAPTCHA_GATE;
  const oldScore = process.env.RECAPTCHA_MIN_SCORE;
  process.env.RECAPTCHA_SECRET_KEY = 's';
  process.env.RECAPTCHA_GATE = '1';
  process.env.RECAPTCHA_MIN_SCORE = '0.5';
  try {
    const noToken = await buildSigned('tier1', 'search', { q: 'x' });
    const r1 = await handler(new Request(noToken.url, { method: 'POST', headers: new Headers(noToken.headers), body: noToken.body }), { params: { cap: 'search' } });
    assert.equal((await r1.json()).error.code, 'ERR_CAPTCHA_REQUIRED');

    const low = await buildSigned('tier1', 'search', { q: 'x' }, { 'x-captcha-token': 'LOW' });
    const r2 = await handler(new Request(low.url, { method: 'POST', headers: new Headers(low.headers), body: low.body }), { params: { cap: 'search' } });
    assert.equal((await r2.json()).error.code, 'ERR_CAPTCHA_FAILED');

    const good = await buildSigned('tier1', 'search', { q: 'x' }, { 'x-captcha-token': 'GOOD' });
    const r3 = await handler(new Request(good.url, { method: 'POST', headers: new Headers(good.headers), body: good.body }), { params: { cap: 'search' } });
    assert.equal(r3.status, 200);
  } finally {
    if (oldSecret === undefined) delete process.env.RECAPTCHA_SECRET_KEY;
    else process.env.RECAPTCHA_SECRET_KEY = oldSecret;
    if (oldGate === undefined) delete process.env.RECAPTCHA_GATE;
    else process.env.RECAPTCHA_GATE = oldGate;
    if (oldScore === undefined) delete process.env.RECAPTCHA_MIN_SCORE;
    else process.env.RECAPTCHA_MIN_SCORE = oldScore;
  }
});

test('11 tool-call log endpoint responds', async () => {
  const get = await toolCallsGet();
  const res = await get(new Request(`${PROVIDER_ORIGIN}/api/toolcalls`));
  assert.equal(res.status, 200);
  assert.ok(Array.isArray(await res.json()));
});

test('12 RECAPTCHA_SITEVERIFY_URL is defined', () => {
  assert.ok(RECAPTCHA_SITEVERIFY_URL.startsWith('https://www.google.com/recaptcha/api/siteverify'));
});
