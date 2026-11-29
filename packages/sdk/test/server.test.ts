import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildCanonicalPayload, generateKeyPair, importPublicKeyFromJwk, parseSignatureHeader, sha256Hex, verifyCanonical } from '@tls-agent-gate/core';
import { createServerAgentClient } from '../src/server.ts';

test('createServerAgentClient signs outbound capability requests (server-side key)', async () => {
  const pair = await generateKeyPair('Ed25519');
  let captured: { url: string; init: RequestInit } | null = null;
  const realFetch = globalThis.fetch.bind(globalThis);
  globalThis.fetch = async (url: any, init: any) => {
    captured = { url: String(url), init };
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  try {
    const client = await createServerAgentClient({
      identityUrl: 'https://site-a.example/.well-known/agent-identity.json',
      manifestUrl: 'https://site-a.example/agent-manifest.json',
      privateKeyJwk: pair.privateKeyJwk,
    });

    const url = 'https://site-b.example/api/agent/quote';
    const payload = { topic: 'agents' };
    await client.executeCapability({ capability: 'quote', url, payload });

    assert.ok(captured);
    const headers = captured!.init.headers as Record<string, string>;
    assert.equal(headers['X-Agent-Identity'], 'https://site-a.example/.well-known/agent-identity.json');
    assert.ok(headers['X-Agent-Signature']);

    const sig = parseSignatureHeader(headers['X-Agent-Signature'])!;
    const target = new URL(url);
    const body = JSON.stringify(payload);
    const canonical = buildCanonicalPayload({
      method: 'POST',
      urlPathAndQuery: `${target.pathname}${target.search}`,
      host: target.host.toLowerCase(),
      created: sig.created,
      nonce: sig.nonce,
      bodySha256: await sha256Hex(body),
      manifestSha256: '',
    });
    const pub = await importPublicKeyFromJwk(pair.publicKeyJwk);
    assert.equal(await verifyCanonical(pub, canonical, sig.sig), true);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('executeCapability attaches a delegation token when provided', async () => {
  const pair = await generateKeyPair('Ed25519');
  let captured: RequestInit | null = null;
  const realFetch = globalThis.fetch.bind(globalThis);
  globalThis.fetch = async (_url: any, init: any) => {
    captured = init;
    return new Response('{}', { status: 200 });
  };
  try {
    const client = await createServerAgentClient({
      identityUrl: 'https://site-a.example/.well-known/agent-identity.json',
      manifestUrl: 'https://site-a.example/agent-manifest.json',
      privateKeyJwk: pair.privateKeyJwk,
    });
    await client.executeCapability({ capability: 'checkout', url: 'https://site-b.example/api/agent/checkout', payload: { item: 'x' }, delegationToken: 'dg_123' });
    const headers = captured!.headers as Record<string, string>;
    assert.equal(headers['X-Agent-Delegation'], 'dg_123');
  } finally {
    globalThis.fetch = realFetch;
  }
});
