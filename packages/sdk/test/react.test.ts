import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPair } from '@tls-agent-gate/core';
import { createReactAgent, listCapabilities } from '../src/react.ts';
import type { AgentManifest } from '@tls-agent-gate/core';

function makeManifest(): AgentManifest {
  return {
    schemaVersion: 'agent-manifest-v1',
    agent: 'https://provider.example/agent',
    name: 'Provider',
    capabilities: [
      { id: 'quote', name: 'Quote' },
      { id: 'search', name: 'Search' },
    ],
  };
}

test('listCapabilities returns declared caps', () => {
  const caps = listCapabilities(makeManifest());
  assert.deepEqual(caps.map((c) => c.id), ['quote', 'search']);
});

test('createReactAgent calls Tier 2 capability and stores to Supabase', async () => {
  const pair = await generateKeyPair('Ed25519');
  const rows: Array<Record<string, unknown>> = [];

  const realFetch = globalThis.fetch.bind(globalThis);
  globalThis.fetch = async (url: any, init: any) => {
    const u = String(url);
    if (u.includes('/api/agent/quote')) {
      return new Response(JSON.stringify({ ok: true, quote: 'hi' }), {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'x-verified-tier': 'tier2',
          'x-verified-agent': 'did:key:z6MkTest',
        },
      });
    }
    if (u.includes('/rest/v1/toolcalls')) {
      rows.push(JSON.parse(init.body));
      return new Response('{}', { status: 201 });
    }
    return realFetch(url, init);
  };

  try {
    const agent = await createReactAgent({
      manifest: makeManifest(),
      privateKeyJwk: pair.privateKeyJwk,
      identity: { mode: 'tier2' },
      providerBaseUrl: 'https://provider.example',
      supabase: { url: 'https://db.supabase.co', anonKey: 'anon', table: 'toolcalls' },
    });

    const res = await agent.callCapability('quote', { topic: 'agents' });
    assert.equal(res.ok, true);
    assert.equal(res.status, 200);
    assert.equal(res.verifiedTier, 'tier2');
    assert.equal((res.json as Record<string, unknown>).quote, 'hi');

    assert.equal(rows.length, 1);
    assert.equal(rows[0]!.capability, 'quote');
    assert.equal(rows[0]!.tier, 2);
    assert.ok(String(rows[0]!.identity).startsWith('did:key:'));
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('custom store callback takes precedence and receives record', async () => {
  const pair = await generateKeyPair('Ed25519');
  const captured: Array<Record<string, unknown>> = [];
  const realFetch = globalThis.fetch.bind(globalThis);
  globalThis.fetch = async (url: any) => {
    const u = String(url);
    if (u.includes('/api/agent/quote')) {
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json', 'x-verified-tier': 'tier2' } });
    }
    return realFetch(url);
  };
  try {
    const agent = await createReactAgent({
      manifest: makeManifest(),
      privateKeyJwk: pair.privateKeyJwk,
      identity: { mode: 'tier2' },
      providerBaseUrl: 'https://provider.example',
      store: async (record) => {
        captured.push(record);
        return true;
      },
    });
    await agent.callCapability('quote', { topic: 'x' });
    assert.equal(captured.length, 1);
    assert.equal(captured[0]!.capability, 'quote');
    assert.equal(captured[0]!.tier, 2);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('callCapability with store:false skips database write', async () => {
  const pair = await generateKeyPair('Ed25519');
  let dbHits = 0;
  const realFetch = globalThis.fetch.bind(globalThis);
  globalThis.fetch = async (url: any) => {
    const u = String(url);
    if (u.includes('/api/agent/search')) {
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (u.includes('/rest/v1/toolcalls')) {
      dbHits++;
      return new Response('{}', { status: 201 });
    }
    return realFetch(url);
  };
  try {
    const agent = await createReactAgent({
      manifest: makeManifest(),
      privateKeyJwk: pair.privateKeyJwk,
      identity: { mode: 'tier2' },
      providerBaseUrl: 'https://provider.example',
      supabase: { url: 'https://db.supabase.co', anonKey: 'anon' },
    });
    await agent.callCapability('search', { q: 'x' }, { store: false });
    assert.equal(dbHits, 0);
  } finally {
    globalThis.fetch = realFetch;
  }
});
