# tls-agent-gate

**A security & trust layer for the Open Agentic Web.**

`tls-agent-gate` is a modular, open-source toolkit that lets websites and
browser-based agent networks:

1. **Bind an agent's cryptographic identity** (`Ed25519` primary via Web Crypto
   `crypto.subtle`, with `ECDSA P-256` support) to a live HTTPS production
   domain through `https://<domain>/.well-known/agent-identity.json` — anchored
   by the domain's TLS/HTTPS origin, so no new centralized CA is needed.
2. **Advertise compact manifest/capability metadata and cryptographic request
   signatures in HTTP headers** (`X-Agent-Identity`, `X-Agent-Manifest`,
   `X-Agent-Signature`) without bloating headers or leaking secrets.
3. **Block unauthenticated scrapers, spoofed headers, and `localhost` /
   private-network origins by default** (`allowLocalAgents: false`), while
   supporting explicit per-site developer allowlisting
   (`allowLocalAgents: true` + `allowedDevKeyThumbprints`) for local testing.
4. **Run untrusted peer fetching/parsing inside an isolated `WebWorker`
   sandbox** with strict input sanitization and explicit user-consent hooks
   before cross-site agent calls.
5. **Conform to the Open Agentic Web browser runtime & manifest model** so any
   web framework (static HTML, React/Next.js, Vue, Node, Cloudflare Workers,
   Python, Go, PHP) can adopt it cleanly.

Compatible with the **Cognizant AI Lab / MIT NANDA Open Agentic Web MVP
Profile 0.2** model.

---

## Repository layout

| Path | Description |
| --- | --- |
| `packages/core` | JSON Schemas + runtime validators, canonical signing payload builder, Web Crypto `Ed25519`/`P-256` keys, thumbprints, `X-Agent-*` header codecs. **Zero runtime dependencies.** |
| `packages/verifier` | Framework-agnostic `verifyAgentRequest` (HTTPS/origin policy, localhost/private blocking, timestamp skew + nonce replay protection, identity fetch/cache, signature & manifest hash verification) plus **Cloudflare Workers** and **Node/Express/Connect** adapters. |
| `packages/browser` | Browser runtime: `WebWorker` sandboxed fetcher/parser, sanitization, user-consent gate, outbound `fetch` wrapper that signs requests and parses `X-Verified-Agent` / `X-Agent-Manifest` responses, BYOK LLM helper, Trust Inspector. |
| `packages/sdk` | **Bounded Agent Execution SDK** — a default-deny capability & execution boundary: allowlisted tools/commands with schema validation, origin allowlists, `allowLocalAgents` enforcement, budget/rate/timeout caps, redaction, consent gates, signed remote agent calls, and an immutable hash-chained audit trail. |
| `packages/cli` | `tls-agent-gate` CLI: `keygen`, `validate`, `probe`. |
| `examples/site-a-provider` | **Passive capability provider** — holds no autonomous agent loop; publishes its identity/manifest and exposes protected capability endpoints behind the verifier (unsigned/untrusted callers get `401/403`). |
| `examples/site-b-requester` | **Active agent requester** — initiates every capability request with signed `X-Agent-*` headers, gets verified by Site A, and completes the capability flow. |
| `examples/showcase-caller` | **Vercel-ready showcase** (caller landing): dual-tier mode toggle (Tier 1 domain / Tier 2 did:key), dummy `search`/`quote`/`summarize`/`checkout` calls signed via the bounded SDK, interactive merchant-consent iframe, local tool-call history. Static; deploy `public/`. |
| `examples/showcase-provider` | **Vercel-ready showcase** (agent landing): serverless `api/agent/[cap]` verification for Tier 1 + Tier 2 (did:key), human-consent checkout (consent page + delegation mint), `api/toolcalls` log distinguishing tier/delegated. |

### Deploying the showcases to Vercel (separate domains)

Both folders are self-contained (vendor the built packages; no monorepo
resolution required):

```bash
vercel --cwd examples/showcase-caller     # static caller landing (outputDirectory: public)
vercel --cwd examples/showcase-provider   # serverless provider API + landing
```

Replace the placeholder domains in each `public/.well-known/agent-identity.json`
with the real deployed domains using the retarget helper (it rewrites both
folders, including the caller's provider-URL default and the provider handler's
`ENTRY`/merchant label):

```bash
node scripts/retarget-showcase.mjs --caller-domain caller.mydomain.dev --provider-domain agent.mydomain.dev
```

Then deploy each folder to its own Vercel account/domain
(`vercel --cwd examples/showcase-caller` / `vercel --cwd examples/showcase-provider`),
set `RECAPTCHA_SITE_KEY`/`SECRET_KEY` on the provider, and (optionally)
regenerate the demo keys via `tls-agent-gate keygen --domain <domain>` — the
shipped `dev-key.json` is a showcase-only private key.

## Quick start

```bash
npm install
npm run build
npm test        # runs every package's unit tests
npm run beta    # live beta test: boots Site A + Site B and runs 30 HTTP-level checks
```

### Run the two-site demo (local, no deployment needed)

```bash
# Terminal 1 — active requester (Site B). Start this first so Site A can
# auto-discover Site B's dev key thumbprint.
npm start --workspace site-b-requester     # http://localhost:4174

# Terminal 2 — passive capability provider (Site A)
npm start --workspace site-a-provider      # http://localhost:4173
```

Then open http://localhost:4174 (Site B), enter
`http://localhost:4173/api/agent/search?q=agents` and press
**Run signed agent call**. You'll see:

- the consent prompt before the cross-origin call,
- a `200` response with `X-Verified-Agent: localhost` and the provider's answer,
- the Trust Inspector log with the exact headers exchanged.

The requester page also includes a **Bounded Agent (SDK)** panel proving the
default-deny boundary:

- **Allowed cross-site call** — succeeds (signed, consent-gated) and returns
  the provider's capability answer;
- **Denied: unallowlisted tool** — `ERR_TOOL_NOT_FOUND` from the SDK,
  never executed;
- **Denied: unallowlisted origin** — `ERR_ORIGIN_BLOCKED` from the SDK,
  never fetched.

Every outcome lands in the immutable, hash-chained audit feed on the page.
Site A exposes its provider-side bounded-agent audit trail at
`http://localhost:4173/debug/audits`.

Meanwhile, `curl http://localhost:4173/api/agent/search?q=agents` (no signature)
returns `401 {"error":{"code":"ERR_MISSING_IDENTITY_HEADER",…}}`.

### CLI

```bash
node packages/cli/dist/esm/cli.js keygen --out ./site-a --domain caller.example
node packages/cli/dist/esm/cli.js validate ./site-a/.well-known/agent-identity.json
node packages/cli/dist/esm/cli.js probe https://protected.example/api/agent
```

## The protocol at a glance

### Identity document (`/.well-known/agent-identity.json`)

```json
{
  "schemaVersion": "agent-identity-v1",
  "subject": "https://caller.example/agent",
  "createdAt": "2026-01-01T00:00:00Z",
  "manifestUrl": "https://caller.example/agent-manifest.json",
  "keys": {
    "primary": {
      "alg": "Ed25519",
      "kid": "<RFC-7638 thumbprint>",
      "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": "…" }
    }
  },
  "policy": { "allowLocalAgents": false, "requireSignedRequests": true }
}
```

Only the operator holding a valid public TLS certificate for the domain can
serve HTTPS there — TLS/PKI is the identity root.

### Headers

```
X-Agent-Identity:    https://caller.example/.well-known/agent-identity.json
X-Agent-Manifest:    url="https://caller.example/agent-manifest.json"; sha256="<hex>"; caps="search,quote"
X-Agent-Signature:   keyid="<kid>"; alg="ed25519"; created="<unix_sec>"; nonce="<hex>"; sig="<base64url>"
```

Response headers set by the verifier on success:

```
X-Verified-Agent: caller.example
X-Agent-Manifest: url="…"; sha256="…"; caps="…"
Access-Control-Expose-Headers: X-Agent-Identity, X-Agent-Manifest, X-Verified-Agent
```

### Canonical signing payload

Both sides sign exactly these bytes (UTF-8, newline-joined):

```
agent-tls-gate-signature-v1
<METHOD>
<url_path_and_query>
<host>
<created>          (Unix seconds)
<nonce>
<body_sha256>      (lowercase hex; empty when no body)
<manifest_sha256>  (lowercase hex; empty when not provided)
```

## Dual-Tier Agent Identity & Interactive Human-Consent Delegation

```
┌──────────────────────────────┐        ┌──────────────────────────────┐
│ Tier 1 — Domain-Anchored     │        │ Tier 2 — Domainless Personal  │
│ Agent (https://…):           │        │ Agent (did:key:…):           │
│  identity = /…well-known/    │        │  identity = self-certifying   │
│  agent-identity.json over TLS│        │  Ed25519 key (no domain/TLS)  │
│  read + write capabilities   │        │  read-only caps → immediate   │
│                              │        │  action caps → human consent  │
└──────────────────────────────┘        └──────────────┬───────────────┘
                                  ️ request (X-Agent-Identity + Signature) ▼
┌──────────────────────────────────────────────────────────────────────────┐
│            Provider verifier (verifyAgentRequest)                        │
│  · Tier 1: fetch/validate identity doc, verify signature                 │
│  · Tier 2: decode did:key key, verify signature (no outbound fetch)      │
│  · Tier 2 read-only: rate-limit per public key → allow                   │
│  · Tier 2 protected (e.g. checkout): require X-Agent-Delegation          │
└──────────────────────────────┬───────────────────────────────────────────┘
                               │ missing delegation → 403
                               ▼
              ┌─────────────────────────────────────────┐
              │ 403 { code: CONSENT_REQUIRED,           │
              │       challenge_id, consent_url,        │
              │       expires_in: 180 }                 │
              └──────────────────┬──────────────────────┘
                                 ▼ (caller opens merchant consent frame)
              ┌─────────────────────────────────────────┐
              │ Merchant consent page (provider origin): │
              │  merchant/action/amount, agent did:key,  │
              │  expiry timer, “Approve & Authorize”     │
              │  → mint payload-bound delegation token    │
              │  → postMessage({ type:                   │
              │     'tls-agent-gate:delegated', … })      │
              └──────────────────┬──────────────────────┘
                                 ▼ (caller retries with X-Agent-Delegation)
              provider verifies token: agent_id + capability + payload_sha256
              + single-use nonce → execute → 200 X-Verified-Tier: tier2-delegated
```

- **Tier 1 — Domain-Anchored Agents (`https://…`):** existing flow; verified via
  `/.well-known/agent-identity.json` over TLS; may execute read and write
  capabilities permitted by manifest policy.
- **Bot detection (optional):** when the provider configures
  `RECAPTCHA_SECRET_KEY`, every `/api/agent/{capability}` call must carry an
  `X-Captcha-Token` (invisible reCAPTCHA v3, action `agent_call`); missing →
  `403 ERR_CAPTCHA_REQUIRED`, low score/action/hostname mismatch →
  `403 ERR_CAPTCHA_FAILED`. The `/consent` page additionally uses a v2
  checkbox to prove the approver is human.
- **Tier 2 — Domainless Personal Agents (`did:key:…`):** self-certifying
  Ed25519 public-key identity for agents without a domain/TLS certificate.
  - Read-only capabilities (`search`, `quote`, `summarize`) are allowed
    immediately when the request carries a valid Ed25519 signature, rate
    limited per public key.
  - Manifests are **publicly discoverable** (`agent-manifest.json` and
    `/.well-known/agent-manifest.json`) and advertise state-changing
    capabilities such as `checkout` with `requires_human_consent_for_tier2:
    true` + `requires_recaptcha: true`.
  - Action/Purchase capabilities are blocked on first call with `403 { code:
    "CONSENT_REQUIRED", challenge_id, consent_url, expires_in: 180 }`; the
    merchant-hosted consent page on the provider's own domain (`/consent`)
    renders the human-readable action and a reCAPTCHA widget
    (`RECAPTCHA_SITE_KEY`), and `/api/consent/verify` validates the token
    server-side (`RECAPTCHA_SECRET_KEY`), mints a payload-bound delegation
    token, and dispatches it via `postMessage` (or `/api/consent/status`
    polling for SDK-less clients). The caller retries with
    `X-Agent-Delegation` and receives `200` + `X-Verified-Tier:
    tier2-delegated`.

The showcases implement the full flow (see `examples/showcase-caller` and
`examples/showcase-provider`).

## Pragmatic verification / routing modes

For environments **without WAF/Web Bot Auth**, or where scoped access is needed,
`tls-agent-gate` ships three light helpers:

1. **Pre-Shared Capability Tokens** (`capabilityToken`) — optional scoped tokens
   bound to allowed capabilities, target origin/path, and `exp`. Verified as a
   fallback or alongside signature checks. Least privilege: one capability's
   token cannot authorize unrelated commands or arbitrary origins.
2. **Short-Lived Challenge-Response** — `issueChallenge` / `verifyChallengeResponse`
   with a 30–60s TTL and nonce replay protection, so non-WAF origins can verify
   fresh cryptographic possession.
3. **Dedicated Agent Subdomains** (`agent.<domain>`) — host/origin matching,
   CORS (`Access-Control-Expose-Headers: X-Agent-Identity, X-Agent-Manifest,
   X-Verified-Agent`), and manifest/identity resolution work on `agent.<domain>`
   with zero special-case rewrites.

## Security properties & defaults

- **Default deny.** Requests without `X-Agent-Identity` or a valid signature
  get `401/403`.
- **HTTPS-only identity anchor** — except an explicit local-dev override
  (`allowLocalAgents` + allowlisted dev key thumbprint) for `localhost`/private
  origins.
- **Anti-replay.** Every signature carries a one-time nonce; verifiers track
  nonces with TTL eviction (`ERR_REPLAYED_NONCE`).
- **Clock skew** tolerance (default ±60s).
- **Bounded, cached, sanitized fetching.** Identity/manifest fetches enforce a
  timeout and a 64 KiB size cap, and never run remote content in the main
  thread.
- **No secrets in headers.** Only public key material, hashes, and signatures
  travel over the wire; private keys live in secret stores (or, for the demo,
  a dev-only endpoint that refuses to run in `NODE_ENV=production`).

## Adopting in your framework

- **Static/React/Next/Vue/Astro** — add the browser runtime:
  `packages/browser` (see [`packages/browser/README.md`](packages/browser/README.md)).
- **Node/Express/Fastify** — `createVerifierMiddleware`:
  [`packages/verifier/README.md`](packages/verifier/README.md) (includes Go,
  Python, and Laravel/PHP integration snippets).
- **Cloudflare Workers** — `createCloudflareHandler`:
  [`packages/verifier/README.md`](packages/verifier/README.md).
- **Bounded agents (any stack)** — wrap the agent in a deny-by-default
  capability boundary: `packages/sdk`
  (see [`packages/sdk/README.md`](packages/sdk/README.md)).

## Development phases

This repository is built in five phases (all implemented):

1. `packages/core` — schemas, canonical signing, Web Crypto.
2. `packages/verifier` — edge/server verifier + adapters.
3. `packages/browser` — browser runtime, consent, WebWorker sandbox.
4. `packages/cli` — `keygen` / `validate` / `probe`.
5. `packages/sdk` — Bounded Agent Execution SDK (default-deny boundary).
6. `examples/` — Site A (passive provider) and Site B (active requester), plus
   this documentation.

## License

Apache-2.0. See [LICENSE](LICENSE).
