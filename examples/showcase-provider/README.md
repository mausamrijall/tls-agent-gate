# Showcase Provider (Vercel serverless landing)

A minimal, self-contained landing page for the **provider/agent** side of the
`tls-agent-gate` showcase — with the **dual-tier** model and interactive
human-consent delegation.

## What it demonstrates

- `api/agent/[cap].mjs` — serverless verification of `X-Agent-Identity` +
  `X-Agent-Signature` for both tiers:
  - **Tier 1** (`https://…`): `.well-known` identity fetch + signature verify;
    read + write capabilities execute normally.
  - **Tier 2** (`did:key:…`): self-certifying key decode + signature verify
    (no outbound fetch). Read-only caps are allowed immediately (rate-limited
    per public key); `checkout` requires human consent → `403
    CONSENT_REQUIRED` with `challenge_id` / `consent_url` / `expires_in`.
  - **Delegated retry** with `X-Agent-Delegation`: token bound to `agent_id` +
    `capability` + `payload_sha256` with a single-use nonce → `200` +
    `X-Verified-Tier: tier2-delegated`.
- `api/consent/info.mjs`, `api/consent/approve.mjs`, `public/consent.html` —
  merchant-hosted consent page (anti-clickjacking CSP, human-readable action
  summary, expiry timer, **Approve & Authorize Agent** button, and postMessage
  dispatch back to the caller),
- success responses with `X-Verified-Agent` + `X-Agent-Manifest` +
  `Access-Control-Expose-Headers: X-Agent-Identity, X-Agent-Manifest, X-Verified-Agent, X-Verified-Tier`,
- `api/toolcalls.mjs` — JSON log of verified caller tool calls that clearly
  distinguishes Tier 1 (domain) from Tier 2 (`did:key`, `delegated`
  true/false); landing page polls it every 3s.

## Deploy to Vercel

1. Deploy this folder as its own project (`vercel --cwd examples/showcase-provider`).
2. `api/` is auto-detected as serverless functions (Node ≥ 22).
3. `vendor/` contains built `core`/`verifier`/`sdk` packages with rewritten
   relative imports — no monorepo resolution needed.
4. Point the caller's provider URL here; the caller must host its identity at
   the URL/`did:key` it sends in `X-Agent-Identity`.

## Local preview

The API handler can be exercised directly (dev-only harness, not shipped).
