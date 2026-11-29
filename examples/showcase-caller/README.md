# Showcase Caller (Vercel static landing)

A minimal, self-contained landing page for the **caller** side of the
`tls-agent-gate` showcase — with the **dual-tier** (Tier 1 domain + Tier 2
did:key) model.

## What it demonstrates

- static Open Agentic Web surface: `.well-known/agent-identity.json`,
  `agent-manifest.json`, `runtime.js`,
- **dual-tier mode toggle**: Tier 1 (domain-anchored identity) vs Tier 2
  (self-certifying `did:key` identity),
- a **capability selector**: read-only `search`/`quote`/`summarize` and
  human-consent `checkout`,
- signed outbound calls (Ed25519) through the bounded SDK with a consent gate,
- **interactive merchant consent iframe**: on a Tier 2 `checkout` `403
  CONSENT_REQUIRED`, the caller opens the provider's `consent_url` in a modal
  iframe, listens for `tls-agent-gate:delegated` postMessage, attaches
  `X-Agent-Delegation`, and automatically retries,
- `X-Agent-*` header inspection via the Trust Inspector,
- a **caller tool-call history** persisted in `localStorage` (tier, capability,
  status, verified, delegated).

## Deploy to Vercel

1. Push this folder as its own project (or `vercel --cwd examples/showcase-caller`).
2. `vercel.json` sets `outputDirectory: "public"` — no build step.
3. Replace placeholder domains in `public/.well-known/agent-identity.json` and
   `public/agent-manifest.json` with your real domain, and regenerate keys:
   ```bash
   node ../../packages/cli/dist/esm/cli.js keygen --out ./public --domain YOUR-DOMAIN
   ```
   The `dev-key.json` shipped here is a demo-only private key.

## Local preview

```bash
npm start   # http://localhost:4273
```

> `public/dev-key.json` is served for demo purposes only — never ship this
> pattern to production.
