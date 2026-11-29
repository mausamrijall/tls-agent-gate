# Showcase Caller (Vercel static landing)

A minimal, self-contained landing page for the **caller** side of the
`tls-agent-gate` showcase — dual-tier (Tier 1 domain + Tier 2 did:key) with
interactive human-consent delegation.

## What it demonstrates

- static Open Agentic Web surface: `.well-known/agent-identity.json`,
  `agent-manifest.json`, `runtime.js`,
- **dual-tier mode toggle**: Tier 1 (domain-anchored identity) vs Tier 2
  (self-certifying `did:key` identity),
- **capability selector**: read-only `search`/`quote`/`summarize` and
  human-consent `checkout`,
- signed outbound calls (Ed25519) through the bounded SDK with a consent gate,
- **interactive consent**: on a Tier 2 `checkout` `403 CONSENT_REQUIRED`, the
  caller opens the provider's `/consent` URL in a modal iframe, listens for
  `tls-agent-gate:delegated` postMessage **and** polls
  `/api/consent/status?challenge_id=…` (fallback for mobile/web clients),
  then attaches `X-Agent-Delegation` and automatically retries,
- `X-Agent-*` header inspection via the Trust Inspector,
- **bot detection:** the caller loads invisible reCAPTCHA v3
  (`RECAPTCHA_SITE_KEY` constant at top of `app.js`; empty = dev mode) and
  attaches `X-Captcha-Token` to every capability call so the provider can gate
  bots,
- **caller tool-call history** in `localStorage` (tier, capability, status,
  verified, delegated).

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

## Host on a separate Vercel account/domain

The caller and provider are independent folders — deploy them to **different
Vercel accounts/domains**:

```bash
node scripts/retarget-showcase.mjs \
  --caller-domain caller.mydomain.dev \
  --provider-domain agent.mydomain.dev
vercel --cwd examples/showcase-caller    # account A (static)
vercel --cwd examples/showcase-provider  # account B (serverless)
```

The retarget script rewrites the placeholder domains across both folders
(identity/manifest JSON, caller provider-URL default, provider handler
`ENTRY`/merchant label). Then set `RECAPTCHA_SITE_KEY`/`SECRET_KEY` on the
provider, and the caller will target the provider domain automatically.
