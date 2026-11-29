# Showcase Provider (Vercel serverless landing)

A minimal, self-contained landing page for the **provider/agent** side of the
`tls-agent-gate` showcase — dual-tier verification and **server-hosted human
consent with reCAPTCHA**.

## What it demonstrates

- **Public discovery** — `agent-manifest.json` and `/.well-known/agent-manifest.json`
  are served without auth, advertising capabilities; `checkout` is marked
  `requires_human_consent_for_tier2: true` + `requires_recaptcha: true`.
- `api/agent/[cap].mjs` — authenticated `GET/POST /api/agent/{capability}`:
  - **Tier 1** (`https://…`): `.well-known` identity fetch + signature verify.
  - **Tier 2** (`did:key:…`): self-certifying key decode + signature verify
    (no outbound fetch). Read-only caps (`search`, `quote`, `summarize`) are
    allowed immediately (rate-limited per key); `checkout` requires consent →
    `403 CONSENT_REQUIRED { challenge_id, consent_url, expires_in }`.
  - **Delegated retry** with `X-Agent-Delegation` → `200` + `X-Verified-Tier:
    tier2-delegated` (token bound to agent_id + capability + payload_sha256,
    single-use nonce).
- **Server-hosted consent**: `public/consent.html` (`/consent`, hosted on the
  provider's own domain) shows the action summary, `challenge_id`, expiry
  timer, and a **reCAPTCHA widget** (`RECAPTCHA_SITE_KEY`); on approval it
  calls `api/consent/verify` which verifies the token server-side with Google
  (`RECAPTCHA_SECRET_KEY`), mints the payload-bound delegation token, and
  dispatches it via `postMessage`. Clients without a custom SDK can also poll
  `api/consent/status?challenge_id=…` to complete the flow.
- Success responses include `X-Verified-Agent`, `X-Agent-Manifest`, and
  `Access-Control-Expose-Headers: X-Agent-Identity, X-Agent-Manifest, X-Verified-Agent, X-Verified-Tier`.
- `api/toolcalls.mjs` logs verified caller tool calls distinguishing Tier 1 /
  Tier 2 + delegated; landing page polls it every 3s.

## Environment (Vercel)

| Var | Purpose |
| --- | --- |
| `RECAPTCHA_SITE_KEY` | reCAPTCHA widget on `/consent` (v2 checkbox). |
| `RECAPTCHA_SECRET_KEY` | Server-side Google siteverify for both the consent page **and** the capability bot gate. When unset (dev) both are bypassed. |
| `RECAPTCHA_MIN_SCORE` | Optional v3 threshold (default none). Tokens below this score → `403 ERR_CAPTCHA_FAILED`. |
| `SUPABASE_URL` / `SUPABASE_ANON_KEY` | Optional Supabase (PostgREST) credentials. When set, the tool-call log persists across function instances into the `public.toolcalls` table (create it first — see `supabase/toolcalls.sql`). |
| `VERCEL_KV_REST_API_URL` / `VERCEL_KV_REST_API_TOKEN` | Optional Vercel KV (Upstash REST) credentials (fallback when Supabase is unset). |

**Bot detection on capability calls:** when `RECAPTCHA_SECRET_KEY` is set, every
`/api/agent/{capability}` call must include an `X-Captcha-Token` header
(invisible reCAPTCHA v3, action `agent_call`, expected hostname = provider
domain). Missing header → `403 ERR_CAPTCHA_REQUIRED`; failed/score/action/
hostname mismatch → `403 ERR_CAPTCHA_FAILED`.

## Deploy to Vercel

1. Deploy this folder as its own project (`vercel --cwd examples/showcase-provider`).
2. `api/` is auto-detected as serverless functions (Node ≥ 22).
3. `vendor/` contains built `core`/`verifier`/`sdk` packages with rewritten
   relative imports — no monorepo resolution needed.
4. Set `RECAPTCHA_*` env vars and point the caller's provider URL here.

## Host on a separate Vercel account/domain

The caller and provider are independent folders — deploy them to **different
Vercel accounts/domains**:

```bash
node scripts/retarget-showcase.mjs \
  --caller-domain caller.mydomain.dev \
  --provider-domain agent.mydomain.dev
vercel --cwd examples/showcase-provider  # account B (serverless)
vercel --cwd examples/showcase-caller    # account A (static)
```

Set `RECAPTCHA_SITE_KEY` / `RECAPTCHA_SECRET_KEY` in the provider project's
environment.

## Feature tests

```bash
npm run test --workspace showcase-provider   # 9 dual-tier/consent/recaptcha checks
```
