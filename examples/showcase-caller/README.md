# Showcase Caller (Vercel static landing)

A minimal, self-contained landing page for the **caller** side of the
`tls-agent-gate` showcase. It signs dummy capability requests with the bounded
SDK and records every call locally.

## What it demonstrates

- static Open Agentic Web surface: `.well-known/agent-identity.json`,
  `agent-manifest.json`, `runtime.js`,
- a small **agent configuration UI** (provider base URL + dummy capability),
- signed outbound calls (Ed25519) through the bounded SDK with a consent gate,
- `X-Agent-*` header inspection via the Trust Inspector,
- a **caller tool-call history** persisted in `localStorage`.

## Deploy to Vercel

1. Push this folder as its own project (or use `vercel --cwd examples/showcase-caller`).
2. `vercel.json` already sets `outputDirectory: "public"` — no build step.
3. Replace the placeholder domain in `public/.well-known/agent-identity.json`
   (and `public/agent-manifest.json`) with your real domain:
   ```bash
   node ../../packages/cli/dist/esm/cli.js keygen --out ./public --domain YOUR-DOMAIN
   ```
   The `dev-key.json` shipped here is an *insecure showcase private key* —
   regenerate with `keygen` and keep the private key out of public repos for
   anything real.

## Local preview

```bash
npm start   # http://localhost:4273
```

> Private key (`public/dev-key.json`) is served for demo purposes only — never
> ship this pattern to production.
