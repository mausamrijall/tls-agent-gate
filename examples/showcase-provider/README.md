# Showcase Provider (Vercel serverless landing)

A minimal, self-contained landing page for the **provider/agent** side of the
`tls-agent-gate` showcase. It verifies incoming signed caller requests and
executes dummy capabilities, logging every caller tool call.

## What it demonstrates

- `api/agent/[cap].mjs` — serverless verification of `X-Agent-Identity` +
  `X-Agent-Signature` (signature mode; token mode available via
  `allowCapabilityTokens`), then bounded execution of a dummy capability
  (`search` / `quote` / `summarize`),
- success response with `X-Verified-Agent` + `X-Agent-Manifest` +
  `Access-Control-Expose-Headers: X-Agent-Identity, X-Agent-Manifest, X-Verified-Agent`,
- `api/toolcalls.mjs` — JSON log of incoming verified caller tool calls
  (caller domain, capability, auth method, timestamp). Landing page polls it
  every 3s.

## Deploy to Vercel

1. Deploy this folder as its own project (`vercel --cwd examples/showcase-provider`).
2. The `api/` directory is auto-detected as serverless functions (Node ≥ 22).
3. `vendor/` contains the built `core` / `verifier` / `sdk` packages with
   rewritten relative imports, so no monorepo resolution is needed.
4. Point the caller's **provider base URL** at your deployed domain. The
   caller must host its identity at the URL in its `X-Agent-Identity`.

## Local preview

The API handler can be exercised directly:

```bash
node smoke-handler.mjs   # (dev-only harness; not shipped)
```

Or run the caller + this API locally against each other for a full flow.
