#!/usr/bin/env node
/**
 * Retarget the showcase folders to real Vercel domains.
 *
 * The generated showcases use placeholder domains:
 *   - caller:  caller-showcase.vercel.app
 *   - provider: showcase-provider.vercel.app
 *
 * This script replaces them everywhere they appear (identity/manifest JSON,
 * caller default provider URL, provider handler ENTRY/merchant label, consent
 * page defaults) so you can deploy the two folders to two separate Vercel
 * accounts/domains.
 *
 * Usage:
 *   node scripts/retarget-showcase.mjs --caller-domain caller.mydomain.dev \
 *       --provider-domain agent.mydomain.dev
 *
 * Options:
 *   --caller-domain  <domain>  caller's real domain (no scheme)
 *   --provider-domain <domain>  provider's real domain (no scheme)
 *   --dry-run                  print planned replacements without writing
 */
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(fileURLToPath(new URL('.', import.meta.url)), '..');
const CALLER = join(ROOT, 'examples', 'showcase-caller');
const PROVIDER = join(ROOT, 'examples', 'showcase-provider');

const PLACEHOLDER_CALLER = 'caller-showcase.vercel.app';
const PLACEHOLDER_PROVIDER = 'showcase-provider.vercel.app';

function parseArgs(argv) {
  const out = { caller: '', provider: '', dry: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--caller-domain') out.caller = (argv[++i] ?? '').replace(/^https?:\/\//, '').replace(/\/$/, '');
    else if (a === '--provider-domain') out.provider = (argv[++i] ?? '').replace(/^https?:\/\//, '').replace(/\/$/, '');
    else if (a === '--dry-run') out.dry = true;
  }
  return out;
}

function patchFile(rel, from, to, dry) {
  const full = join(ROOT, rel);
  let text;
  try {
    text = readFileSync(full, 'utf8');
  } catch {
    return;
  }
  if (!text.includes(from)) return;
  const next = text.split(from).join(to);
  if (dry) {
    console.log(`  [dry-run] ${rel}: ${from} → ${to}`);
  } else {
    writeFileSync(full, next);
    console.log(`  patched ${rel}`);
  }
}

const { caller, provider, dry } = parseArgs(process.argv.slice(2));
if (!caller && !provider) {
  console.error('Provide at least one of --caller-domain / --provider-domain');
  process.exit(2);
}

console.log(dry ? 'dry-run (no writes):' : 'patching showcases:');

const callerTarget = caller || PLACEHOLDER_CALLER;
const providerTarget = provider || PLACEHOLDER_PROVIDER;

// Caller folder.
patchFile('examples/showcase-caller/public/.well-known/agent-identity.json', PLACEHOLDER_CALLER, callerTarget, dry);
patchFile('examples/showcase-caller/public/agent-manifest.json', PLACEHOLDER_CALLER, callerTarget, dry);
patchFile('examples/showcase-caller/public/index.html', PLACEHOLDER_PROVIDER, providerTarget, dry);
patchFile('examples/showcase-caller/public/app.js', PLACEHOLDER_PROVIDER, providerTarget, dry);

// Provider folder.
patchFile('examples/showcase-provider/public/.well-known/agent-identity.json', PLACEHOLDER_PROVIDER, providerTarget, dry);
patchFile('examples/showcase-provider/public/.well-known/agent-manifest.json', PLACEHOLDER_PROVIDER, providerTarget, dry);
patchFile('examples/showcase-provider/public/agent-manifest.json', PLACEHOLDER_PROVIDER, providerTarget, dry);
patchFile('examples/showcase-provider/public/index.html', PLACEHOLDER_PROVIDER, providerTarget, dry);
patchFile('examples/showcase-provider/public/consent.html', PLACEHOLDER_PROVIDER, providerTarget, dry);
patchFile('examples/showcase-provider/public/consent.html', PLACEHOLDER_PROVIDER, providerTarget, dry);

// Handler + API files.
for (const f of readdirSync(join(PROVIDER, 'api', 'agent'))) {
  patchFile(`examples/showcase-provider/api/agent/${f}`, PLACEHOLDER_PROVIDER, providerTarget, dry);
}
for (const f of readdirSync(join(PROVIDER, 'api', 'consent'))) {
  patchFile(`examples/showcase-provider/api/consent/${f}`, PLACEHOLDER_PROVIDER, providerTarget, dry);
}
patchFile('examples/showcase-provider/api/toolcalls.mjs', PLACEHOLDER_PROVIDER, providerTarget, dry);

console.log('\nNext steps:');
console.log('  1. Deploy examples/showcase-caller → Vercel account A (static).');
console.log('  2. Deploy examples/showcase-provider → Vercel account B (serverless).');
console.log('  3. Provider env: RecAPTCHA_SITE_KEY / RECAPTCHA_SECRET_KEY.');
console.log('  4. Point caller UI provider URL at the provider domain (done above).');
console.log('  5. Regenerate keys if you prefer (tls-agent-gate keygen --domain …).');
