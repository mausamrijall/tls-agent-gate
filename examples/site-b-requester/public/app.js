/**
 * Site B requester app — uses the tls-agent-gate browser runtime + SDK.
 *
 * Every outbound capability request is routed through the Bounded Agent
 * (SDK): allowlist-checked (origin), signed with X-Agent-* headers, and
 * audited — Site B never executes or fetches code from Site A; it only
 * calls A's declared, verified endpoints.
 */
import {
  AgentRuntime,
  PromptConsentGate,
  TrustInspector,
  clearLlmConfig,
  configureLlm,
  loadLlmConfig,
  saveLlmConfig,
} from '/vendor/@tls-agent-gate/browser/index.js';
import { createBoundedAgent } from '/vendor/@tls-agent-gate/sdk/index.js';

const STATUS = document.querySelector('#status');
const RESULT = document.querySelector('#result');
const CALL_BTN = document.querySelector('#call');
const INSPECTOR_EL = document.querySelector('#inspector');
const SDK_RESULT = document.querySelector('#sdk-result');
const SDK_AUDIT = document.querySelector('#sdk-audit');

function setStatus(text, ok = true) {
  STATUS.textContent = text;
  STATUS.style.background = ok ? '#ecfdf5' : '#fef2f2';
  STATUS.style.color = ok ? '#065f46' : '#991b1b';
  STATUS.style.borderColor = ok ? '#a7f3d0' : '#fecaca';
}

const manifest = {
  schemaVersion: 'agent-manifest-v1',
  agent: `http://${location.host}/agent`,
  name: 'Active Requester Site (B)',
  description: 'Demonstrates calling a peer agent behind the tls-agent-gate verifier.',
  version: '1.0.0',
  capabilities: [
    { id: 'search', name: 'Search' },
    { id: 'quote', name: 'Quote' },
  ],
};

let runtime = null;
let bounded = null;
let manifestText = '';

function renderAudits() {
  if (!bounded) return;
  const events = bounded.auditTrail();
  if (events.length === 0) return;
  SDK_AUDIT.textContent = events
    .map((e) => {
      const reason = e.reason ? ` reason=${e.reason}` : '';
      return `#${e.seq} ${e.action} kind=${e.kind} subject=${e.subject}${reason} hash=${e.hash.slice(0, 10)}…`;
    })
    .join('\n');
}

async function bootstrap() {
  try {
    setStatus('booting runtime…');
    const keyResp = await fetch('/dev-key.json');
    if (!keyResp.ok) throw new Error(`dev-key fetch failed: HTTP ${keyResp.status}`);
    const privateKeyJwk = await keyResp.json();

    const manifestResp = await fetch('/agent-manifest.json');
    manifestText = await manifestResp.text();

    const inspector = new TrustInspector();
    runtime = await AgentRuntime.create({
      identityUrl: `http://${location.host}/.well-known/agent-identity.json`,
      manifestUrl: `http://${location.host}/agent-manifest.json`,
      manifest,
      manifestText,
      privateKeyJwk,
      consentGate: new PromptConsentGate(),
      requireConsent: true,
    });

    window.__inspector = inspector;
    inspector.renderInto(INSPECTOR_EL);

    // ---- Bounded Agent (SDK) ----------------------------------------
    const gate = new PromptConsentGate();
    bounded = await createBoundedAgent({
      agentId: 'site-b-requester',
      manifest,
      identitySigner: {
        identityUrl: runtime.identityUrl,
        keyId: runtime.agentKeyId,
        algorithm: 'Ed25519',
        manifestSha256: runtime.manifestSha256Hex,
        sign: (req) => runtime.signOutboundRequest(req.url, req.method, req.body),
      },
      policy: {
        allowedTools: [
          {
            name: 'search',
            argSchema: {
              type: 'object',
              properties: { q: { type: 'string' } },
              required: ['q'],
              additionalProperties: false,
            },
          },
        ],
        allowedCommands: ['status'],
        allowedOrigins: ['http://localhost:4173', 'http://127.0.0.1:4173'],
        allowLocalAgents: true,
        maxCallsPerTurn: 20,
        maxStepsPerTurn: 100,
        maxPayloadBytes: 4096,
        executionTimeoutMs: 8000,
        dataRedactionRules: [{ pattern: /token/i }],
        requireConsentFor: [{ type: 'cross-site' }],
      },
      tools: [
        {
          name: 'search',
          description: 'Search (local demo tool)',
          executor: (args) => ({ ok: true, tool: 'search', q: args.q }),
        },
      ],
      commands: {
        status: () => ({ up: true, agent: manifest.name }),
      },
      onConsentRequired: async (req) => {
        const origin = req.origin ? new URL(req.origin).host : 'local';
        return gate.requestApproval({
          targetDomain: origin,
          capabilityIds: req.action.kind === 'agent-call' ? req.action.caps : undefined,
          description: req.action.kind === 'agent-call' ? 'SDK agent cross-site call' : `SDK ${req.action.kind}: ${req.subject}`,
        });
      },
      onAuditEvent: async (e) => {
        // Reflect in the in-page feed AND persist server-side so tool /
        // capability executions + denials are logged on the requester.
        renderAudits();
        try {
          await fetch('/debug/audits', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              seq: e.seq,
              at: e.at,
              agentId: e.agentId,
              action: e.action,
              kind: e.kind,
              subject: e.subject,
              policyDecision: e.policyDecision,
              reason: e.reason ?? null,
              signatureKid: e.signatureKid ?? null,
              manifestSha256: e.manifestSha256 ?? null,
            }),
          });
        } catch {
          // Server-side mirror is best-effort; never block the agent flow.
        }
      },
    });

    // Load the server-side log into the panel.
    refreshServerLog();

    renderAudits();
    setStatus('ready — runtime + bounded agent booted');
    CALL_BTN.disabled = false;
  } catch (err) {
    setStatus(`bootstrap failed: ${err instanceof Error ? err.message : String(err)}`, false);
  }
}

CALL_BTN.addEventListener('click', async () => {
  if (!bounded) return;
  CALL_BTN.disabled = true;
  setStatus('calling provider (bounded agent)…');
  try {
    const target = new URL(document.querySelector('#target-url').value.trim());
    const result = await bounded.callAgent(
      { baseUrl: target.origin, path: target.pathname + target.search },
      { method: 'GET', caps: ['search'] },
    );
    RESULT.textContent = JSON.stringify(result, null, 2);
    renderAudits();
    if (!result.ok) {
      // Denied at the boundary (e.g. ERR_ORIGIN_BLOCKED) — nothing was sent.
      setStatus(`blocked by SDK boundary: ${result.reason ?? 'denied'}`, false);
      return;
    }
    const v = result.value;
    setStatus(v.verifiedByTarget ? `verified by provider — HTTP ${v.status} (${v.verifiedByTarget.domain})` : `HTTP ${v.status} (unverified response)`, v.ok);
  } catch (err) {
    RESULT.textContent = String(err);
    setStatus('call error', false);
  } finally {
    CALL_BTN.disabled = false;
  }
});

document.querySelector('#sdk-allowed').addEventListener('click', async () => {
  const r = await bounded.callAgent(
    { baseUrl: 'http://localhost:4173', path: '/api/agent/search?q=sdk' },
    { method: 'GET', caps: ['search'] },
  );
  SDK_RESULT.textContent = JSON.stringify({ ok: r.ok, decision: r.decision, reason: r.reason ?? null, value: r.value }, null, 2);
  renderAudits();
});

document.querySelector('#sdk-denied-tool').addEventListener('click', async () => {
  const r = await bounded.runTool('remove_all', {});
  SDK_RESULT.textContent = JSON.stringify({ ok: r.ok, decision: r.decision, reason: r.reason, audit: r.audit && { action: r.audit.action, subject: r.audit.subject, reason: r.audit.reason } }, null, 2);
  renderAudits();
});

document.querySelector('#sdk-denied-origin').addEventListener('click', async () => {
  const r = await bounded.callAgent({ baseUrl: 'https://evil.invalid', path: '/admin' });
  SDK_RESULT.textContent = JSON.stringify({ ok: r.ok, decision: r.decision, reason: r.reason, audit: r.audit && { action: r.audit.action, subject: r.audit.subject, reason: r.audit.reason } }, null, 2);
  renderAudits();
});

// ---- Requester execution log (server-side mirror) ------------------------
const SERVER_LOG_EL = document.querySelector('#server-log');

async function refreshServerLog() {
  try {
    const res = await fetch('/debug/audits');
    if (!res.ok) return;
    const audits = await res.json();
    if (!Array.isArray(audits)) return;
    SERVER_LOG_EL.textContent = audits.length
      ? audits
          .map((e) => `#${e.seq} ${e.action} kind=${e.kind} subject=${e.subject}${e.reason ? ` reason=${e.reason}` : ''}`)
          .join('\n')
      : '(no events logged yet)';
  } catch {
    SERVER_LOG_EL.textContent = '(server log unavailable)';
  }
}

document.querySelector('#server-log-refresh')?.addEventListener('click', refreshServerLog);
setInterval(refreshServerLog, 5000);

// ---- Optional LLM / BYOK config UI -------------------------------------
const LLM_PROVIDER = document.querySelector('#llm-provider');
const LLM_MODEL = document.querySelector('#llm-model');
const LLM_KEY = document.querySelector('#llm-key');
const LLM_PROMPT = document.querySelector('#llm-prompt');
const LLM_OUTPUT = document.querySelector('#llm-output');

function populateLlmFields() {
  const cfg = loadLlmConfig();
  if (!cfg) return;
  LLM_PROVIDER.value = cfg.provider;
  LLM_MODEL.value = cfg.model;
  LLM_KEY.value = cfg.apiKey ?? '';
}

document.querySelector('#llm-save').addEventListener('click', () => {
  saveLlmConfig({
    provider: LLM_PROVIDER.value,
    model: LLM_MODEL.value.trim(),
    apiKey: LLM_KEY.value.trim(),
  });
  LLM_OUTPUT.textContent = 'Key saved to sessionStorage (this tab only).';
});

document.querySelector('#llm-clear').addEventListener('click', () => {
  clearLlmConfig();
  LLM_KEY.value = '';
  LLM_OUTPUT.textContent = 'Saved key cleared.';
});

document.querySelector('#llm-run').addEventListener('click', async () => {
  const cfg = loadLlmConfig();
  if (!cfg || !cfg.apiKey) {
    LLM_OUTPUT.textContent = 'No API key configured — save one first.';
    return;
  }
  try {
    LLM_OUTPUT.textContent = 'completing…';
    const llm = configureLlm(cfg, window.__inspector);
    const { text } = await llm.complete(LLM_PROMPT.value.trim() || 'Hello');
    LLM_OUTPUT.textContent = text;
  } catch (err) {
    LLM_OUTPUT.textContent = `LLM error: ${err instanceof Error ? err.message : String(err)}`;
  }
});

populateLlmFields();
bootstrap();
