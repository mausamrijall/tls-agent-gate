/**
 * @tls-agent-gate/sdk — Bounded Agent Execution SDK.
 *
 * A default-deny capability & execution boundary for agents:
 *   - policy (allowlists, schemas, origins, budget, redaction, consent)
 *   - broker (intercepts every proposal before execution)
 *   - isolated runner (WebWorker sandbox w/ fallback)
 *   - immutable, hash-chained audit trail
 *   - core signer (X-Agent-* headers for signed remote agent calls)
 */
export * from "./policy.js";
export * from "./audit.js";
export * from "./redact.js";
export * from "./sanitize.js";
export * from "./runner.js";
export * from "./signer.js";
export * from "./broker.js";
export * from "./sdk.js";
//# sourceMappingURL=index.js.map