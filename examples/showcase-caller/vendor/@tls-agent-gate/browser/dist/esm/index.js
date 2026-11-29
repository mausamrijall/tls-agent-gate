/**
 * @tls-agent-gate/browser — browser runtime for the Open Agentic Web.
 *
 * Includes the sandboxed WebWorker fetcher, consent gate, Trust Inspector,
 * BYOK LLM helper, and the AgentRuntime that signs outbound X-Agent-*
 * requests.
 */
export * from "./sanitize.js";
export * from "./consent.js";
export * from "./trust-inspector.js";
export * from "./byok.js";
export * from "./worker.js";
export * from "./agent-runtime.js";
//# sourceMappingURL=index.js.map