/**
 * @tls-agent-gate/core — protocol primitives for tls-agent-gate.
 *
 * Zero runtime dependencies. Runs in browsers, edge workers, and Node
 * via standard Web APIs.
 *
 * Submodules:
 *   - encoding / sha256  : bytes, hex, base64url, digests
 *   - crypto             : WebCrypto Ed25519 / P-256 keys, thumbprints, sign/verify
 *   - canonical          : deterministic payload that gets signed
 *   - headers            : X-Agent-* header codecs
 *   - validate           : JSON Schemas + runtime validators
 */
export * from "./types.js";
export * from "./encoding.js";
export * from "./sha256.js";
export * from "./crypto.js";
export * from "./canonical.js";
export * from "./headers.js";
export * from "./hostPolicy.js";
export * from "./capabilityToken.js";
export * from "./challenge.js";
export * from "./didkey.js";
export * from "./delegation.js";
export * from "./validate/miniSchema.js";
export * from "./validate/identity.js";
export * from "./validate/manifest.js";
//# sourceMappingURL=index.js.map