import type { AgentIdentityDocument } from '../types.ts';
import { type SchemaObject, type ValidationResult } from './miniSchema.ts';
export declare const agentIdentitySchema: SchemaObject;
/** Validate an identity document against the agent-identity JSON Schema. */
export declare function validateIdentityDocument(doc: unknown): ValidationResult;
/** Type guard that also performs full validation. */
export declare function isAgentIdentityDocument(doc: unknown): doc is AgentIdentityDocument;
/** Extract the primary (and optional secondary) public key info for a kid. */
export declare function findKeyById(doc: AgentIdentityDocument, kid: string): {
    alg: string;
    publicKeyJwk: JsonWebKey;
} | null;
//# sourceMappingURL=identity.d.ts.map