/**
 * Runtime validation for agent identity documents.
 */
import agentIdentitySchemaJson from '../schemas/agent-identity.schema.json' with { type: 'json' };
import { validateSchema } from "./miniSchema.js";
export const agentIdentitySchema = agentIdentitySchemaJson;
/** Validate an identity document against the agent-identity JSON Schema. */
export function validateIdentityDocument(doc) {
    return validateSchema(doc, agentIdentitySchema);
}
/** Type guard that also performs full validation. */
export function isAgentIdentityDocument(doc) {
    return validateIdentityDocument(doc).valid;
}
/** Extract the primary (and optional secondary) public key info for a kid. */
export function findKeyById(doc, kid) {
    for (const key of [doc.keys.primary, doc.keys.secondary]) {
        if (key && key.kid === kid) {
            return { alg: key.alg, publicKeyJwk: key.publicKeyJwk };
        }
    }
    return null;
}
//# sourceMappingURL=identity.js.map