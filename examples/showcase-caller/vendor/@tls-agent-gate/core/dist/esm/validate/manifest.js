/**
 * Runtime validation for agent manifests.
 */
import agentManifestSchemaJson from '../schemas/agent-manifest.schema.json' with { type: 'json' };
import { validateSchema } from "./miniSchema.js";
export const agentManifestSchema = agentManifestSchemaJson;
/** Validate a manifest against the agent-manifest JSON Schema. */
export function validateManifest(doc) {
    return validateSchema(doc, agentManifestSchema);
}
/** Type guard that also performs full validation. */
export function isAgentManifest(doc) {
    return validateManifest(doc).valid;
}
/** Return the capability ids advertised in a manifest. */
export function listCapabilityIds(manifest) {
    return manifest.capabilities.map((c) => c.id);
}
//# sourceMappingURL=manifest.js.map