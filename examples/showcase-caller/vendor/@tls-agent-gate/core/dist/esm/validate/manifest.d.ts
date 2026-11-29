import type { AgentManifest } from '../types.ts';
import { type SchemaObject, type ValidationResult } from './miniSchema.ts';
export declare const agentManifestSchema: SchemaObject;
/** Validate a manifest against the agent-manifest JSON Schema. */
export declare function validateManifest(doc: unknown): ValidationResult;
/** Type guard that also performs full validation. */
export declare function isAgentManifest(doc: unknown): doc is AgentManifest;
/** Return the capability ids advertised in a manifest. */
export declare function listCapabilityIds(manifest: AgentManifest): string[];
//# sourceMappingURL=manifest.d.ts.map