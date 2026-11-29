/**
 * Sensitive-field redaction. Used before outbound calls and before anything
 * is written to the audit trail so secrets never leave the boundary.
 */
import type { RedactionRule } from './policy.ts';
/** Redact a value recursively according to the supplied rules. */
export declare function redactValue(value: unknown, rules: RedactionRule[], depth?: number): unknown;
/** Redact a plain object (used for headers/payloads/audit detail). */
export declare function redactObject(obj: Record<string, unknown>, rules: RedactionRule[]): Record<string, unknown>;
//# sourceMappingURL=redact.d.ts.map