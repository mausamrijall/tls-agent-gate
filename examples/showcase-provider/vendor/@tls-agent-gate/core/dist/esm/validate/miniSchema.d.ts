/**
 * A tiny, dependency-free JSON Schema validator that covers the subset of
 * draft-07 used by the tls-agent-gate schemas:
 *
 *   - $ref (to #/definitions or #/$defs within the same document)
 *   - type (object / array / string / number / integer / boolean / null)
 *   - properties / required / additionalProperties
 *   - items (single schema form)
 *   - enum / const
 *   - minLength / maxLength / pattern
 *   - minimum / maximum
 *   - format: uri, date-time, hostname, ipv4
 *
 * This intentionally keeps `packages/core` zero-dependency (no ajv) while
 * still giving the CLI and runtime validators real schema checking.
 */
export interface SchemaObject {
    $schema?: string;
    $id?: string;
    $ref?: string;
    type?: string | string[];
    required?: string[];
    properties?: Record<string, SchemaObject>;
    additionalProperties?: boolean | SchemaObject;
    items?: SchemaObject;
    minItems?: number;
    maxItems?: number;
    enum?: unknown[];
    const?: unknown;
    minLength?: number;
    maxLength?: number;
    pattern?: string;
    minimum?: number;
    maximum?: number;
    format?: string;
    definitions?: Record<string, SchemaObject>;
    $defs?: Record<string, SchemaObject>;
    [key: string]: unknown;
}
export interface ValidationError {
    /** Dot-separated path to the offending value, e.g. `keys.primary.alg`. */
    path: string;
    message: string;
}
export interface ValidationResult {
    valid: boolean;
    errors: ValidationError[];
}
/** Validate `value` against `schema` (draft-07 subset). */
export declare function validateSchema(value: unknown, schema: SchemaObject): ValidationResult;
export declare function isValid(value: unknown, schema: SchemaObject): boolean;
//# sourceMappingURL=miniSchema.d.ts.map