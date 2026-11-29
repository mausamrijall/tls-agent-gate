import { type VerificationResult, type VerifyOptions } from '../types.ts';
export type NodeHandler = (req: unknown, res: unknown, next: (err?: unknown) => void) => void;
export interface NodeMiddlewareOptions extends VerifyOptions {
    /** Called after successful verification (before next()). */
    onVerified?: (req: Record<string, unknown>, result: VerificationResult) => void;
}
/**
 * Express/Connect-style middleware. Mount after a raw body parser.
 */
export declare function createVerifierMiddleware(options?: NodeMiddlewareOptions): NodeHandler;
export { VerificationError, VerificationErrorCode } from '../types.ts';
//# sourceMappingURL=node.d.ts.map