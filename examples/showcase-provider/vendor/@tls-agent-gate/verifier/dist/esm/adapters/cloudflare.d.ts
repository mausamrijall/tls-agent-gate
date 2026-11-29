import { type VerificationResult, type VerifierRequest, type VerifyOptions } from '../types.ts';
export type CloudflareEnv = Record<string, unknown>;
export type CloudflareContext = {
    waitUntil?: (p: Promise<unknown>) => void;
};
/** Convert a Worker `Request` into the normalized `VerifierRequest`. */
export declare function toCloudflareVerifierRequest(request: Request): Promise<VerifierRequest>;
/** Verify a Worker request. Returns the normalized request + result on success. */
export declare function verifyCloudflareRequest(request: Request, options?: VerifyOptions): Promise<{
    plain: VerifierRequest;
    result: VerificationResult;
}>;
type WorkerHandler = (request: Request, env: CloudflareEnv, ctx: CloudflareContext, verified?: VerificationResult) => Response | Promise<Response>;
/** Wrap a worker handler with verification. Handler receives the verified result. */
export declare function createCloudflareHandler(handler: WorkerHandler, options?: VerifyOptions): WorkerHandler;
export { VerificationError, VerificationErrorCode } from '../types.ts';
//# sourceMappingURL=cloudflare.d.ts.map