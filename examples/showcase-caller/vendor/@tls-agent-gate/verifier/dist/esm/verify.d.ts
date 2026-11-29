import { type VerificationResult, type VerifierRequest, type VerifyOptions } from './types.ts';
export declare function verifyAgentRequest(req: VerifierRequest, opts?: VerifyOptions): Promise<VerificationResult>;
/** Format the response-side manifest header for echoing back to the caller. */
export declare function formatResponseManifestHeader(manifest: NonNullable<VerificationResult['manifest']>): string;
//# sourceMappingURL=verify.d.ts.map