/**
 * Server-side reCAPTCHA verification (Google siteverify) — v2 & v3.
 *
 * Supports both checkbox (v2) and invisible/score (v3) flows. When
 * `RECAPTCHA_SECRET_KEY` is configured, capability/action requests must carry
 * a valid reCAPTCHA token; without a secret (local/dev) verification is
 * bypassed so the flow stays testable.
 *
 * Extra v3 checks are optional and composable:
 *   - minScore        → token score must be >= threshold (robot detection)
 *   - expectedAction   → token.action must equal the expected action name
 *   - expectedHostname → token.hostname must match (strip port)
 */
export interface RecaptchaOptions {
    secret?: string;
    minScore?: number;
    expectedAction?: string;
    expectedHostname?: string;
    fetchImpl?: typeof fetch;
    siteVerifyUrl?: string;
}
export interface RecaptchaVerification {
    ok: boolean;
    devMode?: boolean;
    /** Raw Google siteverify response (when the API was called). */
    detail?: Record<string, unknown>;
}
export declare function verifyRecaptchaToken(token: string | undefined, options?: RecaptchaOptions): Promise<RecaptchaVerification>;
/** Normalize a hostname for comparison (drop port + lowercase). */
export declare function normalizeCaptchaHostname(hostname: string): string;
/** Reason why a captcha gate rejected a request. */
export type CaptchaFailureReason = 'missing-token' | 'verify-failed' | 'low-score' | 'action-mismatch' | 'hostname-mismatch';
export interface CaptchaDecision {
    ok: boolean;
    reason?: CaptchaFailureReason;
    devMode?: boolean;
    raw?: Record<string, unknown>;
}
/**
 * Enforce a captcha gate against a request header map. Returns
 * `{ ok: true, devMode: true }` when no secret is configured; otherwise a
 * 403-worthy decision with a machine-readable reason.
 */
export declare function enforceCaptchaHeader(headers: Record<string, string | string[] | undefined>, options?: RecaptchaOptions): Promise<CaptchaDecision>;
//# sourceMappingURL=recaptcha.d.ts.map