/**
 * Server-side reCAPTCHA verification (Google siteverify).
 *
 * When `RECAPTCHA_SECRET_KEY` is configured, consent approvals must include a
 * valid reCAPTCHA token. If no secret is configured (local/dev), verification
 * is bypassed so the flow remains testable — but the provider should always
 * set the secret in production.
 */
export interface RecaptchaVerification {
    ok: boolean;
    /** Dev bypass (no secret configured). */
    devMode?: boolean;
    /** Raw Google response (when the API was called). */
    detail?: Record<string, unknown>;
}
export interface VerifyRecaptchaOptions {
    /** Google reCAPTCHA secret key. Empty/undefined → dev bypass. */
    secret?: string;
    /** Override fetch (tests / edge). */
    fetchImpl?: typeof fetch;
    /** Override the siteverify endpoint. */
    siteVerifyUrl?: string;
}
/** Verify a reCAPTCHA response token server-side. */
export declare function verifyRecaptchaToken(token: string | undefined, options?: VerifyRecaptchaOptions): Promise<RecaptchaVerification>;
//# sourceMappingURL=recaptcha.d.ts.map