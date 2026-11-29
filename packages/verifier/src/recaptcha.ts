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

const DEFAULT_SITEVERIFY_URL = 'https://www.google.com/recaptcha/api/siteverify';

/** Verify a reCAPTCHA response token server-side. */
export async function verifyRecaptchaToken(
  token: string | undefined,
  options: VerifyRecaptchaOptions = {},
): Promise<RecaptchaVerification> {
  const secret = options.secret?.trim();
  if (!secret) {
    // Dev mode: no secret configured — accept (provider must set it in prod).
    return { ok: true, devMode: true };
  }
  if (!token) {
    return { ok: false, detail: { success: false, error_codes: ['missing-input-response'] } };
  }

  const fetchImpl = options.fetchImpl ?? globalThis.fetch?.bind(globalThis);
  if (!fetchImpl) {
    return { ok: false, detail: { success: false, error_codes: ['no-fetch'] } };
  }

  try {
    const siteVerifyUrl = options.siteVerifyUrl ?? DEFAULT_SITEVERIFY_URL;
    const form = new URLSearchParams({ secret, response: token });
    const res = await fetchImpl(siteVerifyUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
    });
    const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    return { ok: json.success === true, detail: json };
  } catch {
    return { ok: false, detail: { success: false, error_codes: ['network-error'] } };
  }
}
