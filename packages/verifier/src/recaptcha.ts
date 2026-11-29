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

const DEFAULT_SITEVERIFY_URL = 'https://www.google.com/recaptcha/api/siteverify';

export async function verifyRecaptchaToken(
  token: string | undefined,
  options: RecaptchaOptions = {},
): Promise<RecaptchaVerification> {
  const secret = options.secret?.trim();
  if (!secret) {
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

/** Normalize a hostname for comparison (drop port + lowercase). */
export function normalizeCaptchaHostname(hostname: string): string {
  const clean = hostname.trim().toLowerCase();
  return clean.includes(':') ? clean.split(':')[0]! : clean;
}

/** Reason why a captcha gate rejected a request. */
export type CaptchaFailureReason =
  | 'missing-token'
  | 'verify-failed'
  | 'low-score'
  | 'action-mismatch'
  | 'hostname-mismatch';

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
export async function enforceCaptchaHeader(
  headers: Record<string, string | string[] | undefined>,
  options: RecaptchaOptions = {},
): Promise<CaptchaDecision> {
  if (!options.secret?.trim()) return { ok: true, devMode: true };

  const raw = headers['x-captcha-token'] ?? headers['X-Captcha-Token'];
  const token = Array.isArray(raw) ? raw[0] : raw;
  if (!token) return { ok: false, reason: 'missing-token' };

  const v = await verifyRecaptchaToken(token, options);
  if (!v.ok) return { ok: false, reason: 'verify-failed', raw: v.detail };

  const detail = v.detail ?? {};
  if (typeof options.minScore === 'number' && typeof detail.score === 'number' && detail.score < options.minScore) {
    return { ok: false, reason: 'low-score', raw: detail };
  }
  // v2 checkbox tokens do not carry `action`; only enforce when the token
  // actually reports an action (i.e. v3 secret tokens).
  if (options.expectedAction !== undefined && typeof detail.action === 'string' && detail.action !== options.expectedAction) {
    return { ok: false, reason: 'action-mismatch', raw: detail };
  }
  if (options.expectedHostname !== undefined && typeof detail.hostname === 'string') {
    if (normalizeCaptchaHostname(detail.hostname) !== normalizeCaptchaHostname(options.expectedHostname)) {
      return { ok: false, reason: 'hostname-mismatch', raw: detail };
    }
  }
  return { ok: true, raw: detail };
}
