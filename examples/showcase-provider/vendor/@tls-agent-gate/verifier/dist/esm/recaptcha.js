const DEFAULT_SITEVERIFY_URL = 'https://www.google.com/recaptcha/api/siteverify';
export async function verifyRecaptchaToken(token, options = {}) {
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
        const json = (await res.json().catch(() => ({})));
        return { ok: json.success === true, detail: json };
    }
    catch {
        return { ok: false, detail: { success: false, error_codes: ['network-error'] } };
    }
}
/** Normalize a hostname for comparison (drop port + lowercase). */
export function normalizeCaptchaHostname(hostname) {
    const clean = hostname.trim().toLowerCase();
    return clean.includes(':') ? clean.split(':')[0] : clean;
}
/**
 * Enforce a captcha gate against a request header map. Returns
 * `{ ok: true, devMode: true }` when no secret is configured; otherwise a
 * 403-worthy decision with a machine-readable reason.
 */
export async function enforceCaptchaHeader(headers, options = {}) {
    if (!options.secret?.trim())
        return { ok: true, devMode: true };
    const raw = headers['x-captcha-token'] ?? headers['X-Captcha-Token'];
    const token = Array.isArray(raw) ? raw[0] : raw;
    if (!token)
        return { ok: false, reason: 'missing-token' };
    const v = await verifyRecaptchaToken(token, options);
    if (!v.ok)
        return { ok: false, reason: 'verify-failed', raw: v.detail };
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
//# sourceMappingURL=recaptcha.js.map