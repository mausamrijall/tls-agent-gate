const DEFAULT_SITEVERIFY_URL = 'https://www.google.com/recaptcha/api/siteverify';
/** Verify a reCAPTCHA response token server-side. */
export async function verifyRecaptchaToken(token, options = {}) {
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
        const json = (await res.json().catch(() => ({})));
        return { ok: json.success === true, detail: json };
    }
    catch {
        return { ok: false, detail: { success: false, error_codes: ['network-error'] } };
    }
}
//# sourceMappingURL=recaptcha.js.map