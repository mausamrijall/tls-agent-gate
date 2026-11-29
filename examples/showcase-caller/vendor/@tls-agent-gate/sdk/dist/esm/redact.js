const DEFAULT_REPLACEMENT = '[REDACTED]';
function valueMatches(value, pattern) {
    return typeof pattern === 'string' ? value === pattern : pattern.test(value);
}
function keyMatches(key, pattern) {
    return typeof pattern === 'string' ? key.toLowerCase().includes(pattern.toLowerCase()) : pattern.test(key);
}
/** Redact a value recursively according to the supplied rules. */
export function redactValue(value, rules, depth = 0) {
    if (rules.length === 0)
        return value;
    if (depth > 12)
        return '[MAX_DEPTH]';
    if (value === null)
        return null;
    if (Array.isArray(value)) {
        return value.map((item) => redactValue(item, rules, depth + 1));
    }
    if (typeof value === 'object') {
        const out = {};
        for (const [key, val] of Object.entries(value)) {
            const matched = rules.find((r) => (r.targets ?? ['keys', 'values']).includes('keys') && keyMatches(key, r.pattern));
            if (matched) {
                // Key is sensitive → mask its whole value.
                out[key] = matched.replacement ?? DEFAULT_REPLACEMENT;
                continue;
            }
            out[key] = redactValue(val, rules, depth + 1);
        }
        return out;
    }
    if (typeof value === 'string') {
        let out = value;
        for (const rule of rules) {
            const targets = rule.targets ?? ['keys', 'values'];
            if (targets.includes('values') && valueMatches(out, rule.pattern)) {
                out = rule.replacement ?? DEFAULT_REPLACEMENT;
            }
        }
        return out;
    }
    return value;
}
/** Redact a plain object (used for headers/payloads/audit detail). */
export function redactObject(obj, rules) {
    return redactValue(obj, rules, 0);
}
//# sourceMappingURL=redact.js.map