const SESSION_KEY = 'tls-agent-gate:llm';
export function saveLlmConfig(cfg) {
    if (typeof sessionStorage === 'undefined')
        return;
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(cfg));
}
export function loadLlmConfig() {
    if (typeof sessionStorage === 'undefined')
        return null;
    const raw = sessionStorage.getItem(SESSION_KEY);
    if (!raw)
        return null;
    try {
        return JSON.parse(raw);
    }
    catch {
        return null;
    }
}
export function clearLlmConfig() {
    if (typeof sessionStorage === 'undefined')
        return;
    sessionStorage.removeItem(SESSION_KEY);
}
function defaultEndpoint(cfg) {
    switch (cfg.provider) {
        case 'openai':
            return 'https://api.openai.com/v1/chat/completions';
        case 'anthropic':
            return 'https://api.anthropic.com/v1/messages';
        default:
            return cfg.baseUrl ?? '';
    }
}
/**
 * Create a `complete()` wrapper for the configured provider. `apiKey` may
 * be passed explicitly or read from sessionStorage (via loadLlmConfig).
 */
export function configureLlm(cfg, inspector) {
    const baseUrl = cfg.baseUrl || defaultEndpoint(cfg);
    return {
        async complete(prompt) {
            if (!cfg.apiKey)
                throw new Error('No API key configured for LLM (configureLlm)');
            const headers = { 'content-type': 'application/json' };
            let body;
            if (cfg.provider === 'anthropic') {
                headers['x-api-key'] = cfg.apiKey;
                body = JSON.stringify({ model: cfg.model, max_tokens: 1024, messages: [{ role: 'user', content: prompt }] });
            }
            else if (cfg.provider === 'openai') {
                headers.authorization = `Bearer ${cfg.apiKey}`;
                body = JSON.stringify({ model: cfg.model, messages: [{ role: 'user', content: prompt }] });
            }
            else {
                headers.authorization = `Bearer ${cfg.apiKey}`;
                body = JSON.stringify({ model: cfg.model, prompt });
            }
            const res = await fetch(baseUrl, { method: 'POST', headers, body });
            if (!res.ok) {
                const text = await res.text().catch(() => '');
                throw new Error(`LLM request failed (HTTP ${res.status}): ${text.slice(0, 300)}`);
            }
            const json = (await res.json());
            let text = '';
            if (Array.isArray(json.choices) && json.choices[0]?.message?.content) {
                text = json.choices[0].message.content;
            }
            else if (Array.isArray(json.content)) {
                text = json.content.map((c) => c.text ?? '').join('');
            }
            else if (typeof json.content === 'string') {
                text = json.content;
            }
            inspector?.add({ kind: 'sandbox-fetch', at: Date.now(), detail: { llm: cfg.provider, model: cfg.model } });
            return { text, usage: json.usage };
        },
    };
}
//# sourceMappingURL=byok.js.map