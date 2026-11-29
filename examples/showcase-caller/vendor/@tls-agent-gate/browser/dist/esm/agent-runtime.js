/**
 * AgentRuntime — browser-side runtime for calling peer agents.
 *
 * The runtime:
 *   - loads the caller's private signing key (WebCrypto)
 *   - signs outbound requests with the canonical tls-agent-gate payload
 *   - attaches X-Agent-Identity / X-Agent-Manifest / X-Agent-Signature
 *   - funnels peer fetching through the sandboxed WebWorker
 *   - enforces a user-consent gate before cross-origin calls
 *   - reflects verification results into a Trust Inspector
 */
import { buildCanonicalPayload, formatManifestHeader, formatSignatureHeader, generateNonce, HEADER_IDENTITY, HEADER_MANIFEST, HEADER_SIGNATURE, importPrivateKeyFromJwk, parseManifestHeader, parseVerifiedAgentHeader, sha256Hex, signCanonical, thumbprintOfJwk, unixNowSeconds, utf8Decode, utf8Encode, validateManifest, } from '../../../core/dist/esm/index.js';
import { DenyConsentGate } from "./consent.js";
import { TrustInspector } from "./trust-inspector.js";
import { performAgentFetch } from "./worker.js";
export class AgentRuntime {
    config;
    consentGate;
    inspector;
    privateKey;
    keyId;
    manifestSha256 = '';
    worker = null;
    seq = 0;
    pending = new Map();
    constructor() {
        this.inspector = new TrustInspector();
        this.consentGate = new DenyConsentGate();
        this.privateKey = {};
        this.keyId = '';
        this.config = {};
    }
    static async create(config) {
        const runtime = new AgentRuntime();
        const manifestResult = validateManifest(config.manifest);
        if (!manifestResult.valid) {
            const first = manifestResult.errors[0];
            throw new Error(`Invalid agent manifest${first ? ` (${first.path} ${first.message})` : ''}`);
        }
        runtime.config = {
            algorithm: 'Ed25519',
            requireConsent: true,
            useWorker: true,
            fetchTimeoutMs: 10_000,
            maxResponseBytes: 2 * 1024 * 1024,
            ...config,
        };
        runtime.consentGate = config.consentGate ?? new DenyConsentGate();
        runtime.privateKey = await importPrivateKeyFromJwk(config.privateKeyJwk);
        const prk = config.privateKeyJwk;
        if (prk.kid) {
            runtime.keyId = prk.kid;
        }
        else {
            const pubJwk = { kty: prk.kty, crv: prk.crv, x: prk.x, y: prk.y };
            runtime.keyId = await thumbprintOfJwk(pubJwk);
        }
        runtime.manifestSha256 = await resolveManifestSha256(config);
        return runtime;
    }
    get agentKeyId() {
        return this.keyId;
    }
    /** This agent's identity URL (used for X-Agent-Identity). */
    get identityUrl() {
        return this.config.identityUrl;
    }
    /** Manifest SHA-256 advertised by this agent (hex). */
    get manifestSha256Hex() {
        return this.manifestSha256;
    }
    /**
     * Sign an outbound request and return the X-Agent-* headers to attach.
     * Exposed so the bounded-agent SDK (or any caller) can use this runtime as
     * an `AgentRequestSigner`.
     */
    signOutboundRequest(url, method, body) {
        return this.buildSignedHeaders(url, method, body);
    }
    async buildSignedHeaders(url, method, body) {
        const target = new URL(url);
        const bodyBytes = typeof body === 'string' ? utf8Encode(body) : body ?? new Uint8Array();
        const bodySha256 = bodyBytes.byteLength > 0 ? await sha256Hex(bodyBytes) : '';
        const created = unixNowSeconds();
        const nonce = generateNonce();
        const canonical = buildCanonicalPayload({
            method,
            urlPathAndQuery: `${target.pathname}${target.search}`,
            host: target.host.toLowerCase(),
            created,
            nonce,
            bodySha256,
            manifestSha256: this.manifestSha256 || '',
        });
        const signature = await signCanonical(this.privateKey, canonical);
        const headers = {
            [HEADER_IDENTITY]: this.config.identityUrl,
            [HEADER_SIGNATURE]: formatSignatureHeader({
                keyid: this.keyId,
                alg: this.config.algorithm === 'ES256' ? 'es256' : 'ed25519',
                created: String(created),
                nonce,
                sig: signature,
            }),
        };
        if (this.manifestSha256) {
            headers[HEADER_MANIFEST] = formatManifestHeader({
                url: this.config.manifestUrl,
                sha256: this.manifestSha256,
                caps: this.config.manifest.capabilities.map((c) => c.id),
            });
        }
        return headers;
    }
    isSameOrigin(url) {
        if (typeof location === 'undefined')
            return false;
        try {
            return new URL(url).origin === location.origin;
        }
        catch {
            return false;
        }
    }
    async callAgent(target, opts = {}) {
        const url = new URL(target.path, target.baseUrl).toString();
        const method = (opts.method ?? 'GET').toUpperCase();
        const body = opts.body ?? undefined;
        const needConsent = opts.requireConsent ?? this.config.requireConsent;
        if (needConsent && !this.isSameOrigin(url)) {
            const spec = {
                targetDomain: new URL(url).host,
                capabilityIds: opts.caps,
                description: opts.description,
            };
            const approved = await this.consentGate.requestApproval(spec);
            this.inspector.add({
                kind: approved ? 'consent-granted' : 'consent-denied',
                at: Date.now(),
                detail: { targetDomain: spec.targetDomain },
            });
            if (!approved) {
                return { ok: false, status: 0, headers: {}, text: '', sanitizedText: '', declined: true, verifiedByTarget: null, manifestFromTarget: null };
            }
        }
        const signedHeaders = await this.buildSignedHeaders(url, method, body);
        const outbound = {
            url,
            method,
            headers: signedHeaders,
            body: typeof body === 'string' ? body : body ? utf8Decode(body) : undefined,
        };
        this.inspector.add({ kind: 'outbound-signed', at: Date.now(), detail: { url, keyId: this.keyId } });
        const response = await this.runInSandbox(outbound);
        const verifiedDomain = parseVerifiedAgentHeader(response.headers['x-verified-agent']);
        const manifestHeader = response.headers['x-agent-manifest'];
        const targetManifest = manifestHeader ? parseManifestHeader(manifestHeader) : null;
        if (verifiedDomain) {
            this.inspector.add({ kind: 'inbound-verified', at: Date.now(), detail: { domain: verifiedDomain, manifest: targetManifest } });
        }
        else if (!response.error) {
            this.inspector.add({ kind: 'inbound-unverified', at: Date.now(), detail: { status: response.status } });
        }
        return {
            ok: response.ok,
            status: response.status,
            headers: response.headers,
            text: response.text,
            sanitizedText: response.sanitizedText,
            error: response.error,
            declined: false,
            verifiedByTarget: verifiedDomain ? { domain: verifiedDomain } : null,
            manifestFromTarget: targetManifest,
        };
    }
    runInSandbox(req) {
        const useWorker = this.config.useWorker && typeof Worker !== 'undefined';
        if (!useWorker) {
            if (this.config.dispatchFetch) {
                return performAgentFetch(req, {
                    timeoutMs: this.config.fetchTimeoutMs,
                    maxBytes: this.config.maxResponseBytes,
                    fetchImpl: this.config.dispatchFetch,
                });
            }
            return performAgentFetch(req, { timeoutMs: this.config.fetchTimeoutMs, maxBytes: this.config.maxResponseBytes });
        }
        const id = ++this.seq;
        const promise = new Promise((resolve, reject) => {
            this.pending.set(id, { resolve, reject });
        });
        this.getWorker().postMessage({
            type: 'agent-fetch',
            id,
            req,
            opts: { timeoutMs: this.config.fetchTimeoutMs, maxBytes: this.config.maxResponseBytes },
        });
        return promise;
    }
    getWorker() {
        if (this.worker)
            return this.worker;
        const workerUrl = this.config.workerUrl ?? new URL('./worker.js', import.meta.url).href;
        const worker = new Worker(workerUrl, { type: 'module' });
        worker.onmessage = (ev) => {
            const msg = ev.data;
            if (!msg || msg.type !== 'agent-fetch-result')
                return;
            const pending = this.pending.get(msg.id);
            if (!pending)
                return;
            this.pending.delete(msg.id);
            pending.resolve(ev.data);
        };
        worker.onerror = (ev) => {
            // Reject all pending requests rather than hanging.
            for (const [, pending] of this.pending) {
                pending.reject(new Error(`Worker error: ${ev.message}`));
            }
            this.pending.clear();
        };
        this.worker = worker;
        return worker;
    }
    dispose() {
        if (this.worker) {
            this.worker.terminate();
            this.worker = null;
        }
        this.pending.clear();
    }
}
/**
 * Compute the manifest SHA-256 that must match the bytes the verifier will
 * fetch at `manifestUrl`. Preference order: explicit `manifestText` > live
 * fetch of `manifestUrl` > local serialization of the manifest object.
 */
async function resolveManifestSha256(config) {
    if (config.manifestText !== undefined) {
        return sha256Hex(config.manifestText);
    }
    try {
        const res = await fetch(config.manifestUrl, { signal: AbortSignal.timeout(2000) });
        if (res.ok) {
            const text = await res.text();
            return sha256Hex(text);
        }
    }
    catch {
        // Network unavailable — fall through to local serialization.
    }
    return sha256Hex(JSON.stringify(config.manifest));
}
//# sourceMappingURL=agent-runtime.js.map