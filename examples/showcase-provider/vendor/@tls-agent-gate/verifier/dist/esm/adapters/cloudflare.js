/**
 * Cloudflare Workers adapter.
 *
 * Usage:
 *   import { createCloudflareHandler } from '@tls-agent-gate/verifier/cloudflare';
 *
 *   export default {
 *     fetch: createCloudflareHandler(
 *       async (request, env, ctx, verified) => {
 *         return new Response('hello verified agent');
 *       },
 *       { allowLocalAgents: false },
 *     ),
 *   };
 *
 * The `verified` result is passed as the 4th argument to your handler and
 * the response gets `X-Verified-Agent` + `X-Agent-Manifest` headers.
 */
import { EXPOSE_HEADERS_VALUE, HEADER_EXPOSE, HEADER_MANIFEST, HEADER_VERIFIED_AGENT, } from '../../../../core/dist/esm/index.js';
import { VerificationError } from "../types.js";
import { formatResponseManifestHeader, verifyAgentRequest } from "../verify.js";
/** Convert a Worker `Request` into the normalized `VerifierRequest`. */
export async function toCloudflareVerifierRequest(request) {
    const headers = {};
    request.headers.forEach((value, key) => {
        headers[key.toLowerCase()] = value;
    });
    let body;
    if (request.method !== 'GET' && request.method !== 'HEAD') {
        try {
            // Clone so the original request body stays intact for downstream handlers.
            body = await request.clone().arrayBuffer();
        }
        catch {
            body = undefined;
        }
    }
    return { method: request.method, url: request.url, headers, body };
}
/** Verify a Worker request. Returns the normalized request + result on success. */
export async function verifyCloudflareRequest(request, options = {}) {
    const plain = await toCloudflareVerifierRequest(request);
    const result = await verifyAgentRequest(plain, options);
    return { plain, result };
}
function jsonError(status, code, message) {
    return new Response(JSON.stringify({ error: { code, message } }), {
        status,
        headers: { 'content-type': 'application/json' },
    });
}
/** Wrap a worker handler with verification. Handler receives the verified result. */
export function createCloudflareHandler(handler, options = {}) {
    return async (request, env, ctx) => {
        try {
            const { result } = await verifyCloudflareRequest(request, options);
            const response = await handler(request, env, ctx, result);
            const headers = new Headers(response.headers);
            headers.set(HEADER_VERIFIED_AGENT, result.domain);
            if (result.manifest) {
                headers.set(HEADER_MANIFEST, formatResponseManifestHeader(result.manifest));
            }
            headers.set(HEADER_EXPOSE, EXPOSE_HEADERS_VALUE);
            return new Response(response.body, { status: response.status, headers });
        }
        catch (err) {
            if (err instanceof VerificationError) {
                return jsonError(err.statusCode, err.code, err.message);
            }
            // eslint-disable-next-line no-console
            console.error('[tls-agent-gate] verifier internal error', err);
            return jsonError(500, 'ERR_INTERNAL', 'Internal verification error');
        }
    };
}
export { VerificationError, VerificationErrorCode } from "../types.js";
//# sourceMappingURL=cloudflare.js.map