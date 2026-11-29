/**
 * Identity signer abstraction.
 *
 * The SDK never touches private keys directly — an `AgentRequestSigner` is
 * injected (either the browser `AgentRuntime` or a core-based signer). It
 * returns the `X-Agent-Identity` / `X-Agent-Manifest` /
 * `X-Agent-Signature` headers for an outbound request.
 */
import { buildCanonicalPayload, formatManifestHeader, formatSignatureHeader, generateNonce, importPrivateKeyFromJwk, sha256Hex, signCanonical, thumbprintOfJwk, unixNowSeconds, utf8Encode, } from '../../../core/dist/esm/index.js';
/** Build a signer directly from core WebCrypto primitives (Node/browser). */
export async function createCoreSigner(opts) {
    const algorithm = opts.algorithm ?? 'Ed25519';
    const privateKey = await importPrivateKeyFromJwk(opts.privateKeyJwk);
    const prk = opts.privateKeyJwk;
    const keyId = prk.kid ??
        (await thumbprintOfJwk({ kty: prk.kty, crv: prk.crv, x: prk.x, y: prk.y }));
    const manifestSha256 = opts.manifestSha256 ??
        (opts.manifestText !== undefined ? await sha256Hex(opts.manifestText) : '');
    return {
        identityUrl: opts.identityUrl,
        keyId,
        algorithm,
        async sign(req) {
            const target = new URL(req.url);
            const bodyBytes = typeof req.body === 'string' ? utf8Encode(req.body) : req.body ?? new Uint8Array();
            const bodySha256 = bodyBytes.byteLength > 0 ? await sha256Hex(bodyBytes) : '';
            const created = unixNowSeconds();
            const nonce = generateNonce();
            const canonical = buildCanonicalPayload({
                method: req.method,
                urlPathAndQuery: `${target.pathname}${target.search}`,
                host: target.host.toLowerCase(),
                created,
                nonce,
                bodySha256,
                manifestSha256: manifestSha256 || '',
            });
            const signature = await signCanonical(privateKey, canonical);
            const headers = {
                'X-Agent-Identity': opts.identityUrl,
                'X-Agent-Signature': formatSignatureHeader({
                    keyid: keyId,
                    alg: algorithm === 'ES256' ? 'es256' : 'ed25519',
                    created: String(created),
                    nonce,
                    sig: signature,
                }),
            };
            if (manifestSha256) {
                headers['X-Agent-Manifest'] = formatManifestHeader({
                    url: opts.manifestUrl,
                    sha256: manifestSha256,
                });
            }
            return headers;
        },
    };
}
//# sourceMappingURL=signer.js.map