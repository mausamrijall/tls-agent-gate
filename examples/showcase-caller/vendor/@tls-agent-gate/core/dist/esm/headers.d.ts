/**
 * Codecs for the compact X-Agent-* HTTP headers.
 *
 *   X-Agent-Identity: https://caller.example/.well-known/agent-identity.json
 *
 *   X-Agent-Manifest: url="https://caller.example/agent-manifest.json";
 *                     sha256="<hex>"; caps="search,quote"
 *
 *   X-Agent-Signature: keyid="<kid>"; alg="ed25519";
 *                      created="<unix_sec>"; nonce="<uuid_or_hex>";
 *                      sig="<base64url>"
 *
 * Response:
 *   X-Verified-Agent: <caller-domain>
 *   X-Agent-Manifest: <echo of the caller's verified manifest>
 *   Access-Control-Expose-Headers: X-Agent-Identity, X-Agent-Manifest,
 *                                  X-Verified-Agent
 *
 * Structured values use a lightweight `key="value"; key2="value2"`
 * parameter list (similar to Cache-Control). Parsing is tolerant of
 * whitespace, quoting, and ordering.
 */
export declare const HEADER_IDENTITY = "X-Agent-Identity";
export declare const HEADER_MANIFEST = "X-Agent-Manifest";
export declare const HEADER_SIGNATURE = "X-Agent-Signature";
export declare const HEADER_TOKEN = "X-Agent-Token";
export declare const HEADER_DELEGATION = "X-Agent-Delegation";
export declare const HEADER_CAPTCHA = "X-Captcha-Token";
export declare const HEADER_VERIFIED_AGENT = "X-Verified-Agent";
export declare const HEADER_VERIFIED_TIER = "X-Verified-Tier";
export declare const HEADER_EXPOSE = "Access-Control-Expose-Headers";
export declare const EXPOSE_HEADERS_VALUE = "X-Agent-Identity, X-Agent-Manifest, X-Verified-Agent";
/** Format a parameter list as `k="v"; k2="v2"`. Keys are lowercased. */
export declare function formatHeaderParams(params: Record<string, string>): string;
/**
 * Parse a structured parameter list. Accepts both quoted values and bare
 * tokens. Returns insertion-ordered keys (lowercased).
 */
export declare function parseHeaderParams(header: string | undefined | null): Record<string, string>;
/** --- X-Agent-Identity -------------------------------------------------- */
/** The identity header is simply the absolute https URL of the identity document. */
export declare function formatIdentityHeader(identityUrl: string): string;
export declare function parseIdentityHeader(header: string | undefined | null): string;
/** --- X-Agent-Manifest --------------------------------------------------- */
export interface ManifestHeaderParams {
    url: string;
    sha256?: string;
    caps?: string[];
}
export declare function formatManifestHeader(params: ManifestHeaderParams): string;
export declare function parseManifestHeader(header: string | undefined | null): ManifestHeaderParams;
/** --- X-Agent-Signature ------------------------------------------------ */
export interface SignatureHeaderParams {
    keyid: string;
    alg: string;
    created: string;
    nonce: string;
    sig: string;
    /** Optional extra params (e.g. `cnonce`, `ext`). */
    extra?: Record<string, string>;
}
export declare function formatSignatureHeader(params: SignatureHeaderParams): string;
export declare function parseSignatureHeader(header: string | undefined | null): SignatureHeaderParams | null;
/** --- X-Verified-Agent (response) -------------------------------------- */
export declare function formatVerifiedAgentHeader(domain: string): string;
export declare function parseVerifiedAgentHeader(header: string | undefined | null): string;
//# sourceMappingURL=headers.d.ts.map