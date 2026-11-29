/**
 * Sanitization for untrusted remote content fetched by agents.
 *
 * These functions never fully "trust" remote text: they strip executable
 * markup, event handlers, and active URLs before the content is shown to
 * the user or stored. They are applied inside the WebWorker sandbox, so
 * hostile payloads never execute on the main thread.
 *
 * The HTML walker is intentionally conservative: if a `DOMParser` is
 * available (browsers) it is used; otherwise a safe regex fallback runs
 * (Node tests, edge workers). Both paths produce inert text.
 */
export declare const DEFAULT_MAX_TEXT_LENGTH = 1000000;
/** Strip control characters (keeping \n and \t) and enforce a length cap. */
export declare function sanitizeText(input: string, maxLength?: number): string;
declare const ACTIVE_TAGS: RegExp;
/** Remove active elements from an HTML string (regex fallback). */
export declare function stripActiveElementsRegex(html: string): string;
export declare function sanitizeHtmlFragment(html: string): string;
/** Best-effort DOMParser variant used when available. */
export declare function sanitizeHtmlWithDom(html: string): string;
/** High-level sanitizer: pick the best available implementation. */
export declare function sanitizeRemoteContent(contentType: string, text: string): string;
export { ACTIVE_TAGS };
//# sourceMappingURL=sanitize.d.ts.map