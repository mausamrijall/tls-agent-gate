/**
 * Minimal sanitizer used by the SDK's sandbox runner and worker.
 *
 * The browser package ships a richer sanitizer (DOMParser-based); this one
 * is dependency-free and conservative, and is used for the Node/testing
 * fallback and inside the SDK worker.
 */
export declare const DEFAULT_MAX_TEXT_LENGTH = 1000000;
/** Strip control characters (keeping \n and \t) and enforce a length cap. */
export declare function sanitizeText(input: string, maxLength?: number): string;
/** Remove executable HTML (script/style/iframe/object/embed/link/meta/base, event handlers, javascript: URLs). */
export declare function sanitizeHtmlFragment(html: string): string;
/** Pick text vs HTML handling by content type. */
export declare function sanitizeRemoteContent(contentType: string, text: string): string;
//# sourceMappingURL=sanitize.d.ts.map