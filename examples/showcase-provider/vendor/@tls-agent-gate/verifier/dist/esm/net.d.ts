/**
 * Network helpers for fetching remote (untrusted) documents with strict
 * timeouts and response-size caps. All fetches are GET requests; the
 * caller is responsible for applying origin policy before use.
 */
import type { FetchCache, FetchedDocument, FetchImpl } from './types.ts';
export interface SafeFetchOptions {
    timeoutMs?: number;
    maxBytes?: number;
    fetchImpl?: FetchImpl;
}
/** Fetch a document, enforcing timeout and a hard response-size cap. */
export declare function safeFetch(url: string, opts?: SafeFetchOptions): Promise<FetchedDocument>;
/** Human-safe error string (never leak internal details or secrets). */
export declare function safeErrorMessage(err: unknown): string;
/** Fetch with cache, falling back to network. */
export declare function fetchWithCache(url: string, cache: FetchCache | undefined, ttlMs: number, opts: SafeFetchOptions): Promise<string>;
//# sourceMappingURL=net.d.ts.map