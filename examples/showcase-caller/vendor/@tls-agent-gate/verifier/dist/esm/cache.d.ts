/**
 * In-memory fetch cache for identity documents and manifests.
 */
import type { FetchCache } from './types.ts';
export declare class MemoryFetchCache implements FetchCache {
    private entries;
    private maxEntries;
    constructor(maxEntries?: number);
    get(url: string): Promise<string | null>;
    set(url: string, body: string, ttlMs: number): Promise<void>;
    private evict;
}
//# sourceMappingURL=cache.d.ts.map