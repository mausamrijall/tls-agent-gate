/**
 * In-memory nonce store with TTL eviction. Suitable for single-instance
 * deployments. For multi-instance (e.g. many Workers in a region), back
 * this with a shared KV/Redis store implementing `NonceStore`.
 */
import type { NonceStore } from './types.ts';
export declare class MemoryNonceStore implements NonceStore {
    private entries;
    private maxEntries;
    constructor(maxEntries?: number);
    checkAndSet(nonce: string, expiresAtMs: number): Promise<boolean>;
    cleanup(): Promise<void>;
    private evict;
    /** Test helper / diagnostics. */
    get size(): number;
}
//# sourceMappingURL=nonce.d.ts.map