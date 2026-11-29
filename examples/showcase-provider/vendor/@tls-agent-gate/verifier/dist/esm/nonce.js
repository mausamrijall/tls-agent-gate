export class MemoryNonceStore {
    entries = new Map();
    maxEntries;
    constructor(maxEntries = 100_000) {
        this.maxEntries = maxEntries;
    }
    async checkAndSet(nonce, expiresAtMs) {
        const now = Date.now();
        // Opportunistic eviction of expired entries.
        if (this.entries.size > this.maxEntries)
            this.evict(now);
        const existing = this.entries.get(nonce);
        if (existing !== undefined && existing > now)
            return false;
        this.entries.set(nonce, expiresAtMs);
        this.evict(now);
        return true;
    }
    async cleanup() {
        this.evict(Date.now());
    }
    evict(now) {
        for (const [nonce, expiry] of this.entries) {
            if (expiry <= now)
                this.entries.delete(nonce);
        }
    }
    /** Test helper / diagnostics. */
    get size() {
        return this.entries.size;
    }
}
//# sourceMappingURL=nonce.js.map