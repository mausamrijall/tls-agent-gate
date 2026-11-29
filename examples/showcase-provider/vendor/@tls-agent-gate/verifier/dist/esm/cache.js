export class MemoryFetchCache {
    entries = new Map();
    maxEntries;
    constructor(maxEntries = 500) {
        this.maxEntries = maxEntries;
    }
    async get(url) {
        const entry = this.entries.get(url);
        if (!entry)
            return null;
        if (entry.expiresAtMs <= Date.now()) {
            this.entries.delete(url);
            return null;
        }
        return entry.body;
    }
    async set(url, body, ttlMs) {
        if (this.entries.size >= this.maxEntries)
            this.evict();
        this.entries.set(url, { body, expiresAtMs: Date.now() + ttlMs });
    }
    evict() {
        if (this.entries.size < this.maxEntries)
            return;
        let oldest = null;
        let oldestTs = Infinity;
        for (const [url, entry] of this.entries) {
            if (entry.expiresAtMs < oldestTs) {
                oldestTs = entry.expiresAtMs;
                oldest = url;
            }
        }
        if (oldest)
            this.entries.delete(oldest);
    }
}
//# sourceMappingURL=cache.js.map