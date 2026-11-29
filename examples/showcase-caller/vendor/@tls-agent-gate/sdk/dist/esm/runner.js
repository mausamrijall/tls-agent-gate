/**
 * Isolated runner abstraction.
 *
 * Untrusted parsing/sanitization (and, where the app opts in, orchestration
 * jobs) run inside a WebWorker when available, with a deterministic fallback
 * for non-worker/test environments. Messages are JSON-serializable only —
 * no raw functions or privileged globals cross the boundary.
 */
import { sanitizeRemoteContent } from "./sanitize.js";
const INLINE_SANITIZE = (contentType, text) => sanitizeRemoteContent(contentType, text);
export function createSandboxRunner(options = {}) {
    const useWorker = options.useWorker ?? true;
    const sanitize = options.fallbackSanitize ?? INLINE_SANITIZE;
    if (useWorker && typeof Worker !== 'undefined' && options.workerUrl) {
        return new WorkerSandboxRunner(options.workerUrl, sanitize);
    }
    return new InlineRunner(sanitize);
}
/** Deterministic fallback used in Node, edge workers, and tests. */
class InlineRunner {
    sanitize;
    constructor(sanitize) {
        this.sanitize = sanitize;
    }
    async runSanitize(contentType, text) {
        return this.sanitize(contentType, text);
    }
    dispose() {
        /* nothing to dispose */
    }
}
/** WebWorker-backed runner. */
class WorkerSandboxRunner {
    worker;
    seq = 0;
    pending = new Map();
    fallback;
    constructor(workerUrl, fallback) {
        this.fallback = fallback;
        this.worker = new Worker(workerUrl, { type: 'module' });
        this.worker.onmessage = (ev) => {
            const msg = ev.data;
            if (!msg)
                return;
            const pending = this.pending.get(msg.id);
            if (!pending)
                return;
            this.pending.delete(msg.id);
            if (msg.ok && typeof msg.value === 'string')
                pending.resolve(msg.value);
            else
                pending.reject(new Error(msg.error ?? 'sandbox job failed'));
        };
        this.worker.onerror = (ev) => {
            for (const [, p] of this.pending)
                p.reject(new Error(`sandbox worker error: ${ev.message}`));
            this.pending.clear();
        };
    }
    runSanitize(contentType, text) {
        const id = ++this.seq;
        const promise = new Promise((resolve, reject) => {
            this.pending.set(id, { resolve, reject });
        });
        const job = { id, type: 'sanitize', payload: { contentType, text } };
        this.worker.postMessage(job);
        return promise;
    }
    dispose() {
        this.worker.terminate();
        this.pending.clear();
    }
}
//# sourceMappingURL=runner.js.map