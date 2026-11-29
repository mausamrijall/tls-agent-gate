/**
 * Sandbox worker entry for the bounded-agent SDK.
 *
 * Handles `sanitize` jobs (and is extensible to other pure jobs). Runs
 * with no access to window/DOM/fetch — only serializable messages cross
 * the boundary.
 */
import { sanitizeRemoteContent } from "./sanitize.js";
export function startSdkWorkerHost() {
    const scope = globalThis;
    scope.onmessage = async (ev) => {
        const job = ev.data;
        if (!job)
            return;
        try {
            if (job.type === 'sanitize') {
                const value = sanitizeRemoteContent(job.payload.contentType, job.payload.text);
                const result = { id: job.id, ok: true, value };
                scope.postMessage(result);
                return;
            }
            scope.postMessage({ id: job.id, ok: false, error: `unknown job type: ${String(job.type)}` });
        }
        catch (err) {
            scope.postMessage({
                id: job.id,
                ok: false,
                error: err instanceof Error ? err.message : String(err),
            });
        }
    };
}
if (typeof window === 'undefined' && typeof postMessage === 'function') {
    startSdkWorkerHost();
}
//# sourceMappingURL=worker.js.map