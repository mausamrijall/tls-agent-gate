export interface AgentFetchRequest {
    url: string;
    method: string;
    headers: Record<string, string>;
    body?: string;
}
export interface AgentFetchOptions {
    timeoutMs?: number;
    maxBytes?: number;
    fetchImpl?: typeof fetch;
}
export interface AgentFetchResponse {
    ok: boolean;
    status: number;
    headers: Record<string, string>;
    text: string;
    sanitizedText: string;
    error?: string;
}
/** Core fetch routine — used by both the worker host and inline fallback. */
export declare function performAgentFetch(req: AgentFetchRequest, opts?: AgentFetchOptions): Promise<AgentFetchResponse>;
/** Start the worker host (message loop). Only called inside a worker. */
export declare function startWorkerHost(): void;
//# sourceMappingURL=worker.d.ts.map