export type SandboxJobType = 'sanitize';
export interface SandboxJob {
    id: number;
    type: SandboxJobType;
    payload: {
        contentType: string;
        text: string;
        maxLength?: number;
    };
}
export interface SandboxResult {
    id: number;
    ok: boolean;
    value?: unknown;
    error?: string;
}
export interface SandboxRunner {
    runSanitize(contentType: string, text: string): Promise<string>;
    dispose(): void;
}
export interface SandboxRunnerOptions {
    useWorker?: boolean;
    workerUrl?: string;
    /** Optional custom sanitizer for the fallback path. */
    fallbackSanitize?: (contentType: string, text: string) => string;
}
export declare function createSandboxRunner(options?: SandboxRunnerOptions): SandboxRunner;
//# sourceMappingURL=runner.d.ts.map