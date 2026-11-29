/**
 * BYOK (Bring Your Own Key) LLM configuration helper.
 *
 * This books the *configuration* of a personal LLM API key for agent
 * tasks. Keys are stored in `sessionStorage` only when the user opts in —
 * never in `localStorage`, never in cookies, and never sent to the agent
 * runtime. The `complete()` wrapper records which model/provider was used
 * so the Trust Inspector can surface it.
 */
import type { TrustInspector } from './trust-inspector.ts';
export type LlmProvider = 'openai' | 'anthropic' | 'custom';
export interface LlmConfig {
    provider: LlmProvider;
    model: string;
    apiKey?: string;
    baseUrl?: string;
}
export interface LlmOutput {
    text: string;
    usage?: Record<string, number>;
}
export declare function saveLlmConfig(cfg: LlmConfig): void;
export declare function loadLlmConfig(): LlmConfig | null;
export declare function clearLlmConfig(): void;
/**
 * Create a `complete()` wrapper for the configured provider. `apiKey` may
 * be passed explicitly or read from sessionStorage (via loadLlmConfig).
 */
export declare function configureLlm(cfg: LlmConfig, inspector?: TrustInspector): {
    complete: (prompt: string) => Promise<LlmOutput>;
};
//# sourceMappingURL=byok.d.ts.map