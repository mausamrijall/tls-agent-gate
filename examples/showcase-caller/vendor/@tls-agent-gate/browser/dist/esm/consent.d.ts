/**
 * User-consent hooks for cross-site agent calls.
 *
 * The Open Agentic Web model requires an explicit user decision before a
 * site invokes a peer agent on another origin. `ConsentGate` is that
 * decision point. The default is fail-closed: a `DenyConsentGate` blocks
 * everything unless you provide a gate (or an `onConsentRequired` hook).
 */
export interface ConsentRequestSpec {
    /** Origin of the peer agent (e.g. `protected.example`). */
    targetDomain: string;
    /** Capability ids the caller intends to invoke. */
    capabilityIds?: string[];
    /** Human-readable justification shown in the UI. */
    description?: string;
}
export interface ConsentGate {
    /** Resolve `true` to approve the cross-site call, `false` to deny. */
    requestApproval(spec: ConsentRequestSpec): Promise<boolean>;
}
/** Fail-closed default. */
export declare class DenyConsentGate implements ConsentGate {
    requestApproval(): Promise<boolean>;
}
export interface PromptConsentGateOptions {
    /** Timeout before auto-denying (default 30s). */
    timeoutMs?: number;
    /** Where to mount the dialog (default document.body). */
    container?: HTMLElement;
    /** Custom label for the approve button. */
    approveLabel?: string;
    /** Custom label for the deny button. */
    denyLabel?: string;
}
/**
 * Minimal, dependency-free consent dialog. It is intentionally plain so it
 * can be replaced with a framework component (React/Vue/etc.) in real apps.
 */
export declare class PromptConsentGate implements ConsentGate {
    private opts;
    constructor(opts?: PromptConsentGateOptions);
    requestApproval(spec: ConsentRequestSpec): Promise<boolean>;
}
//# sourceMappingURL=consent.d.ts.map