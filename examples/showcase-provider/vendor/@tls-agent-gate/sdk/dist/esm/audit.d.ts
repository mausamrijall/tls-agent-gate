export declare const AUDIT_ACTION: {
    readonly Allowed: "allowed";
    readonly Denied: "denied";
    readonly ConsentRequested: "consent_requested";
    readonly ConsentDenied: "consent_denied";
    readonly Executed: "executed";
};
export type AuditAction = (typeof AUDIT_ACTION)[keyof typeof AUDIT_ACTION];
export declare const DENY_REASON: {
    readonly CapabilityDenied: "ERR_CAPABILITY_DENIED";
    readonly ToolNotFound: "ERR_TOOL_NOT_FOUND";
    readonly ArgumentInvalid: "ERR_ARGUMENT_INVALID";
    readonly OriginBlocked: "ERR_ORIGIN_BLOCKED";
    readonly LocalhostBlocked: "ERR_LOCALHOST_BLOCKED";
    readonly BudgetExceeded: "ERR_BUDGET_EXCEEDED";
    readonly StepsExceeded: "ERR_STEPS_EXCEEDED";
    readonly PayloadTooLarge: "ERR_PAYLOAD_TOO_LARGE";
    readonly ExecutionTimeout: "ERR_EXECUTION_TIMEOUT";
    readonly ConsentDenied: "ERR_CONSENT_DENIED";
    readonly ConsentRequired: "ERR_CONSENT_REQUIRED";
    readonly Internal: "ERR_INTERNAL";
};
export type DenyReason = (typeof DENY_REASON)[keyof typeof DENY_REASON];
export type ActionKind = 'tool' | 'command' | 'fetch' | 'agent-call' | 'system';
export interface AuditEvent {
    seq: number;
    /** ISO-8601 timestamp. */
    at: string;
    agentId: string;
    action: AuditAction;
    kind: ActionKind;
    /** Tool/command name, or the full URL for fetches/agent calls. */
    subject: string;
    policyDecision: 'allow' | 'deny' | 'pending';
    reason?: DenyReason;
    /** Safe (redacted) structured detail. */
    detail?: Record<string, unknown>;
    signatureKid?: string;
    manifestSha256?: string;
    durationMs?: number;
    /** SHA-256 of the previous record (empty for the first record). */
    prevHash: string;
    /** SHA-256 over this record's fields + prevHash. */
    hash: string;
}
export interface AuditSink {
    (event: AuditEvent): void | Promise<void>;
}
export declare class AuditTrail {
    private events;
    private lastHash;
    private seq;
    private readonly agentId;
    private readonly sink?;
    constructor(agentId: string, sink?: AuditSink);
    /** Append an event; computes the hash chain. Returns the stored event. */
    append(input: Omit<AuditEvent, 'seq' | 'at' | 'prevHash' | 'hash' | 'agentId'>): Promise<AuditEvent>;
    /** Frozen snapshot of all events. */
    snapshot(): readonly AuditEvent[];
    get length(): number;
    /** Verify the hash chain; returns true when intact. */
    verify(): Promise<boolean>;
}
//# sourceMappingURL=audit.d.ts.map