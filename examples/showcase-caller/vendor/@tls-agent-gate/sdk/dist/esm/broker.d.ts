import { AuditTrail, type AuditEvent, type AuditSink, type DenyReason } from './audit.ts';
import { type AgentCapabilityPolicy, type ToolSpec } from './policy.ts';
import type { SandboxRunner } from './runner.ts';
import type { AgentRequestSigner } from './signer.ts';
export type ProposedAction = {
    kind: 'tool';
    tool: string;
    args?: Record<string, unknown>;
} | {
    kind: 'command';
    command: string;
    args?: Record<string, unknown>;
} | {
    kind: 'fetch';
    url: string;
    method?: string;
    headers?: Record<string, string>;
    body?: unknown;
} | {
    kind: 'agent-call';
    url: string;
    method?: string;
    body?: unknown;
    caps?: string[];
    manifestSha256?: string;
};
export interface ToolRegistration extends ToolSpec {
    executor: ToolExecutor;
}
export interface ToolContext {
    agentId: string;
    signal: AbortSignal;
    redact(value: unknown): unknown;
}
export type ToolExecutor = (args: Record<string, unknown>, ctx: ToolContext) => unknown | Promise<unknown>;
export type CommandHandler = (args: Record<string, unknown>, ctx: ToolContext) => unknown | Promise<unknown>;
export interface ConsentRequest {
    action: ProposedAction;
    subject: string;
    origin?: string;
    detail: Record<string, unknown>;
}
export interface ActionResult {
    ok: boolean;
    decision: 'allow' | 'deny';
    reason?: DenyReason;
    /** Safe (redacted) execution result. */
    value?: unknown;
    audit?: AuditEvent;
}
export interface AgentCallResult {
    status: number;
    ok: boolean;
    headers: Record<string, string>;
    text: string;
    sanitizedText: string;
    verifiedByTarget: {
        domain: string;
    } | null;
    signatureKid?: string;
    manifestSha256?: string;
    error?: string;
}
export interface BrokerOptions {
    agentId: string;
    policy: AgentCapabilityPolicy;
    tools: ToolRegistration[];
    commands: Record<string, CommandHandler>;
    signer?: AgentRequestSigner;
    runner?: SandboxRunner;
    onConsentRequired?: (req: ConsentRequest) => boolean | Promise<boolean>;
    onAuditEvent?: AuditSink;
    fetchImpl?: typeof fetch;
}
export declare class Broker {
    readonly auditTrail: AuditTrail;
    private steps;
    private calls;
    private readonly opts;
    constructor(opts: BrokerOptions);
    /** Reset per-turn counters (call at the start of each agent turn). */
    beginTurn(): void;
    private deny;
    propose(action: ProposedAction): Promise<ActionResult>;
    private checkCalls;
    private requestConsent;
    private proposeTool;
    private proposeCommand;
    private proposeNetwork;
}
//# sourceMappingURL=broker.d.ts.map