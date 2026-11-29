/**
 * Bounded Agent factory.
 *
 * `createBoundedAgent` boots an agent inside a policy-locked execution
 * container and returns a handle whose only way to do anything is to
 * *propose* actions through the deny-by-default broker.
 */
import type { AgentManifest } from '@tls-agent-gate/core';
import { AuditTrail, type AuditEvent, type AuditSink } from './audit.ts';
import { type ActionResult, type CommandHandler, type ConsentRequest, type ProposedAction, type ToolRegistration } from './broker.ts';
import { type AgentCapabilityPolicy } from './policy.ts';
import type { SandboxRunner } from './runner.ts';
import type { AgentRequestSigner } from './signer.ts';
export interface CreateBoundedAgentOptions {
    agentId?: string;
    /** Open Agentic Web manifest (optional but recommended). */
    manifest?: AgentManifest;
    /** Signature provider for outbound agent calls (core signer or browser AgentRuntime). */
    identitySigner: AgentRequestSigner;
    /** Partial capability policy; omitted fields keep the deny-by-default defaults. */
    policy?: Partial<AgentCapabilityPolicy>;
    tools?: ToolRegistration[];
    commands?: Record<string, CommandHandler>;
    onConsentRequired?: (req: ConsentRequest) => boolean | Promise<boolean>;
    onAuditEvent?: AuditSink;
    runner?: SandboxRunner;
    fetchImpl?: typeof fetch;
}
export interface BoundedAgentHandle {
    readonly agentId: string;
    readonly policy: AgentCapabilityPolicy;
    readonly manifest?: AgentManifest;
    readonly signer: AgentRequestSigner;
    /** Propose any action; the broker decides (deny-by-default). */
    propose(action: ProposedAction): Promise<ActionResult>;
    runTool(name: string, args?: Record<string, unknown>): Promise<ActionResult>;
    runCommand(name: string, args?: Record<string, unknown>): Promise<ActionResult>;
    fetch(url: string, opts?: {
        method?: string;
        headers?: Record<string, string>;
        body?: unknown;
    }): Promise<ActionResult>;
    callAgent(target: {
        baseUrl: string;
        path: string;
    }, opts?: {
        method?: string;
        body?: unknown;
        caps?: string[];
        manifestSha256?: string;
    }): Promise<ActionResult>;
    beginTurn(): void;
    auditTrail(): readonly AuditEvent[];
    verifyAuditTrail(): Promise<boolean>;
    dispose(): void;
}
export declare function createBoundedAgent(options: CreateBoundedAgentOptions): Promise<BoundedAgentHandle>;
export { AuditTrail };
//# sourceMappingURL=sdk.d.ts.map