import { AuditTrail } from "./audit.js";
import { Broker } from "./broker.js";
import { normalizePolicy } from "./policy.js";
export async function createBoundedAgent(options) {
    const agentId = options.agentId ?? options.manifest?.name ?? 'bounded-agent';
    const policy = normalizePolicy(options.policy);
    const broker = new Broker({
        agentId,
        policy,
        tools: options.tools ?? [],
        commands: options.commands ?? {},
        signer: options.identitySigner,
        runner: options.runner,
        onConsentRequired: options.onConsentRequired,
        onAuditEvent: options.onAuditEvent,
        fetchImpl: options.fetchImpl,
    });
    const handle = {
        agentId,
        policy,
        manifest: options.manifest,
        signer: options.identitySigner,
        propose: (action) => broker.propose(action),
        runTool: (name, args) => broker.propose({ kind: 'tool', tool: name, args }),
        runCommand: (name, args) => broker.propose({ kind: 'command', command: name, args }),
        fetch: (url, opts) => broker.propose({
            kind: 'fetch',
            url,
            method: opts?.method,
            headers: opts?.headers,
            body: opts?.body,
        }),
        callAgent: (target, opts) => {
            const url = new URL(target.path, target.baseUrl).toString();
            return broker.propose({
                kind: 'agent-call',
                url,
                method: opts?.method,
                body: opts?.body,
                caps: opts?.caps,
                manifestSha256: opts?.manifestSha256,
            });
        },
        beginTurn: () => broker.beginTurn(),
        auditTrail: () => broker.auditTrail.snapshot(),
        verifyAuditTrail: () => broker.auditTrail.verify(),
        dispose: () => {
            // Nothing global to tear down; worker runner disposal is the caller's job.
        },
    };
    return handle;
}
export { AuditTrail };
//# sourceMappingURL=sdk.js.map