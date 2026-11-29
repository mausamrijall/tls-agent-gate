/**
 * Immutable audit trail for bounded agents.
 *
 * Every allowed or blocked action is recorded as a structured AuditEvent.
 * Records are hash-chained (each event carries the SHA-256 of the previous
 * one, and its own hash) so any tampering within a session is detectable.
 */
import { sha256Hex } from '../../../core/dist/esm/index.js';
export const AUDIT_ACTION = {
    Allowed: 'allowed',
    Denied: 'denied',
    ConsentRequested: 'consent_requested',
    ConsentDenied: 'consent_denied',
    Executed: 'executed',
};
export const DENY_REASON = {
    CapabilityDenied: 'ERR_CAPABILITY_DENIED',
    ToolNotFound: 'ERR_TOOL_NOT_FOUND',
    ArgumentInvalid: 'ERR_ARGUMENT_INVALID',
    OriginBlocked: 'ERR_ORIGIN_BLOCKED',
    LocalhostBlocked: 'ERR_LOCALHOST_BLOCKED',
    BudgetExceeded: 'ERR_BUDGET_EXCEEDED',
    StepsExceeded: 'ERR_STEPS_EXCEEDED',
    PayloadTooLarge: 'ERR_PAYLOAD_TOO_LARGE',
    ExecutionTimeout: 'ERR_EXECUTION_TIMEOUT',
    ConsentDenied: 'ERR_CONSENT_DENIED',
    ConsentRequired: 'ERR_CONSENT_REQUIRED',
    Internal: 'ERR_INTERNAL',
};
export class AuditTrail {
    events = [];
    lastHash = '';
    seq = 0;
    agentId;
    sink;
    constructor(agentId, sink) {
        this.agentId = agentId;
        this.sink = sink;
    }
    /** Append an event; computes the hash chain. Returns the stored event. */
    async append(input) {
        const seq = ++this.seq;
        const prevHash = this.lastHash;
        const record = {
            ...input,
            seq,
            at: new Date().toISOString(),
            agentId: this.agentId,
            prevHash,
            hash: '',
        };
        const hash = await sha256Hex(JSON.stringify({ seq, at: record.at, agentId: record.agentId, action: record.action, kind: record.kind, subject: record.subject, policyDecision: record.policyDecision, reason: record.reason ?? null, detail: record.detail ?? null, signatureKid: record.signatureKid ?? null, manifestSha256: record.manifestSha256 ?? null, durationMs: record.durationMs ?? null, prevHash }));
        record.hash = hash;
        this.lastHash = hash;
        this.events.push(record);
        if (this.sink)
            await this.sink(record);
        return record;
    }
    /** Frozen snapshot of all events. */
    snapshot() {
        return this.events.map((e) => ({ ...e, detail: e.detail ? { ...e.detail } : undefined }));
    }
    get length() {
        return this.events.length;
    }
    /** Verify the hash chain; returns true when intact. */
    async verify() {
        let prev = '';
        for (const e of this.events) {
            if (e.prevHash !== prev)
                return false;
            if (e.hash !== (await sha256Hex(JSON.stringify({ seq: e.seq, at: e.at, agentId: e.agentId, action: e.action, kind: e.kind, subject: e.subject, policyDecision: e.policyDecision, reason: e.reason ?? null, detail: e.detail ?? null, signatureKid: e.signatureKid ?? null, manifestSha256: e.manifestSha256 ?? null, durationMs: e.durationMs ?? null, prevHash: e.prevHash })))) {
                return false;
            }
            prev = e.hash;
        }
        return true;
    }
}
//# sourceMappingURL=audit.js.map