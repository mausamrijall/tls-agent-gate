/**
 * Lightweight Trust Inspector: records trust-related events and renders a
 * small panel so users can see exactly who was verified, which headers were
 * exchanged, and which decisions were made.
 */
import type { ManifestHeaderParams } from '@tls-agent-gate/core';
export type TrustEventKind = 'consent-granted' | 'consent-denied' | 'outbound-signed' | 'inbound-verified' | 'inbound-unverified' | 'sandbox-fetch';
export interface TrustEvent {
    kind: TrustEventKind;
    at: number;
    detail: Record<string, unknown>;
}
export interface VerifiedAgentEntry {
    domain: string;
    verifiedAt: string;
    keyId?: string;
    algorithm?: string;
    manifest?: ManifestHeaderParams | null;
}
export declare class TrustInspector {
    private events;
    private agents;
    add(event: TrustEvent): void;
    list(): readonly TrustEvent[];
    verifiedAgents(): Map<string, VerifiedAgentEntry>;
    /** Render the inspector panel into a container element. */
    renderInto(el: HTMLElement): void;
}
//# sourceMappingURL=trust-inspector.d.ts.map