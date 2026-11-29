/**
 * Origin classification for agent identity URLs and target origins.
 *
 * Shared by the verifier and the bounded-agent SDK (and any other code that
 * must block private/loopback targets). Pure, dependency-free, and portable
 * across browsers, edge workers, and Node.
 */
export type HostClass = 'public' | 'loopback' | 'private' | 'link-local' | 'reserved' | 'invalid';
/** Classify a hostname or IP literal (no DNS resolution). */
export declare function classifyHostname(host: string): HostClass;
/** True for origins that must be blocked unless explicitly allowlisted. */
export declare function isPrivateOrLoopbackHost(host: string): boolean;
/** True when the host is a literal IP address. */
export declare function isIpLiteral(host: string): boolean;
//# sourceMappingURL=hostPolicy.d.ts.map