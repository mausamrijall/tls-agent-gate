/**
 * Origin classification for agent identity URLs. We must never let a
 * caller anchor its identity to a private/loopback origin unless the site
 * operator has explicitly allowlisted a dev key — otherwise this becomes
 * a trivial SSRF / spoofing bypass.
 *
 * This module is pure (no `node:net`), so it runs on Cloudflare Workers,
 * browsers, and Node alike.
 */
export type HostClass = 'public' | 'loopback' | 'private' | 'link-local' | 'reserved' | 'invalid';
/** Classify a hostname or IP literal (no DNS resolution). */
export declare function classifyHostname(host: string): HostClass;
/** True for origins that must be blocked unless explicitly allowlisted. */
export declare function isPrivateOrLoopbackHost(host: string): boolean;
/** True when the host is a literal IP address. */
export declare function isIpLiteral(host: string): boolean;
//# sourceMappingURL=hostPolicy.d.ts.map