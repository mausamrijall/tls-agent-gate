/** SHA-256 digest. Accepts strings (UTF-8), bytes, or ArrayBuffers. */
export declare function sha256(data: string | Uint8Array | ArrayBuffer): Promise<Uint8Array>;
/** SHA-256 as lowercase hex. Used for `bodySha256` / `manifestSha256` in signatures. */
export declare function sha256Hex(data: string | Uint8Array | ArrayBuffer): Promise<string>;
//# sourceMappingURL=sha256.d.ts.map