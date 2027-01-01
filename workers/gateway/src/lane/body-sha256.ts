/**
 * The SHA-256 of a body a lane holds whole, in lowercase hex, by the runtime's own code (`node:crypto`) and not the JavaScript
 * hash of @gray/attest: a lane runs its JavaScript on one thread, and each request's body is hashed for its receipt and for
 * the hop to a stack VM. It answers at once, so the callers stay synchronous. The digest is the same.
 */
import { createHash } from "node:crypto";

export function bodySha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}
