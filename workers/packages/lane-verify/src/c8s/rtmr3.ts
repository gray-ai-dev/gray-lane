/**
 * Pure Intel TDX RTMR[3] launch-seed and allowlist policy history replay for C8s nodes.
 *
 * Formulas shared with C8s (`runtimemeasure` / `nriImagePolicy.measurePolicies`):
 * - Launch seed: `SHA-384(0x00 * 48 || launchFileSha384)`
 * - Policy extend: `SHA-384(reg || SHA-384(utf8("sha256:<64 lowercase hex>")))`
 */
import { bytesToLowerHex, utf8Bytes } from "@gray/attest";
import { sha384 } from "@noble/hashes/sha2.js";
import { concatBytes, hexToBytes } from "./json.ts";
import { C8S_LIMITS, fail } from "./types.ts";

const CANONICAL_SHA256_DIGEST = /^sha256:[0-9a-f]{64}$/;

/** Computes the initial RTMR[3] seed from a 48-byte SHA-384 launch-file digest: `SHA-384(0^48 || digest)`. */
export function launchSeedHex(digest48: Uint8Array): string {
  if (digest48.length !== 48) {
    fail("rtmr3_mismatch", `launch seed requires 48-byte SHA-384 digest, got ${digest48.length}`);
  }
  const buf = new Uint8Array(96);
  buf.set(digest48, 48);
  return bytesToLowerHex(sha384(buf));
}

/** Extends a 48-byte RTMR[3] register with one canonical `sha256:<64 hex>` policy digest. */
export function extendRtmr3(reg48: Uint8Array, canonicalDigest: string): Uint8Array {
  const eventDigest = sha384(utf8Bytes(canonicalDigest));
  return sha384(concatBytes(reg48, eventDigest));
}

/** Validates a node's reported `measured_policies` journal. */
export function validateMeasuredPolicies(raw: unknown): string[] {
  if (!Array.isArray(raw)) {
    fail("rtmr3_mismatch", "measured_policies must be an array of canonical sha256 digests");
  }
  if (raw.length === 0) {
    fail("rtmr3_mismatch", "measured_policies is empty: node proved no enforced policy history");
  }
  if (raw.length > C8S_LIMITS.MAX_MEASURED_POLICIES) {
    fail(
      "rtmr3_mismatch",
      `measured_policies has ${raw.length} entries, exceeding maximum ${C8S_LIMITS.MAX_MEASURED_POLICIES}`,
    );
  }
  const out: string[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const entry = raw[i];
    if (typeof entry !== "string" || !CANONICAL_SHA256_DIGEST.test(entry)) {
      fail("rtmr3_mismatch", `measured_policies[${i}] is not a canonical sha256:<64 hex> digest`);
    }
    out.push(entry);
  }
  return out;
}

/**
 * Replays `measured` onto `seedHex` and returns the shortest non-empty prefix whose resulting
 * register equals `quoteRtmr3Hex` (the journal is read after the quote, so it may run ahead).
 * Returns `null` when no prefix matches.
 */
export function replayMeasuredPolicies(
  seedHex: string,
  measured: readonly string[],
  quoteRtmr3Hex: string,
): string[] | null {
  let reg = hexToBytes(seedHex);
  for (let i = 0; i < measured.length; i += 1) {
    reg = extendRtmr3(reg, measured[i]!);
    if (bytesToLowerHex(reg) === quoteRtmr3Hex) {
      return measured.slice(0, i + 1);
    }
  }
  return null;
}
