/** The signed release list's anchor for a `fides-cvm/v1` upstream, and checking an allowlist against it. */
import { sha256BareHex, utf8Bytes } from "@gray/attest";
import { verifyAllowlist } from "./allowlist.ts";
import { asFidesFail, FIDES_CVM_PROTOCOL, type FidesExpectedWeights, type FidesFailureCode, type FidesTrustAnchors } from "./types.ts";

/** One `attested_upstreams` entry whose `protocol` is `fides-cvm/v1`. */
export interface FidesUpstreamAnchor {
  readonly protocol: typeof FIDES_CVM_PROTOCOL;
  readonly id: string;
  /** The gateways' hosts. */
  readonly trusted_hosts: readonly string[];
  /** The allowlist owners' keys, as OpenSSH public key lines without a comment. */
  readonly owner_keys: readonly string[];
  /** The lowest allowlist version anybody may accept. */
  readonly min_allowlist_version: number;
  /** The model builds a machine may serve. */
  readonly expected_weights: readonly { readonly model: string; readonly revision: string; readonly manifest_sha256: string }[];
  readonly retire_after?: bigint | null;
}

/**
 * The name the anchor's allowlist floor is kept under, beside the other protocol's genesis hashes: 64 lower hex.
 * It depends on the id alone, which an anchor never changes.
 */
export function fidesFloorKey(anchorId: string): string {
  return sha256BareHex(utf8Bytes(`${FIDES_CVM_PROTOCOL}\n${anchorId}`));
}

/** The verifier's trust anchors for `anchor`, with the highest allowlist version already seen when that is higher. */
export function fidesTrustAnchors(anchor: FidesUpstreamAnchor, seenAllowlistVersion = 0): FidesTrustAnchors {
  return {
    ownerKeys: anchor.owner_keys,
    minAllowlistVersion: Math.max(anchor.min_allowlist_version, seenAllowlistVersion),
    expectedWeights: anchor.expected_weights.map((build): FidesExpectedWeights => ({
      model: build.model,
      revision: build.revision,
      manifestSha256: build.manifest_sha256,
    })),
  };
}

/** What one entry of an allowlist admits: any of its images with any of its configurations (SHA-256, lower hex). */
export interface FidesAdmitted {
  readonly images: readonly { readonly mrtd: string; readonly rtmr0: string; readonly rtmr1: string; readonly rtmr2: string }[];
  readonly configs: readonly string[];
}

export type FidesAllowlistCheck =
  | { readonly ok: true; readonly version: number; readonly sha256: string; readonly admits: readonly FidesAdmitted[] }
  | { readonly ok: false; readonly code: FidesFailureCode; readonly detail: string };

/** Verifies a gateway's allowlist answer against `anchor`: an owner's signature, canonical form, version and expiry. */
export async function checkFidesAllowlist(answer: Uint8Array | string, anchor: FidesUpstreamAnchor, nowMs: number): Promise<FidesAllowlistCheck> {
  try {
    const { version, sha256, policies } = await verifyAllowlist(answer, fidesTrustAnchors(anchor), nowMs);
    return { ok: true, version, sha256, admits: policies.map(({ images, configs }) => ({ images, configs: [...configs] })) };
  } catch (error) {
    const { code, message } = asFidesFail(error);
    return { ok: false, code, detail: message };
  }
}
