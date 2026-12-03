/**
 * What a relay submits, and what its signature covers.
 *
 * A bundle is `{relay_id, version, module, templates, signature}`. The signature is Ed25519 by the
 * relay's registered key over the ACI canonical JSON (JCS) of
 *
 *     {"relay_id":…,"version":7,"module_sha256":"…","templates_sha256":"…"}
 *
 * where `module_sha256` is SHA-256 of the uploaded bytes and `templates_sha256` is SHA-256 of the
 * canonical JSON of the registry entries. Why a signature at all: sealing the upload to an attested
 * key gives confidentiality, not origin authentication (review.md §2.7, item 2 — dstack's envelope
 * is explicitly confidentiality-only, and anyone with VMM access can substitute the ciphertext). The
 * signature is what says "this is the relay's module", and it is checked here, inside the TEE,
 * against a key that the relay registered and Gray pinned.
 *
 * The template digest is taken over a canonical form, not over the submitted JSON: the entries are
 * sorted by id, `positions` and `protocols` are sorted, and every value is what @gray/lane's
 * registry would hold. A registry is a set, so two submissions that differ only in the order the
 * relay wrote its arrays are the same policy and sign the same bytes — and there is one canonical
 * form for the relay to sign and for the host to verify, published here as {@link templateDigest}.
 *
 * Transport is not this package's job: how the bundle reaches the TEE (encrypted to an attested key)
 * belongs to the intake package. This one takes bytes and a signature.
 */
import { ed25519Verify, jcsBytes } from "@gray/attest";
import { compareUtf8, type Json } from "@gray/json";
import { createTemplateRegistry, refusal, sha256Hex, type Refusal, type RelayTemplate } from "@gray/lane";

/** A relay's submission: the module, the templates it may append, and the relay's signature. */
export interface RelayPolicyBundle {
  readonly relayId: string;
  readonly version: bigint;
  readonly moduleBytes: Uint8Array;
  readonly templates: readonly RelayTemplate[];
  /** TEE-06: optional Unix timestamp in seconds when the bundle was issued; signed in the claim when present. */
  readonly issuedAt?: bigint;
  /** TEE-06: optional Unix timestamp in seconds when the bundle expires; signed in the claim when present. */
  readonly expiresAt?: bigint;
  /** 64 bytes: RFC 8032 Ed25519 over {@link policyClaimBytes}. */
  readonly signature: Uint8Array;
}

/** The signed statement: everything a receipt's policy fields rest on. */
export interface PolicyClaim {
  readonly relay_id: string;
  readonly version: bigint;
  readonly module_sha256: string;
  readonly templates_sha256: string;
  readonly issued_at?: bigint;
  readonly expires_at?: bigint;
}

/** The largest version a bundle may carry: the u64 `preparePolicy` enforces. */
const U64_MAX = 0xffff_ffff_ffff_ffffn;

/** TEE-06: default maximum age of a policy bundle carrying `issued_at` without an explicit `expires_at` (7 days). */
export const DEFAULT_POLICY_MAX_AGE_SECONDS = 7n * 24n * 3600n;
/** TEE-06: default allowed clock skew into the future for `issued_at` (5 minutes). */
export const DEFAULT_POLICY_MAX_SKEW_SECONDS = 300n;

/** Options for validating policy bundle freshness when `issued_at` / `expires_at` is present. */
export interface PolicyFreshnessOptions {
  /** Current Unix time in seconds; defaults to `Math.floor(Date.now() / 1000)`. */
  readonly nowSecs?: bigint;
  /** Maximum bundle age in seconds when `issued_at` is present without `expires_at`. */
  readonly maxAgeSeconds?: bigint;
  /** Allowed future skew in seconds for `issued_at`. */
  readonly maxSkewSeconds?: bigint;
}

/** Why a bundle is refused before anything loads it. */
export type BundleRefusalCode =
  | "invalid_bundle"
  | "invalid_signature"
  | "invalid_templates"
  | "invalid_module"
  | "bundle_expired"
  | "bundle_not_yet_valid";

/** The canonical JSON of a template registry: the array a digest is taken over. */
export function canonicalTemplates(templates: readonly RelayTemplate[]): Json {
  return [...templates]
    .sort((left, right) => compareUtf8(left.id, right.id))
    .map(
      (template): Json => ({
        id: template.id,
        text: template.text,
        positions: [...template.positions].sort(compareUtf8),
        protocols: [...template.protocols].sort(compareUtf8),
        maxTextBytes: BigInt(template.maxTextBytes),
      }),
    );
}

/**
 * SHA-256 of the canonical JSON of `templates`: the `templates_sha256` a relay signs and the host
 * recomputes. A template whose text holds a lone surrogate is not canonicalizable (it has no UTF-8
 * bytes) and is refused.
 */
export function templateDigest(
  templates: readonly RelayTemplate[],
): { readonly ok: true; readonly sha256: string } | Refusal<BundleRefusalCode> {
  for (const template of templates) {
    if (typeof template?.text !== "string" || !template.text.isWellFormed()) {
      return refusal("invalid_templates", "a template's text is not well-formed UTF-16");
    }
    if (typeof template.id !== "string" || template.id.length === 0) {
      return refusal("invalid_templates", "a template has no id");
    }
  }
  try {
    return { ok: true, sha256: sha256Hex(jcsBytes(canonicalTemplates(templates))) };
  } catch {
    return refusal("invalid_templates", "the templates are not ACI-canonicalizable");
  }
}

/** The claim a bundle's signature covers, computed from the bundle's own bytes. */
export function policyClaim(bundle: {
  readonly relayId: string;
  readonly version: bigint;
  readonly moduleBytes: Uint8Array;
  readonly templates: readonly RelayTemplate[];
  readonly issuedAt?: bigint;
  readonly expiresAt?: bigint;
}): { readonly ok: true; readonly claim: PolicyClaim } | Refusal<BundleRefusalCode> {
  if (typeof bundle.relayId !== "string" || bundle.relayId.length === 0) {
    return refusal("invalid_bundle", "the bundle has no relay id");
  }
  // The u64 bound is enforced here, where the version is signed, not only at `preparePolicy`: a
  // version outside u64 canonicalises to bytes a receipt cannot carry and a store cannot accept.
  if (typeof bundle.version !== "bigint" || bundle.version < 0n || bundle.version > U64_MAX) {
    return refusal("invalid_bundle", "the bundle's version is not a u64");
  }
  if (bundle.issuedAt !== undefined && (typeof bundle.issuedAt !== "bigint" || bundle.issuedAt < 0n || bundle.issuedAt > U64_MAX)) {
    return refusal("invalid_bundle", "the bundle's issued_at is not a u64");
  }
  if (bundle.expiresAt !== undefined && (typeof bundle.expiresAt !== "bigint" || bundle.expiresAt < 0n || bundle.expiresAt > U64_MAX)) {
    return refusal("invalid_bundle", "the bundle's expires_at is not a u64");
  }
  if (bundle.issuedAt !== undefined && bundle.expiresAt !== undefined && bundle.expiresAt <= bundle.issuedAt) {
    return refusal("invalid_bundle", "the bundle's expires_at must be after issued_at");
  }
  if (!(bundle.moduleBytes instanceof Uint8Array) || bundle.moduleBytes.length === 0) {
    return refusal("invalid_module", "the bundle holds no module bytes");
  }
  if (!Array.isArray(bundle.templates)) return refusal("invalid_templates", "the bundle's templates are not an array");
  const digest = templateDigest(bundle.templates);
  if (!digest.ok) return digest;
  return {
    ok: true,
    claim: {
      relay_id: bundle.relayId,
      version: bundle.version,
      module_sha256: sha256Hex(bundle.moduleBytes),
      templates_sha256: digest.sha256,
      ...(bundle.issuedAt === undefined ? {} : { issued_at: bundle.issuedAt }),
      ...(bundle.expiresAt === undefined ? {} : { expires_at: bundle.expiresAt }),
    },
  };
}

/** The signature preimage: the claim as ACI canonical JSON, which is what a relay signs. */
export function policyClaimBytes(claim: PolicyClaim): Uint8Array {
  return jcsBytes({
    relay_id: claim.relay_id,
    version: claim.version,
    module_sha256: claim.module_sha256,
    templates_sha256: claim.templates_sha256,
    ...(claim.issued_at === undefined ? {} : { issued_at: claim.issued_at }),
    ...(claim.expires_at === undefined ? {} : { expires_at: claim.expires_at }),
  });
}

/**
 * The claim bytes, as a refusal rather than a throw: `jcsBytes` throws on a value outside its
 * integer range, and a `PolicyClaim` built by hand (rather than by {@link policyClaim}, which
 * bounds the version to u64) can hold one. Verification wraps the canonicalisation in this so a
 * malformed claim can never escape the bundle API as an exception (VERIFY RP-8).
 */
function claimBytes(claim: PolicyClaim): { readonly ok: true; readonly bytes: Uint8Array } | Refusal<BundleRefusalCode> {
  try {
    return { ok: true, bytes: policyClaimBytes(claim) };
  } catch {
    return refusal("invalid_bundle", "the claim is not ACI-canonicalizable");
  }
}

/**
 * TEE-06: validate optional `issued_at` / `expires_at` freshness on a policy claim. Legacy claims
 * without either field pass; when present, expired or future-skewed claims are refused.
 */
export function checkPolicyFreshness(
  claim: Pick<PolicyClaim, "issued_at" | "expires_at">,
  options: PolicyFreshnessOptions = {},
): { readonly ok: true } | Refusal<BundleRefusalCode> {
  if (claim.issued_at === undefined && claim.expires_at === undefined) return { ok: true };
  if (claim.issued_at !== undefined && (typeof claim.issued_at !== "bigint" || claim.issued_at < 0n || claim.issued_at > U64_MAX)) {
    return refusal("invalid_bundle", "the bundle's issued_at is not a u64");
  }
  if (claim.expires_at !== undefined && (typeof claim.expires_at !== "bigint" || claim.expires_at < 0n || claim.expires_at > U64_MAX)) {
    return refusal("invalid_bundle", "the bundle's expires_at is not a u64");
  }
  if (claim.issued_at !== undefined && claim.expires_at !== undefined && claim.expires_at <= claim.issued_at) {
    return refusal("invalid_bundle", "the bundle's expires_at must be after issued_at");
  }
  const nowSecs = options.nowSecs ?? BigInt(Math.floor(Date.now() / 1000));
  const maxSkewSeconds = options.maxSkewSeconds ?? DEFAULT_POLICY_MAX_SKEW_SECONDS;
  const maxAgeSeconds = options.maxAgeSeconds ?? DEFAULT_POLICY_MAX_AGE_SECONDS;
  if (claim.issued_at !== undefined && claim.issued_at > nowSecs + maxSkewSeconds) {
    return refusal("bundle_not_yet_valid", "the bundle's issued_at is in the future");
  }
  if (claim.expires_at !== undefined && nowSecs >= claim.expires_at) {
    return refusal("bundle_expired", "the bundle has expired");
  }
  if (claim.issued_at !== undefined && claim.expires_at === undefined && nowSecs > claim.issued_at + maxAgeSeconds) {
    return refusal("bundle_expired", "the bundle's issued_at is older than the host allows");
  }
  return { ok: true };
}

/**
 * TEE-10: verify the relay's Ed25519 signature and optional freshness over the lightweight signed claim
 * (~200 bytes), before decoding or hashing a multi-MiB WASM module and templates payload.
 */
export async function verifyPolicyClaimSignature(
  claim: PolicyClaim,
  signature: Uint8Array,
  relayPublicKey: Uint8Array,
  options: PolicyFreshnessOptions = {},
): Promise<{ readonly ok: true; readonly claim: PolicyClaim } | Refusal<BundleRefusalCode>> {
  if (!(signature instanceof Uint8Array) || signature.length !== 64) {
    return refusal("invalid_signature", "the bundle's signature is not 64 bytes");
  }
  if (!(relayPublicKey instanceof Uint8Array) || relayPublicKey.length !== 32) {
    return refusal("invalid_signature", "the relay's public key is not 32 bytes");
  }
  const preimage = claimBytes(claim);
  if (!preimage.ok) return preimage;
  let verified = false;
  try {
    verified = await ed25519Verify(relayPublicKey, preimage.bytes, signature);
  } catch {
    verified = false;
  }
  if (!verified) return refusal("invalid_signature", "the bundle's signature does not verify against the relay's key");
  const fresh = checkPolicyFreshness(claim, options);
  if (!fresh.ok) return fresh;
  return { ok: true, claim };
}

/**
 * Check a bundle's signature against the relay's registered public key. The claim is recomputed from
 * the bytes being submitted, so a signature cannot describe a different module or a different set of
 * templates than the ones that will be stored.
 */
export async function verifyPolicyBundle(
  bundle: RelayPolicyBundle,
  relayPublicKey: Uint8Array,
  options: PolicyFreshnessOptions = {},
): Promise<{ readonly ok: true; readonly claim: PolicyClaim } | Refusal<BundleRefusalCode>> {
  const claimed = policyClaim(bundle);
  if (!claimed.ok) return claimed;
  // The signature must be spent on a registry the lane could actually build: a bundle whose
  // templates `createTemplateRegistry` refuses can never become a policy, so it is refused here
  // rather than being verified authentic and failing later (VERIFY RP-9).
  const registry = createTemplateRegistry(bundle.templates);
  if (!registry.ok) return refusal("invalid_templates", registry.detail);
  return verifyPolicyClaimSignature(claimed.claim, bundle.signature, relayPublicKey, options);
}
