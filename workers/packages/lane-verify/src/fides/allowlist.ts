/**
 * The owner-signed `fides-allowlist/1` document, and matching a node against it.
 *
 * A node must match one entry as a whole: image, configuration, TCB verdict and GPUs all from the same entry. An entry
 * with a member this verifier does not know is never matched, since the member may be a condition.
 */
import { jcsText, sha256BareHex, utf8Bytes } from "@gray/attest";
import { get, isObject, type Json, type JsonObject } from "@gray/json";
import { parseStrictJsonCapped, readHex64, readHex96, readSafeInt, readStrictObject, readString, readStringArray } from "../c8s/json.ts";
import type { VerifiedNvidiaCcDevice } from "../nvidia-cc/index.ts";
import { parseSshPublicKey, verifySshSignature } from "./sshsig.ts";
import { fail, FIDES_LIMITS, type FidesTdxMeasurements, type FidesTrustAnchors } from "./types.ts";

export const ALLOWLIST_NAMESPACE = "fides-allowlist";
export const GPU_NODE = "gpu-node";

export interface GpuNodePolicy {
  readonly configs: ReadonlySet<string>;
  readonly images: readonly Omit<FidesTdxMeasurements, "rtmr3">[];
  readonly maxAgeMs: number;
  readonly acceptsUpToDate: boolean;
  readonly gpu: { readonly arch: string | null; readonly count: number; readonly drivers: readonly string[]; readonly vbios: readonly string[] };
}

export interface VerifiedAllowlist {
  readonly version: number;
  readonly sha256: string;
  readonly signerFingerprint: string;
  readonly expiresAtMs: number;
  /** The entries a TDX node with NVIDIA GPUs can match. */
  readonly policies: readonly GpuNodePolicy[];
}

/** Reads an RFC 3339 UTC time with millisecond or whole-second precision. */
export function readTime(value: Json | undefined, label: string): number {
  const text = readString(value, label);
  const ms = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$/.test(text) ? Date.parse(text) : Number.NaN;
  if (Number.isNaN(ms)) fail("invalid_schema", `${label}: not an RFC 3339 UTC time`);
  return ms;
}

function readTokens(value: Json | undefined, label: string): string[] {
  const tokens = readStringArray(value, label);
  if (tokens.length === 0 || tokens.some((token) => token === "")) fail("invalid_schema", `${label}: expected non-empty strings`);
  return tokens;
}

const only = (value: Json | undefined, members: readonly string[]): value is JsonObject =>
  value !== undefined && isObject(value) && Object.keys(value).every((key) => members.includes(key));

/** Reads one `gpu-node` entry; null when it is for another TEE or accelerator, or sets a condition unknown here. */
function readPolicy(entry: Json, label: string): GpuNodePolicy | null {
  const tee = get(entry, "tee");
  const accelerators = get(entry, "accelerators");
  const tdx = get(tee ?? null, "intel-tdx");
  const gpu = get(accelerators ?? null, "nvidia-cc");
  if (
    !only(entry, ["kind", "tee", "tcb", "configs", "accelerators", "maxAgeSec"]) ||
    !only(tee, ["intel-tdx"]) || !only(tdx, ["measurements"]) ||
    !only(accelerators, ["nvidia-cc"]) || !only(gpu, ["arch", "count", "driver", "vbios"]) ||
    !only(get(entry, "tcb"), ["accept"])
  ) {
    return null;
  }
  if (get(entry, "kind") !== GPU_NODE) fail("invalid_schema", `${label}.kind: expected "${GPU_NODE}"`);
  const measurements = get(tdx, "measurements");
  if (!Array.isArray(measurements)) fail("invalid_schema", `${label}.tee: expected measurements`);
  const arch = get(gpu, "arch");
  return {
    configs: new Set(readTokens(get(entry, "configs"), `${label}.configs`).map((hash, i) => readHex64(hash, `${label}.configs[${i}]`))),
    images: measurements.map((raw, i) => {
      const at = `${label}.tee.measurements[${i}]`;
      const image = readStrictObject(raw, at, ["mrtd", "rtmr0", "rtmr1", "rtmr2"]);
      return {
        mrtd: readHex96(get(image, "mrtd"), `${at}.mrtd`),
        rtmr0: readHex96(get(image, "rtmr0"), `${at}.rtmr0`),
        rtmr1: readHex96(get(image, "rtmr1"), `${at}.rtmr1`),
        rtmr2: readHex96(get(image, "rtmr2"), `${at}.rtmr2`),
      };
    }),
    maxAgeMs: readSafeInt(get(entry, "maxAgeSec"), `${label}.maxAgeSec`, 1, 86_400) * 1000,
    acceptsUpToDate: readTokens(get(get(entry, "tcb") ?? null, "accept"), `${label}.tcb.accept`).includes("up-to-date"),
    gpu: {
      arch: arch === undefined ? null : readString(arch, `${label}.arch`),
      count: readSafeInt(get(gpu, "count"), `${label}.count`, 1, 64),
      drivers: readTokens(get(gpu, "driver"), `${label}.driver`),
      vbios: readTokens(get(gpu, "vbios"), `${label}.vbios`).map((version) => version.toUpperCase()),
    },
  };
}

/** Verifies the gateway's allowlist answer: signature, canonical form, version floor and expiry. */
export async function verifyAllowlist(body: Uint8Array | string, anchors: FidesTrustAnchors, nowMs: number): Promise<VerifiedAllowlist> {
  if (anchors.ownerKeys.length === 0 || anchors.ownerKeys.length > FIDES_LIMITS.MAX_OWNER_KEYS) {
    fail("trust_anchor_invalid", "expected at least one owner key");
  }
  if (!Number.isSafeInteger(anchors.minAllowlistVersion) || anchors.minAllowlistVersion < 0) {
    fail("trust_anchor_invalid", "minAllowlistVersion is not a version");
  }
  const owners = anchors.ownerKeys.map(parseSshPublicKey);
  const { value: envelope } = parseStrictJsonCapped(body, FIDES_LIMITS.MAX_ALLOWLIST_BYTES, "allowlist answer");
  readStrictObject(envelope, "allowlist answer", ["text", "signature", "version"]);
  const text = readString(get(envelope, "text"), "allowlist answer.text");
  // The signature first: nothing of the document is read before an owner is known to have signed it.
  const signer = await verifySshSignature(readString(get(envelope, "signature"), "allowlist answer.signature"), utf8Bytes(text), ALLOWLIST_NAMESPACE, owners);

  const { value: doc } = parseStrictJsonCapped(text, FIDES_LIMITS.MAX_ALLOWLIST_BYTES, "allowlist");
  let canonical: string;
  try {
    canonical = jcsText(doc);
  } catch (error) {
    fail("allowlist_not_canonical", error instanceof Error ? error.message : String(error));
  }
  if (canonical !== text) fail("allowlist_not_canonical", "the allowlist is not in RFC 8785 form");
  readStrictObject(doc, "allowlist", ["v", "version", "issued_at", "expires_at", "hops"]);
  if (get(doc, "v") !== "fides-allowlist/1") fail("invalid_schema", 'allowlist.v: expected "fides-allowlist/1"');
  const version = readSafeInt(get(doc, "version"), "allowlist.version", 1);
  if (version !== readSafeInt(get(envelope, "version"), "allowlist answer.version", 1)) {
    fail("invalid_schema", "the answer and the signed allowlist name different versions");
  }
  if (version < anchors.minAllowlistVersion) {
    fail("allowlist_rollback", `allowlist version ${version} is older than ${anchors.minAllowlistVersion}, seen before`);
  }
  const issuedAtMs = readTime(get(doc, "issued_at"), "allowlist.issued_at");
  const expiresAtMs = readTime(get(doc, "expires_at"), "allowlist.expires_at");
  if (issuedAtMs > nowMs + FIDES_LIMITS.CLOCK_SKEW_MS) fail("allowlist_expired", "the allowlist is from the future");
  // A signed allowlist stays usable until it expires, so a long lifetime keeps a revoked machine admitted that long.
  const lifetimeLimitMs = FIDES_LIMITS.MAX_ALLOWLIST_LIFETIME_MS + FIDES_LIMITS.CLOCK_SKEW_MS;
  if (expiresAtMs - issuedAtMs > lifetimeLimitMs) {
    fail("allowlist_lifetime_exceeded", `the allowlist is valid for ${expiresAtMs - issuedAtMs} ms, more than ${lifetimeLimitMs} ms`);
  }
  if (nowMs >= expiresAtMs) fail("allowlist_expired", `the allowlist expired at ${expiresAtMs}`);

  const entries = get(get(doc, "hops") ?? null, GPU_NODE);
  if (!Array.isArray(entries)) fail("invalid_schema", `allowlist.hops: no ${GPU_NODE} entries`);
  return {
    version,
    sha256: sha256BareHex(utf8Bytes(text)),
    signerFingerprint: signer.fingerprint,
    expiresAtMs,
    policies: entries.map((entry, i) => readPolicy(entry, `allowlist.${GPU_NODE}[${i}]`)).filter((policy) => policy !== null),
  };
}

const archOf = (gpu: VerifiedNvidiaCcDevice): string => (gpu.chip.startsWith("GB1") ? "BLACKWELL" : "UNKNOWN");

/** The entry that admits this node as a whole. */
export function matchPolicy(
  allowlist: VerifiedAllowlist,
  measured: FidesTdxMeasurements,
  configSha256: string,
  gpus: readonly VerifiedNvidiaCcDevice[],
): GpuNodePolicy {
  const matched = allowlist.policies.find((policy) =>
    policy.acceptsUpToDate &&
    policy.configs.has(configSha256) &&
    policy.images.some((i) => i.mrtd === measured.mrtd && i.rtmr0 === measured.rtmr0 && i.rtmr1 === measured.rtmr1 && i.rtmr2 === measured.rtmr2) &&
    policy.gpu.count === gpus.length &&
    gpus.every((gpu) =>
      policy.gpu.drivers.includes(gpu.driverVersion) &&
      policy.gpu.vbios.includes(gpu.vbiosVersion) &&
      (policy.gpu.arch === null || policy.gpu.arch === archOf(gpu))));
  if (matched === undefined) {
    fail("allowlist_no_match", `no single allowlist entry admits this image, configuration ${configSha256} and ${gpus.length} GPUs together`);
  }
  return matched;
}
