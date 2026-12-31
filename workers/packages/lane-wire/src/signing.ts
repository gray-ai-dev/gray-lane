import { bytesToLowerHex, ed25519Sign, ed25519Verify, lowerHexBytes, sha256BareHex } from "@gray/attest";
import { BridgeWireError } from "./error.ts";
import { BRIDGE_LINE_PATTERN, type BridgeOp, type BridgeCall } from "./ops.ts";

/**
 * The signed call of the lane bridge (design v2 section D, M26): domain `gray-lane-bridge-v1`, then
 * the op, the target address, the method, the request target, the timestamp, the nonce and the
 * SHA-256 of the body, one per line, no trailing newline.
 *
 * The five headers can be checked without the body (`checkBridgeRequestHeaders`): the bridge runs
 * that before it reads a body (bridge-13), so an unsigned caller cannot make it read or parse
 * megabytes, and then verifies the signature over the body it read.
 *
 * Why each part is there:
 * - **domain**: a signature made for Gray's signed service calls (`gray-credit-v1`) or for a relay
 *   scheduler (`gray-relay-scheduler-v1`) can never verify as a bridge call, and one for the bridge
 *   can never verify as either. The domain also names the version, so a later format is a new one.
 * - **op**: the bridge has several ops on one host; a signed `admit` must not be replayable as a
 *   `settle` (M26: the credit string does not bind the op).
 * - **target**: the Durable Object the call is for. Without it, an `admit` for workspace A's shard
 *   could be replayed at workspace B's shard (the bridge's path does not carry the address).
 * - **method and path**: what was signed is what is routed; the path also carries the snapshot
 *   read's `have`/`confirmed_after`, so its parameters are bound too.
 * - **timestamp and nonce**: a short acceptance window and a single use, consumed by the bridge's
 *   durable nonce table (the bridge owns that table; `BridgeReplayWindow` is the in-memory form the
 *   tests use and the shape the table must match: a nonce is remembered for the whole window a
 *   timestamp can be accepted in).
 * - **body SHA-256**: the payload, exactly as sent. A GET (`snapshot.current`) signs the empty body,
 *   whose SHA-256 is the constant `e3b0c442...`.
 *
 * **The API version** (`x-gray-api-version`, D122' & Z22):
 * - version 2 means "`scheduler.forward` carries `budget_ms`" (`scheduler.ts`); every other op is the
 *   same document at versions 1 and 2, and both versions sign the eight-line canonical string above.
 * - version 3 means present extra headers listed in `LANE_BRIDGE_SIGNED_EXTRA_HEADERS`
 *   (`x-gray-endpoint-decline-pacing`, `x-gray-endpoint-mode`) are bound into `canonicalBridgeMessage`
 *   as sorted `name:value` lines appended after `body_sha256` (requests without those headers keep the
 *   exact eight-line canonical string).
 * The CVM signs with version 3; the bridge accepts 1, 2, and 3 (`LANE_BRIDGE_API_VERSIONS`) and
 * `checkBridgeRequestHeaders` says which arrived. Calls arriving at version 1 or 2 verify over the
 * eight-line string even if extra headers are present, so pre-Z22 entries, PR #1292 v2 entries, and
 * R19b stack VMs continue working seamlessly during rollout. Deploy order: deploy `lane-bridge` before
 * any Z22 entry image (an older bridge accepting `[1, 2]` refuses version 3 loudly with 401
 * `bad_api_version`). Rewriting `x-gray-api-version` from 3 down to 2 on a v3 call that carries any
 * `LANE_BRIDGE_SIGNED_EXTRA_HEADERS` header fails with 401 `bad_signature` because the bridge verifies
 * eight lines against a 9/10-line signature. Version 1 and 2 support can be removed once no release
 * list names a v1/v2 compose.
 *
 * Defaults, documented (design v2 section D and the precedent of `workers/credit/src/lib/auth.ts`):
 * - the API version is 3, and a bridge accepts 1, 2, and 3 (`LANE_BRIDGE_API_VERSIONS`);
 * - a timestamp may be at most 60 s from the verifier's clock (`LANE_BRIDGE_MAX_SKEW_MS`);
 * - a nonce is 16 random bytes as 32 lowercase hex characters, remembered for twice the window
 *   plus one millisecond (`LANE_BRIDGE_NONCE_TTL_MS`), so a timestamp's last accepted instant is
 *   still inside the row it set at its first one (bridge-8), at most 100 000 at once;
 * - the key id is 1-64 characters of `[A-Za-z0-9._-]` (credit's `KEY_ID_RE`);
 * - signatures are lowercase hex, 64 bytes, as every signature of this lane is (ACI Appendix A).
 */
export const LANE_BRIDGE_DOMAIN = "gray-lane-bridge-v1";
/** The version the CVM signs with (v2: `scheduler.forward` carries `budget_ms`; v3: extra endpoint mode/pacing headers are bound into the signature). */
export const LANE_BRIDGE_API_VERSION = 3;
/** The versions a bridge accepts: 1 and 2 remain accepted during rollout for legacy entries and R19b stack VMs. */
export const LANE_BRIDGE_API_VERSIONS = [1, 2, 3] as const;
export type LaneBridgeApiVersion = (typeof LANE_BRIDGE_API_VERSIONS)[number];
export const LANE_BRIDGE_MAX_SKEW_MS = 60_000;
export const LANE_BRIDGE_NONCE_TTL_MS = 2 * LANE_BRIDGE_MAX_SKEW_MS + 1;
export const LANE_BRIDGE_NONCE_MAX_ENTRIES = 100_000;

/** The header family every signed Gray service call uses (credit, the relay scheduler, the bridge). */
export const LANE_BRIDGE_HEADER = Object.freeze({
  apiVersion: "x-gray-api-version",
  keyId: "x-gray-key-id",
  timestamp: "x-gray-timestamp",
  nonce: "x-gray-nonce",
  signature: "x-gray-signature",
} as const);

/**
 * Header an entry sets on `endpoint.acquire`, `endpoint.release`, and `endpoint.note` (`"1"`) when the
 * dispatcher checked and admitted the request against a non-empty `accepted_clients` allowlist on that
 * route (B2). Covered by the Ed25519 bridge signature at API version 3+; omitted on unrestricted routes
 * and pre-filter entries (preserving byte-identical signatures when absent).
 */
export const ENDPOINT_CLIENT_ADMITTED_HEADER = "x-gray-endpoint-client-admitted";
/**
 * Header an entry sets on `endpoint.acquire`, `endpoint.reserve_retry`, `endpoint.release`, and `endpoint.note`
 * (`"stream"` or `"buffered"`) to tell the bridge the request's mode for per-mode `decline-rest` without adding
 * new fields to the strict JSON request bodies. Covered by the Ed25519 bridge signature at API version 3+.
 */
export const ENDPOINT_MODE_HEADER = "x-gray-endpoint-mode";
/**
 * Header an entry sets on `endpoint.release` (`"1"`) alongside `outcome: { kind: "not_counted", reason: "relay_declined" }`
 * when the decline was pacing/rate-limit caused (`relay_pacing_declined`). Z22 bridges upgrade it to
 * `relay_pacing_declined` before calling `EndpointShardDO.release`. Covered by the Ed25519 bridge signature at API version 3+.
 */
export const ENDPOINT_DECLINE_PACING_HEADER = "x-gray-endpoint-decline-pacing";

/**
 * Extra request headers bound into `canonicalBridgeMessage` at bridge API version 3+ whenever present
 * (in sorted lowercase order). Requests without these headers—and calls at API versions 1 and 2—keep
 * the exact eight-line canonical string of `gray-lane-bridge-v1`; at API version 3+, adding, removing,
 * or modifying any listed header (or downgrading `x-gray-api-version` to 2 when any is present)
 * invalidates the Ed25519 signature.
 */
export const LANE_BRIDGE_SIGNED_EXTRA_HEADERS = [
  ENDPOINT_CLIENT_ADMITTED_HEADER,
  ENDPOINT_DECLINE_PACING_HEADER,
  ENDPOINT_MODE_HEADER,
] as const;

/**
 * Lane->bridge correlation header (`x-request-id`, kind `id`), minted solely by the lane via
 * `@gray/ledger-keys` `newRequestId` and never copied from client-supplied request headers.
 * Intentionally unsigned (excluded from `LANE_BRIDGE_SIGNED_EXTRA_HEADERS`): it is a correlation
 * label for bridge logs and response echoes, not signed evidence or a billing/policy input.
 */
export const BRIDGE_REQUEST_ID_HEADER = "x-request-id";

/** Exact wire form of a lane-minted `x-request-id` (`newRequestId`): compact lowercase RFC 9562 UUIDv7. */
export const BRIDGE_REQUEST_ID_PATTERN = /^[0-9a-f]{12}7[0-9a-f]{3}[89ab][0-9a-f]{15}$/;

/** Strictly validates a `BRIDGE_REQUEST_ID_HEADER` value; returns undefined when absent or off-shape. */
export function parseBridgeRequestIdHeader(raw: string | null | undefined): string | undefined {
  if (typeof raw !== "string") return undefined;
  return BRIDGE_REQUEST_ID_PATTERN.test(raw) ? raw : undefined;
}

/**
 * Response header `gray-lane-bridge` puts on every error answer (`fail`), carrying the error table's
 * closed code (e.g. `replayed_nonce`, `stack_config_refused`, `unknown_relay`, `nonce_unavailable`).
 * Clients leave non-2xx bodies unread (bridge-5) and read this header instead to distinguish codes
 * that share an HTTP status (such as `409 replayed_nonce` vs `409 stack_config_refused`).
 */
export const BRIDGE_ERROR_CODE_HEADER = "x-gray-bridge-code";

/** Closed wire form of a `BRIDGE_ERROR_CODE_HEADER` value: lowercase ASCII snake_case slug, 1-64 chars. */
export const BRIDGE_ERROR_CODE_PATTERN = /^[a-z][a-z0-9_]{0,63}$/;

/** Strictly validates a `BRIDGE_ERROR_CODE_HEADER` value; returns null when absent or not in closed form. */
export function parseBridgeErrorCodeHeader(raw: string | null): string | null {
  if (raw === null) return null;
  return BRIDGE_ERROR_CODE_PATTERN.test(raw) ? raw : null;
}

/**
 * Response header `gray-lane-bridge` puts on `502 object_unavailable` answers when the target
 * Durable Object threw `.overloaded === true` (value `"1"`). Clients leave non-2xx bodies unread
 * (bridge-5) and surface `.overloaded = true` on `BridgeCallError` so `admitWithRetry`,
 * `settleWithRetry`, `releaseWithRetry`, `releasePermit`, and `checkStaleKey` never retry an
 * overloaded object (P7).
 */
export const BRIDGE_ERROR_OVERLOADED_HEADER = "x-gray-bridge-overloaded";

/**
 * Response header `gray-lane-bridge` puts on `502 object_unavailable` answers when the target
 * Durable Object threw a platform reset error (code update or storage reset, value `"1"`).
 * Always paired with `BRIDGE_ERROR_RETRYABLE_HEADER = "1"` and mutually exclusive with
 * `BRIDGE_ERROR_OVERLOADED_HEADER`. Clients surface `.bridgeReset = true` on `BridgeCallError`
 * so `durableObjectReset` distinguishes a true DO reset (`admitWithRetry` and `acquirePermit`'s
 * cold repeat retry the same shard once; `releasePermit` sends `afterReset: true`) from a
 * generic retryable error.
 */
export const BRIDGE_ERROR_RESET_HEADER = "x-gray-bridge-reset";

/**
 * Response header `gray-lane-bridge` puts on `502 object_unavailable` answers when the target
 * Durable Object threw a non-overloaded platform-retryable error (DO reset or `.retryable === true`,
 * value `"1"`). Mutually exclusive with `BRIDGE_ERROR_OVERLOADED_HEADER`.
 */
export const BRIDGE_ERROR_RETRYABLE_HEADER = "x-gray-bridge-retryable";

/** Strictly parses a boolean bridge error response flag header (`"1"` -> true; anything else -> false). */
export function parseBridgeErrorFlagHeader(raw: string | null): boolean {
  return raw === "1";
}

/**
 * On every answer of `gray-lane-bridge`: how long the bridge had the call, and how long the call's own work took of that
 * (the object it asked, once the caller was checked), as `<ms>,<ms>`. An entry writes both on the line of a slow call.
 */
export const LANE_BRIDGE_TOOK_HEADER = "x-gray-bridge-took";

/** `LANE_BRIDGE_TOOK_HEADER`'s two durations; undefined when absent or not in that form. */
export function parseBridgeTookHeader(raw: string | null): { readonly bridgeMs: number; readonly workMs: number } | undefined {
  const read = raw === null ? null : /^([0-9]{1,7}),([0-9]{1,7})$/.exec(raw);
  return read === null ? undefined : { bridgeMs: Number(read[1]), workMs: Number(read[2]) };
}

/** credit's `KEY_ID_RE`, and the bridge's: one capability's key id per list entry. */
export const LANE_BRIDGE_KEY_ID_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;
/** A 16-byte nonce as lowercase hex. */
export const LANE_BRIDGE_NONCE_PATTERN = /^[0-9a-f]{32}$/;
/** A 64-byte Ed25519 signature as lowercase hex (ACI Appendix A). */
export const LANE_BRIDGE_SIGNATURE_PATTERN = /^[0-9a-f]{128}$/;
/** Unix milliseconds, no leading zero, at most 16 digits. */
export const LANE_BRIDGE_TIMESTAMP_PATTERN = /^[1-9][0-9]{0,15}$/;
/** A SHA-256 as lowercase hex, no `sha256:` prefix (the canonical string's last line). */
export const LANE_BRIDGE_SHA256_PATTERN = /^[0-9a-f]{64}$/;

/** The part of `Headers` the verifier reads; a plain object with `get` works too. */
export interface BridgeHeaderReader {
  get(name: string): string | null;
}

/** The fields the signature covers, in order. */
export interface BridgeSigningParts {
  readonly op: BridgeOp;
  readonly target: string;
  readonly method: string;
  readonly path: string;
  /** Decimal Unix milliseconds, as it travels in the header and the string. */
  readonly timestamp: string;
  readonly nonce: string;
  readonly bodySha256: string;
  /**
   * Extra signed headers (`LANE_BRIDGE_SIGNED_EXTRA_HEADERS`) present on the call, keyed by
   * lowercase header name. Omitted or empty when none are sent (preserving the exact eight-line string).
   */
  readonly signedHeaders?: Readonly<Record<string, string>>;
}

function extractSignedExtraHeaders(source: Readonly<Record<string, string>> | BridgeHeaderReader | undefined): Record<string, string> | undefined {
  if (source === undefined) return undefined;
  const out: Record<string, string> = {};
  let count = 0;
  if (typeof (source as BridgeHeaderReader).get === "function") {
    const reader = source as BridgeHeaderReader;
    for (const name of LANE_BRIDGE_SIGNED_EXTRA_HEADERS) {
      const value = reader.get(name);
      if (value !== null) {
        out[name] = value;
        count += 1;
      }
    }
  } else {
    const record = source as Readonly<Record<string, string>>;
    const byLower = new Map<string, string>();
    for (const [k, v] of Object.entries(record)) byLower.set(k.toLowerCase(), v);
    for (const name of LANE_BRIDGE_SIGNED_EXTRA_HEADERS) {
      const value = byLower.get(name);
      if (value !== undefined) {
        out[name] = value;
        count += 1;
      }
    }
  }
  return count === 0 ? undefined : out;
}

/** The canonical string: eight lines (plus one `name:value` line per present signed extra header, sorted by name) joined by `\n`, no trailing newline. */
export function canonicalBridgeMessage(parts: BridgeSigningParts): string {
  const lines = [LANE_BRIDGE_DOMAIN, parts.op, parts.target, parts.method.toUpperCase(), parts.path, parts.timestamp, parts.nonce, parts.bodySha256];
  if (parts.signedHeaders !== undefined) {
    const extraNames = LANE_BRIDGE_SIGNED_EXTRA_HEADERS.filter((name) => parts.signedHeaders![name] !== undefined).sort();
    for (const name of extraNames) lines.push(`${name}:${parts.signedHeaders[name]!}`);
  }
  return lines.join("\n");
}

/** An Ed25519 signer: the 32-byte seed, a function, or an object with `sign` (a `ReceiptKeyProvider` wrapper qualifies). */
export type BridgeSigner = Uint8Array | ((message: Uint8Array) => Promise<Uint8Array>) | { sign(message: Uint8Array): Promise<Uint8Array> };

async function signWith(signer: BridgeSigner, message: Uint8Array): Promise<Uint8Array> {
  const signature = signer instanceof Uint8Array ? await ed25519Sign(signer, message) : typeof signer === "function" ? await signer(message) : await signer.sign(message);
  if (!(signature instanceof Uint8Array) || signature.length !== 64) throw new BridgeWireError("bad_signature", null, "the signer did not return a 64-byte Ed25519 signature");
  return signature;
}

/** One signed call's headers (the body is signed but not included). */
export interface SignBridgeRequestInput {
  readonly call: BridgeCall;
  /** The signing key's id as the bridge's configuration lists it. */
  readonly keyId: string;
  readonly timestampMs: number;
  readonly nonce: string;
  readonly body: Uint8Array;
  readonly signingKey: BridgeSigner;
  /** Optional request headers; any listed in `LANE_BRIDGE_SIGNED_EXTRA_HEADERS` are bound into the signature. */
  readonly extraHeaders?: Readonly<Record<string, string>>;
}

function checkedParts(call: BridgeCall, timestamp: string, nonce: string, bodySha256: string, signedHeaders?: Readonly<Record<string, string>>): BridgeSigningParts {
  if (!BRIDGE_LINE_PATTERN.test(call.target)) throw new BridgeWireError("invalid_target");
  if (!call.path.startsWith("/") || !BRIDGE_LINE_PATTERN.test(call.path)) throw new BridgeWireError("invalid_path");
  if (!LANE_BRIDGE_TIMESTAMP_PATTERN.test(timestamp)) throw new BridgeWireError("invalid_header", LANE_BRIDGE_HEADER.timestamp);
  if (!LANE_BRIDGE_NONCE_PATTERN.test(nonce)) throw new BridgeWireError("invalid_header", LANE_BRIDGE_HEADER.nonce);
  if (!LANE_BRIDGE_SHA256_PATTERN.test(bodySha256)) throw new BridgeWireError("invalid_header", "body_sha256");
  if (signedHeaders !== undefined) {
    for (const [name, value] of Object.entries(signedHeaders)) {
      if (!BRIDGE_LINE_PATTERN.test(value)) throw new BridgeWireError("invalid_header", name);
    }
  }
  return {
    op: call.op,
    target: call.target,
    method: call.method,
    path: call.path,
    timestamp,
    nonce,
    bodySha256,
    ...(signedHeaders === undefined ? {} : { signedHeaders }),
  };
}

/** The headers of one signed bridge call. */
export async function signBridgeRequest(input: SignBridgeRequestInput): Promise<Record<string, string>> {
  if (!LANE_BRIDGE_KEY_ID_PATTERN.test(input.keyId)) throw new BridgeWireError("invalid_header", LANE_BRIDGE_HEADER.keyId);
  if (!Number.isSafeInteger(input.timestampMs) || input.timestampMs <= 0) throw new BridgeWireError("invalid_timestamp", LANE_BRIDGE_HEADER.timestamp);
  const timestamp = String(input.timestampMs);
  const bodySha256 = sha256BareHex(input.body);
  const signedHeaders = extractSignedExtraHeaders(input.extraHeaders);
  const parts = checkedParts(input.call, timestamp, input.nonce, bodySha256, signedHeaders);
  const signature = await signWith(input.signingKey, new TextEncoder().encode(canonicalBridgeMessage(parts)));
  return {
    [LANE_BRIDGE_HEADER.apiVersion]: String(LANE_BRIDGE_API_VERSION),
    [LANE_BRIDGE_HEADER.keyId]: input.keyId,
    [LANE_BRIDGE_HEADER.timestamp]: timestamp,
    [LANE_BRIDGE_HEADER.nonce]: input.nonce,
    [LANE_BRIDGE_HEADER.signature]: bytesToLowerHex(signature),
  };
}

/** Why a bridge call is not accepted. Each is a header-level refusal, never a retryable condition. */
export type BridgeRequestProblem = "missing_header" | "bad_api_version" | "bad_request" | "stale_timestamp" | "unknown_key" | "bad_signature";

/** The header half of a bridge refusal: everything but the signature over the body. */
export type BridgeHeaderProblem = Exclude<BridgeRequestProblem, "bad_signature">;

export interface CheckBridgeHeadersInput {
  readonly headers: BridgeHeaderReader;
  readonly nowMs: number;
  /** The bridge's configured key id → raw 32-byte public key; one per capability, two while rotating. */
  readonly keyFor: (keyId: string) => Uint8Array | null;
  readonly maxSkewMs?: number;
}

export type CheckBridgeHeadersResult =
  | { readonly ok: true; readonly keyId: string; readonly timestampMs: number; readonly nonce: string; readonly apiVersion: LaneBridgeApiVersion }
  | { readonly ok: false; readonly reason: BridgeHeaderProblem; readonly detail: string };

/**
 * The bridge's header-only check (bridge-13): all five headers present and in their wire forms, the
 * version one the bridge accepts, the timestamp inside the window, the key id configured. It reads no
 * body, so the bridge can refuse an unsigned or stale caller before pulling a byte of one, and it
 * answers the version that arrived, which decides how the bridge reads `scheduler.forward` (D122').
 * `verifyBridgeRequest` runs the same check and then the signature.
 */
export function checkBridgeRequestHeaders(input: CheckBridgeHeadersInput): CheckBridgeHeadersResult {
  const apiVersion = input.headers.get(LANE_BRIDGE_HEADER.apiVersion);
  const keyId = input.headers.get(LANE_BRIDGE_HEADER.keyId);
  const timestamp = input.headers.get(LANE_BRIDGE_HEADER.timestamp);
  const nonce = input.headers.get(LANE_BRIDGE_HEADER.nonce);
  const signature = input.headers.get(LANE_BRIDGE_HEADER.signature);
  if (apiVersion === null || keyId === null || timestamp === null || nonce === null || signature === null) {
    return { ok: false, reason: "missing_header", detail: "a signed call carries all five headers" };
  }
  const version = LANE_BRIDGE_API_VERSIONS.find((accepted) => String(accepted) === apiVersion);
  if (version === undefined) return { ok: false, reason: "bad_api_version", detail: `the bridge accepts versions ${LANE_BRIDGE_API_VERSIONS.join(", ")}` };
  if (!LANE_BRIDGE_KEY_ID_PATTERN.test(keyId) || !LANE_BRIDGE_TIMESTAMP_PATTERN.test(timestamp) || !LANE_BRIDGE_NONCE_PATTERN.test(nonce) || !LANE_BRIDGE_SIGNATURE_PATTERN.test(signature)) {
    return { ok: false, reason: "bad_request", detail: "a header is not in its wire form" };
  }
  const timestampMs = Number(timestamp);
  if (Math.abs(input.nowMs - timestampMs) > (input.maxSkewMs ?? LANE_BRIDGE_MAX_SKEW_MS)) return { ok: false, reason: "stale_timestamp", detail: "the timestamp is outside the acceptance window" };
  const publicKey = input.keyFor(keyId);
  if (publicKey === null || publicKey.length !== 32) return { ok: false, reason: "unknown_key", detail: `no configured key is ${keyId}` };
  return { ok: true, keyId, timestampMs, nonce, apiVersion: version };
}

export interface VerifyBridgeRequestInput {
  readonly call: BridgeCall;
  readonly headers: BridgeHeaderReader;
  readonly body: Uint8Array;
  readonly nowMs: number;
  /** The bridge's configured key id → raw 32-byte public key; one per capability, two while rotating. */
  readonly keyFor: (keyId: string) => Uint8Array | null;
  readonly maxSkewMs?: number;
}

export type VerifyBridgeRequestResult = CheckBridgeHeadersResult | { readonly ok: false; readonly reason: "bad_signature"; readonly detail: string };

/**
 * The bridge's check of one call: version, header shapes, the clock window, the signing key, then
 * the Ed25519 signature over the exact canonical string. Replay is separate (`BridgeReplayWindow`,
 * or the bridge's durable nonce table): a pure verifier remembers nothing.
 */
export async function verifyBridgeRequest(input: VerifyBridgeRequestInput): Promise<VerifyBridgeRequestResult> {
  const headers = checkBridgeRequestHeaders(input);
  if (!headers.ok) return headers;
  const signature = input.headers.get(LANE_BRIDGE_HEADER.signature)!;
  let parts: BridgeSigningParts;
  try {
    // Extra endpoint mode/pacing headers are bound into the canonical string starting at API version 3.
    // Versions 1 and 2 verify over the original eight-line string even if those headers are present
    // (preserving rollout compatibility with PR #1292 v2 entries and R19b stack VMs).
    const signedHeaders = headers.apiVersion >= 3 ? extractSignedExtraHeaders(input.headers) : undefined;
    parts = checkedParts(input.call, String(headers.timestampMs), headers.nonce, sha256BareHex(input.body), signedHeaders);
  } catch {
    return { ok: false, reason: "bad_request", detail: "the call's target, path or signed header is not a signed line" };
  }
  const signatureBytes = lowerHexBytes(signature);
  if (signatureBytes === null) return { ok: false, reason: "bad_request", detail: "the signature is not hex" };
  const publicKey = input.keyFor(headers.keyId)!;
  const verified = await ed25519Verify(publicKey, new TextEncoder().encode(canonicalBridgeMessage(parts)), signatureBytes);
  if (!verified) return { ok: false, reason: "bad_signature", detail: "the signature does not verify under the named key" };
  return { ok: true, keyId: headers.keyId, timestampMs: headers.timestampMs, nonce: headers.nonce, apiVersion: headers.apiVersion };
}

/** 16 random bytes as 32 lowercase hex characters: the nonce of one bridge call. */
export function bridgeNonce(random: (length: number) => Uint8Array = (length) => crypto.getRandomValues(new Uint8Array(length))): string {
  return bytesToLowerHex(random(16));
}

/**
 * The in-memory form of the bridge's nonce rule: a nonce is accepted once, and remembered for the
 * whole window a timestamp can be accepted in. The bridge must make the rule durable (design v2
 * section D, M26: a Durable Object is the obvious table); this class is the shape that table must
 * match, and what the tests run against. A full window fails closed (a nonce it cannot remember is
 * not accepted).
 */
export class BridgeReplayWindow {
  readonly #windowMs: number;
  readonly #maxEntries: number;
  readonly #seen = new Map<string, number>();

  constructor(options: { readonly windowMs?: number; readonly maxEntries?: number } = {}) {
    this.#windowMs = options.windowMs ?? LANE_BRIDGE_NONCE_TTL_MS;
    this.#maxEntries = options.maxEntries ?? LANE_BRIDGE_NONCE_MAX_ENTRIES;
  }

  /** Whether `nonce` is new; a repeat inside the window fails closed, as does a full window. */
  accept(nonce: string, nowMs: number): boolean {
    if (!LANE_BRIDGE_NONCE_PATTERN.test(nonce)) return false;
    this.prune(nowMs);
    const expiresAt = this.#seen.get(nonce);
    if (expiresAt !== undefined && expiresAt > nowMs) return false;
    if (this.#seen.size >= this.#maxEntries) return false;
    this.#seen.set(nonce, nowMs + this.#windowMs);
    return true;
  }

  /** Forget nonces whose acceptance window has passed. */
  prune(nowMs: number): void {
    for (const [nonce, expiresAt] of this.#seen) if (expiresAt <= nowMs) this.#seen.delete(nonce);
  }

  get size(): number {
    return this.#seen.size;
  }
}
