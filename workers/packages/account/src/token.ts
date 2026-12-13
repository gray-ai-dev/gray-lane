import { isRegion, MAX_SHARD_COUNT, type ShardAddress } from "./address.ts";
import { ID_PATTERN, isAmount, isId } from "./validate.ts";

/**
 * Hold tokens (docs/cloudflare-native.md section 5.2, scaling.md section 3): a shard writes no row
 * for a hold. It signs what it held instead, and the gateway brings the token back to settle or
 * release. The token names its shard, so settlement goes back to the shard that holds the money
 * whatever K is by then (scaling.md section 5, production change 4).
 *
 * Signed with HMAC-SHA256 through WebCrypto. The signed string follows the shape of credit's
 * canonical message (workers/credit/src/lib/canonical.ts): a domain line, then each field on its
 * own line. No field can hold a newline (ids follow ID_PATTERN, the rest are decimal integers or
 * the words `client` / `gateway`),
 * and an absent key or key period is the empty line, which no present value can be.
 *
 * Versions: a token carries its version (`v`), and the domain line names it, so a signature of one
 * version never verifies as another. A shard reads only the version it issues (TOKEN_VERSION): any
 * other is not a token it can read, and settle and release answer `bad_token`. Version 2 added
 * `requestAt` (docs/cloudflare-native/database.md 3.2). A version 1 token, issued before, is refused
 * by that rule: its request is not charged, and its hold, lost in the restart that brought version 2,
 * goes back to the root with the rest of the allowance in doubt (docs/cloudflare-native.md 5.5).
 */

export const TOKEN_VERSION = 2;
export const TOKEN_DOMAIN = `gray-hold-v${TOKEN_VERSION}`;

export interface HoldClaims {
  readonly v: typeof TOKEN_VERSION;
  readonly shard: ShardAddress;
  /** The shard's epoch when it issued the hold; a restart starts a new one. */
  readonly epoch: number;
  /** The hold's number within its epoch. `epoch.seq` is unique per shard. */
  readonly seq: number;
  readonly requestKey: string;
  /** The request key is the client's Idempotency-Key: how the request ends is written down by key (AdmitInput.clientKey). */
  readonly clientKey: boolean;
  readonly attempt: number;
  readonly keyId: string | null;
  /** Start of the key's spend period the hold counts in; null when the key has no spend limit. */
  readonly keyPeriod: number | null;
  /** The most the request may be charged (M). */
  readonly bound: number;
  /** What the shard held from its allowance: M, or less in debt mode (docs/holds-debt-mode.md 3.5). */
  readonly held: number;
  /**
   * When the gateway received the request (ms since the epoch, AdmitInput.requestAt): fixed once per
   * request, the same in every hold of it, checked against the shard's clock at admission. Every
   * batch item of the hold carries it (BatchItem.requestAt), and the ledger and the request log are
   * partitioned by it (docs/cloudflare-native/database.md 3.2).
   */
  readonly requestAt: number;
  /** When this shard issued the hold, by its own clock. */
  readonly issuedAt: number;
  readonly expiresAt: number;
  /** Optional authenticated settlement mode bound at admit (omitted on standard public/v2 tokens). */
  readonly settlementMode?: string;
  /** Optional authenticated pool id bound at admit (omitted on standard public/v2 tokens). */
  readonly privatePoolId?: string;
  /** Optional authenticated tariff version (> 0) bound at admit (omitted on standard public/v2 tokens). */
  readonly clearingVersion?: number;
  /** Optional authenticated reserved worst-case loss (micro-USD, >= 0) bound at admit (omitted on standard public/v2 tokens). */
  readonly reservedWorstCaseLoss?: number;
  /**
   * The soft cap's tail (key-cap.ts): of `bound`, the part held in the key's tail pool `keytail/<keyId>/<keyPeriod>`;
   * the rest, `bound - keyTail`, is held in the key's limit. Absent when the limit held all of `bound` (every token
   * before the soft cap, and every token while it is off): the canonical string is then the one it always was.
   */
  readonly keyTail?: number;
  /**
   * A committed private pool's request (design section 5): of `held`, the part held in the term commitment's pool
   * `commit/<commitmentId>` (`commitShare`); the rest of `held` is held in the spend allowance. Both or neither; absent
   * when nothing was drawn from a commitment (every token before it, and every other request): the canonical string is
   * then the one it always was.
   */
  readonly commitmentId?: string;
  readonly commitShare?: number;
}

export interface HoldToken extends HoldClaims {
  /** Which signing key; rotation keeps the old one valid until its tokens expire (section 7). */
  readonly kid: string;
  /** Base64url HMAC-SHA256 of `canonicalHold(kid, claims)`. */
  readonly sig: string;
}

/** Strict single-line claim token check: matches `ID_PATTERN` (non-empty, 1..128 safe chars, zero CR/LF). */
function isTokenClaimWord(v: unknown): v is string {
  return typeof v === "string" && v.length > 0 && !v.includes("\n") && !v.includes("\r") && isId(v);
}

export function canonicalHold(kid: string, c: HoldClaims): string {
  if (c.settlementMode !== undefined && !isTokenClaimWord(c.settlementMode)) {
    throw new RangeError("invalid hold settlementMode claim");
  }
  if (c.privatePoolId !== undefined && !isTokenClaimWord(c.privatePoolId)) {
    throw new RangeError("invalid hold privatePoolId claim");
  }
  if (c.clearingVersion !== undefined && (!isUint(c.clearingVersion) || c.clearingVersion === 0)) {
    throw new RangeError("invalid hold clearingVersion claim");
  }
  if (c.reservedWorstCaseLoss !== undefined && !isAmount(c.reservedWorstCaseLoss)) {
    throw new RangeError("invalid hold reservedWorstCaseLoss claim");
  }
  if (c.keyTail !== undefined && !validKeyTail(c.keyTail, c.keyId, c.keyPeriod, c.bound)) {
    throw new RangeError("invalid hold keyTail claim");
  }
  if ((c.commitmentId !== undefined || c.commitShare !== undefined) && !validCommitClaims(c.commitmentId, c.commitShare, c.held)) {
    throw new RangeError("invalid hold commitment claims");
  }
  const base = [
    TOKEN_DOMAIN,
    kid,
    c.shard.workspace,
    c.shard.region,
    String(c.shard.index),
    String(c.epoch),
    String(c.seq),
    c.requestKey,
    c.clientKey ? "client" : "gateway",
    String(c.attempt),
    c.keyId ?? "",
    c.keyPeriod === null ? "" : String(c.keyPeriod),
    String(c.bound),
    String(c.held),
    String(c.requestAt),
    String(c.issuedAt),
    String(c.expiresAt),
  ];
  // Byte-identical 17-line format when all optional claims are absent (public / Stage 1 overlay / lane tokens), and
  // the 21-line one when only the four overlay claims may be present: the soft cap's `keyTail` is a 22nd line, written
  // only when present, so no token issued without a tail reads differently.
  if (
    c.settlementMode !== undefined ||
    c.privatePoolId !== undefined ||
    c.clearingVersion !== undefined ||
    c.reservedWorstCaseLoss !== undefined ||
    c.keyTail !== undefined ||
    c.commitmentId !== undefined
  ) {
    base.push(
      c.settlementMode ?? "",
      c.privatePoolId ?? "",
      c.clearingVersion === undefined ? "" : String(c.clearingVersion),
      c.reservedWorstCaseLoss === undefined ? "" : String(c.reservedWorstCaseLoss),
    );
  }
  // The commitment's two lines come after the tail's, which is written empty when a commitment comes without a tail.
  if (c.keyTail !== undefined || c.commitmentId !== undefined) base.push(c.keyTail === undefined ? "" : String(c.keyTail));
  if (c.commitmentId !== undefined) base.push(c.commitmentId, String(c.commitShare));
  return base.join("\n");
}

/**
 * HMAC-SHA256 keys shorter than the hash output (32 bytes) are "strongly discouraged"
 * (RFC 2104 section 3); 32 bytes is the floor.
 */
export const MIN_HOLD_KEY_BYTES = 32;

const ENCODER = new TextEncoder();

function base64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function fromBase64url(s: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) return null;
  try {
    const bin = atob(s.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (s.length % 4)) % 4));
    return Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
  } catch {
    return null;
  }
}

function fromBase64(s: string): Uint8Array | null {
  try {
    const bin = atob(s);
    return Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
  } catch {
    return null;
  }
}

export class HoldKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "HoldKeyError";
  }
}

/**
 * The signing keys of hold tokens, from the secret ACCOUNT_HOLD_KEYS:
 * `kid:base64[,kid:base64...]`. The first key signs; every key listed verifies, so a rotation
 * adds the new key in front and drops the old one once the longest token has expired.
 */
export class HoldKeyring {
  private readonly keys: ReadonlyMap<string, Promise<CryptoKey>>;
  readonly signingKid: string;

  private constructor(entries: readonly (readonly [string, Uint8Array])[]) {
    const keys = new Map<string, Promise<CryptoKey>>();
    for (const [kid, raw] of entries) {
      keys.set(kid, crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]));
    }
    this.keys = keys;
    this.signingKid = entries[0]![0];
  }

  /** Parses the secret; throws HoldKeyError naming the problem, never echoing key material. */
  static parse(secret: unknown): HoldKeyring {
    if (typeof secret !== "string" || secret.trim() === "") throw new HoldKeyError("ACCOUNT_HOLD_KEYS is not set");
    const entries: [string, Uint8Array][] = [];
    for (const [i, part] of secret.split(",").entries()) {
      const at = part.indexOf(":");
      const kid = at < 0 ? "" : part.slice(0, at).trim();
      if (!ID_PATTERN.test(kid)) throw new HoldKeyError(`ACCOUNT_HOLD_KEYS entry ${i + 1}: the key id must match [A-Za-z0-9_.:-]{1,128}, then ':'`);
      if (entries.some(([k]) => k === kid)) throw new HoldKeyError(`ACCOUNT_HOLD_KEYS entry ${i + 1}: key id ${kid} is listed twice`);
      const raw = fromBase64(part.slice(at + 1).trim());
      if (raw === null) throw new HoldKeyError(`ACCOUNT_HOLD_KEYS entry ${i + 1} (${kid}): the key is not base64`);
      if (raw.byteLength < MIN_HOLD_KEY_BYTES) throw new HoldKeyError(`ACCOUNT_HOLD_KEYS entry ${i + 1} (${kid}): the key has ${raw.byteLength} bytes, at least ${MIN_HOLD_KEY_BYTES} are required`);
      entries.push([kid, raw]);
    }
    return new HoldKeyring(entries);
  }

  async sign(claims: HoldClaims): Promise<HoldToken> {
    const kid = this.signingKid;
    const key = await this.keys.get(kid)!;
    const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, ENCODER.encode(canonicalHold(kid, claims))));
    return { ...claims, kid, sig: base64url(sig) };
  }

  /** The claims of a well-formed token signed by a listed key, or null. Constant-time comparison (WebCrypto verify). */
  async verify(token: unknown): Promise<HoldClaims | null> {
    const t = holdTokenShape(token);
    if (!t) return null;
    const key = this.keys.get(t.kid);
    const sig = fromBase64url(t.sig);
    if (!key || !sig) return null;
    const ok = await crypto.subtle.verify("HMAC", await key, sig, ENCODER.encode(canonicalHold(t.kid, t)));
    return ok ? claimsOf(t) : null;
  }
}

function claimsOf(t: HoldToken): HoldClaims {
  return {
    v: TOKEN_VERSION,
    shard: { workspace: t.shard.workspace, region: t.shard.region, index: t.shard.index },
    epoch: t.epoch,
    seq: t.seq,
    requestKey: t.requestKey,
    clientKey: t.clientKey,
    attempt: t.attempt,
    keyId: t.keyId,
    keyPeriod: t.keyPeriod,
    bound: t.bound,
    held: t.held,
    requestAt: t.requestAt,
    issuedAt: t.issuedAt,
    expiresAt: t.expiresAt,
    ...(t.settlementMode === undefined ? {} : { settlementMode: t.settlementMode }),
    ...(t.privatePoolId === undefined ? {} : { privatePoolId: t.privatePoolId }),
    ...(t.clearingVersion === undefined ? {} : { clearingVersion: t.clearingVersion }),
    ...(t.reservedWorstCaseLoss === undefined ? {} : { reservedWorstCaseLoss: t.reservedWorstCaseLoss }),
    ...(t.keyTail === undefined ? {} : { keyTail: t.keyTail }),
    ...(t.commitmentId === undefined ? {} : { commitmentId: t.commitmentId, commitShare: t.commitShare! }),
  };
}

/** A commit share names its commitment and is part of what is held: above 0, at most `held`. */
function validCommitClaims(commitmentId: unknown, commitShare: unknown, held: number): boolean {
  return isTokenClaimWord(commitmentId) && isAmount(commitShare) && commitShare > 0 && commitShare <= held;
}

/** A tail is part of a limited key's bound: above 0, below the bound (the limit holds the rest, which is above 0). */
function validKeyTail(tail: unknown, keyId: string | null, keyPeriod: number | null, bound: number): boolean {
  return isAmount(tail) && tail > 0 && tail < bound && keyId !== null && keyPeriod !== null;
}

const isUint = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

/** The token when it is of this version (TOKEN_VERSION) and every field has the right type and range, else null. */
function holdTokenShape(v: unknown): HoldToken | null {
  if (v === null || typeof v !== "object") return null;
  const t = v as Record<string, unknown>;
  const s = t.shard as Record<string, unknown> | null | undefined;
  if (t.v !== TOKEN_VERSION || !isId(t.kid) || typeof t.sig !== "string" || t.sig.length > 128) return null;
  if (!s || typeof s !== "object" || !isId(s.workspace) || !isRegion(s.region) || !isUint(s.index) || s.index >= MAX_SHARD_COUNT) return null;
  if (!isUint(t.epoch) || !isUint(t.seq) || !isId(t.requestKey) || typeof t.clientKey !== "boolean" || !isUint(t.attempt)) return null;
  if (!(t.keyId === null || isId(t.keyId)) || !(t.keyPeriod === null || isUint(t.keyPeriod))) return null;
  if (t.keyId === null && t.keyPeriod !== null) return null;
  if (!isAmount(t.bound) || !isAmount(t.held) || t.held > t.bound || !isUint(t.requestAt) || !isUint(t.issuedAt) || !isUint(t.expiresAt)) return null;
  if (t.settlementMode !== undefined && !isTokenClaimWord(t.settlementMode)) return null;
  if (t.privatePoolId !== undefined && !isTokenClaimWord(t.privatePoolId)) return null;
  if (t.clearingVersion !== undefined && (!isUint(t.clearingVersion) || t.clearingVersion === 0)) return null;
  if (t.reservedWorstCaseLoss !== undefined && !isAmount(t.reservedWorstCaseLoss)) return null;
  if (t.keyTail !== undefined && !validKeyTail(t.keyTail, t.keyId as string | null, t.keyPeriod as number | null, t.bound as number)) return null;
  if ((t.commitmentId !== undefined || t.commitShare !== undefined) && !validCommitClaims(t.commitmentId, t.commitShare, t.held as number)) return null;
  return t as unknown as HoldToken;
}
