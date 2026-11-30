import { jcsBytes, lowerHexBytes, utf8Bytes } from "@gray/attest";
import { parseStrict } from "@gray/json";
import { z } from "zod";
import { LANE_RELAY_ID_PATTERN } from "./endpoint.ts";
import { STACK_PANEL_VIEW_MAX_SKEW_MS, STACK_PANEL_VIEW_NONCE_PATTERN } from "./stack.ts";

/**
 * Short-lived Ed25519-signed tickets for the confidential entry's reserved authenticated tunnel pool
 * (`GET /v1/peer/tunnel/<relay>`), shared by:
 *
 * - `gray-console`, which holds the dedicated Ed25519 signing seed (`LANE_TUNNEL_TICKET_PRIVATE_KEY`) and mints
 *   tickets at `POST /v1/lane-stack/tunnel-ticket` after verifying the relay's signature;
 * - `gray-gateway` (the entry), which holds only the corresponding 32-byte public key (`LANE_TUNNEL_TICKET_PUBLIC_KEY`)
 *   and verifies tickets before admitting a tunnel into the reserved pool;
 * - `@gray/relay-kit` (`gray-assistant`), which signs the issuance request with the relay key and sends the minted
 *   ticket in `x-gray-tunnel-ticket` on every tunnel upgrade.
 */

export const PEER_TUNNEL_TICKET_HEADER = "x-gray-tunnel-ticket";

/** Domain separation prefix signed by the tunnel ticket Ed25519 key. */
export const PEER_TUNNEL_TICKET_DOMAIN = "gray-tunnel-ticket/v1\n";

export const TUNNEL_TICKET_PURPOSES = ["assistant", "release", "health"] as const;
export type TunnelTicketPurpose = (typeof TUNNEL_TICKET_PURPOSES)[number];

export const TUNNEL_TICKET_LIMITS = Object.freeze({
  /** Maximum ticket header length in ASCII characters. */
  maxWireLength: 1024,
  /** Maximum lifetime (`exp - iat`) in seconds. */
  maxTtlSeconds: 60,
  /** Maximum allowed future clock skew on `iat` in seconds. */
  maxSkewSeconds: 10,
  /** Maximum unexpired nonces held per relay; saturation refuses only that relay without evicting live nonces. */
  maxNoncesPerRelay: 256,
});

/** Signed claims of one tunnel ticket. */
export interface TunnelTicketClaims {
  readonly relay: string;
  readonly purpose: TunnelTicketPurpose;
  /** The entry's DNS name, or `"lane"` for the shared entry name. */
  readonly aud: string;
  /** Issued-at timestamp in whole Unix seconds. */
  readonly iat: number;
  /** Expiry timestamp in whole Unix seconds (`iat < exp <= iat + 60`). */
  readonly exp: number;
  /** Unique per-ticket nonce (16-64 URL-safe characters), rejected on replay within `exp`. */
  readonly nonce: string;
}

const HEX64 = /^[0-9a-f]{64}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;
const SIGNATURE = /^[A-Za-z0-9_-]{86}$/;
export const TUNNEL_TICKET_NONCE_PATTERN = /^[A-Za-z0-9_-]{16,64}$/;
export const TUNNEL_TICKET_AUD_PATTERN = /^[a-z0-9.-]{1,253}$/;
const PURPOSES: ReadonlySet<string> = new Set(TUNNEL_TICKET_PURPOSES);
const EXPECTED_KEYS = new Set(["relay", "purpose", "aud", "iat", "exp", "nonce"]);

/** Standard unpadded base64url (RFC 4648 §5) encoding, pure JS for Node and workerd. */
function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/**
 * Canonical unpadded base64url (RFC 4648 §5) decoding; returns null for padding, non-URL alphabet, invalid length, or
 * non-zero trailing unused bits.
 */
function decodeBase64Url(text: string): Uint8Array | null {
  if (text.length === 0 || !B64URL.test(text) || text.length % 4 === 1) return null;
  const standard = text.replaceAll("-", "+").replaceAll("_", "/");
  const padded = standard + "=".repeat((4 - (standard.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    return null;
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  // Enforce canonical encoding so non-zero trailing bits in the last character are rejected.
  if (encodeBase64Url(out) !== text) return null;
  return out;
}

/** Whether `aud` is `"lane"` or a syntactically valid lowercase DNS host / IPv4 literal (no empty labels). */
export function isValidTunnelTicketAudience(aud: string): boolean {
  if (!TUNNEL_TICKET_AUD_PATTERN.test(aud)) return false;
  if (aud === "lane") return true;
  if (aud.startsWith(".") || aud.endsWith(".") || aud.includes("..")) return false;
  const labels = aud.split(".");
  return labels.every((label) => label.length >= 1 && label.length <= 63 && !label.startsWith("-") && !label.endsWith("-"));
}

/** The canonical bytes covered by a tunnel ticket's Ed25519 signature. */
export function tunnelTicketMessage(claims: TunnelTicketClaims): Uint8Array {
  const body = jcsBytes({
    relay: claims.relay,
    purpose: claims.purpose,
    aud: claims.aud,
    iat: BigInt(claims.iat),
    exp: BigInt(claims.exp),
    nonce: claims.nonce,
  });
  const domain = utf8Bytes(PEER_TUNNEL_TICKET_DOMAIN);
  const out = new Uint8Array(domain.length + body.length);
  out.set(domain);
  out.set(body, domain.length);
  return out;
}

/** Signs a tunnel ticket as `<base64url(JCS(claims))>.<base64url(ed25519_sig)>`. */
export async function signTunnelTicket(
  signer: { sign(message: Uint8Array): Promise<Uint8Array> },
  claims: TunnelTicketClaims,
): Promise<string> {
  const payload = jcsBytes({
    relay: claims.relay,
    purpose: claims.purpose,
    aud: claims.aud,
    iat: BigInt(claims.iat),
    exp: BigInt(claims.exp),
    nonce: claims.nonce,
  });
  const sig = await signer.sign(tunnelTicketMessage(claims));
  return `${encodeBase64Url(payload)}.${encodeBase64Url(sig)}`;
}

function readWholeSeconds(value: unknown): number | null {
  if (typeof value === "bigint") {
    if (value < 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) return null;
    return Number(value);
  }
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return value;
  return null;
}

/** Strictly parses `<base64url(payload)>.<base64url(sig)>` without verifying the signature. */
export function parseTunnelTicket(raw: string): { readonly claims: TunnelTicketClaims; readonly signature: Uint8Array } | null {
  if (raw.length === 0 || raw.length > TUNNEL_TICKET_LIMITS.maxWireLength) return null;
  const dot = raw.indexOf(".");
  if (dot <= 0 || dot !== raw.lastIndexOf(".")) return null;
  const payloadPart = raw.slice(0, dot);
  const sigPart = raw.slice(dot + 1);
  if (!B64URL.test(payloadPart) || !SIGNATURE.test(sigPart)) return null;
  const payloadBytes = decodeBase64Url(payloadPart);
  const signature = decodeBase64Url(sigPart);
  if (payloadBytes === null || signature === null || signature.length !== 64) return null;
  let parsed: unknown;
  try {
    parsed = parseStrict(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(payloadBytes));
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null;
  const record = parsed as Record<string, unknown>;
  const keys = Object.keys(record);
  if (keys.length !== EXPECTED_KEYS.size || keys.some((k) => !EXPECTED_KEYS.has(k))) return null;
  const { relay, purpose, aud, iat: rawIat, exp: rawExp, nonce } = record;
  const iat = readWholeSeconds(rawIat);
  const exp = readWholeSeconds(rawExp);
  if (
    typeof relay !== "string" || !LANE_RELAY_ID_PATTERN.test(relay) ||
    typeof purpose !== "string" || !PURPOSES.has(purpose) ||
    typeof aud !== "string" || !TUNNEL_TICKET_AUD_PATTERN.test(aud) ||
    iat === null || exp === null ||
    typeof nonce !== "string" || !TUNNEL_TICKET_NONCE_PATTERN.test(nonce)
  ) {
    return null;
  }
  return {
    claims: { relay, purpose: purpose as TunnelTicketPurpose, aud, iat, exp, nonce },
    signature,
  };
}

export function isTunnelTicketPublicKey(value: string): boolean {
  return HEX64.test(value);
}

/** Parses a 32-byte lowercase hex Ed25519 seed, or returns null. */
export function tunnelTicketSeedBytes(value: string): Uint8Array | null {
  if (!HEX64.test(value)) return null;
  const bytes = lowerHexBytes(value);
  return bytes !== null && bytes.length === 32 ? bytes : null;
}

// ------------------------------------------------------------------------------- relay-signed issuance request

/** Console public route where a relay requests one short-lived tunnel ticket, signed with its lane key. */
export const LANE_STACK_TUNNEL_TICKET_PATH = "/v1/lane-stack/tunnel-ticket";

/** Domain line of the relay-signed ticket issuance request, distinct from every other relay-signed route. */
export const STACK_TUNNEL_TICKET_DOMAIN = "gray-relay-tunnel-ticket/v1";

/** How far `issued_ms` may be from Gray's clock, either way (same window as panel-view / account-* routes). */
export const STACK_TUNNEL_TICKET_MAX_SKEW_MS = STACK_PANEL_VIEW_MAX_SKEW_MS;

const u64 = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);

/**
 * One relay's request for a short-lived tunnel ticket (`POST /v1/lane-stack/tunnel-ticket`), signed with the relay's
 * lane key (`relaySigningKey`). `aud` narrows the ticket to one entry hostname; when omitted, the console mints for
 * the shared `"lane"` audience.
 */
export const stackTunnelTicketRequestSchema = z
  .object({
    relay_id: z.string().regex(LANE_RELAY_ID_PATTERN),
    issued_ms: u64,
    nonce: z.string().regex(STACK_PANEL_VIEW_NONCE_PATTERN),
    purpose: z.enum(TUNNEL_TICKET_PURPOSES),
    aud: z
      .string()
      .refine(isValidTunnelTicketAudience, { message: "aud must be 'lane' or a lowercase DNS hostname" })
      .optional(),
  })
  .strict();
export type StackTunnelTicketRequest = z.infer<typeof stackTunnelTicketRequestSchema>;

/** The request and the relay's Ed25519 signature over `stackTunnelTicketMessage`, 128 lower-case hex digits. */
export const stackTunnelTicketReportSchema = z
  .object({ request: stackTunnelTicketRequestSchema, signature: z.string().regex(/^[0-9a-f]{128}$/) })
  .strict();
export type StackTunnelTicketReport = z.infer<typeof stackTunnelTicketReportSchema>;

/**
 * The canonical bytes the relay signs: the domain, `relay_id`, `issued_ms`, `nonce`, `purpose`, and `aud` (`-` when
 * absent, `=` + value when present so no value can collide with `-`), one field per line.
 */
export function stackTunnelTicketMessage(r: StackTunnelTicketRequest): Uint8Array {
  return utf8Bytes([STACK_TUNNEL_TICKET_DOMAIN, r.relay_id, String(r.issued_ms), r.nonce, r.purpose, r.aud === undefined ? "-" : `=${r.aud}`].join("\n"));
}

/** Console's 200 answer to `POST /v1/lane-stack/tunnel-ticket`. */
export const stackTunnelTicketAnswerSchema = z
  .object({
    ticket: z.string().min(1).max(TUNNEL_TICKET_LIMITS.maxWireLength),
    expires_at: u64.min(1),
  })
  .strict();
export type StackTunnelTicketAnswer = z.infer<typeof stackTunnelTicketAnswerSchema>;
