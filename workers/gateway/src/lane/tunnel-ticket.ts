import { ed25519Verify, lowerHexBytes } from "@gray/attest";
import {
  isTunnelTicketPublicKey,
  parseTunnelTicket,
  PEER_TUNNEL_TICKET_DOMAIN,
  PEER_TUNNEL_TICKET_HEADER,
  signTunnelTicket,
  TUNNEL_TICKET_AUD_PATTERN,
  TUNNEL_TICKET_LIMITS,
  TUNNEL_TICKET_PURPOSES,
  tunnelTicketMessage,
  type TunnelTicketClaims,
  type TunnelTicketPurpose,
} from "@gray/control/tunnel-ticket";

/**
 * Short-lived Ed25519-signed tickets for the entry's reserved authenticated tunnel pool
 * (`GET /v1/peer/tunnel/<relay>`).
 *
 * The wire format, constants and signing helpers live in `@gray/control/tunnel-ticket` so the console (minter),
 * gateway entry (verifier) and relay-kit (sender) share one definition. Entries hold only the 32-byte public key
 * (`LANE_TUNNEL_TICKET_PUBLIC_KEY`), so a compromised entry cannot mint tickets.
 */

export {
  isTunnelTicketPublicKey,
  parseTunnelTicket,
  PEER_TUNNEL_TICKET_DOMAIN,
  PEER_TUNNEL_TICKET_HEADER,
  signTunnelTicket,
  TUNNEL_TICKET_LIMITS,
  TUNNEL_TICKET_PURPOSES,
  tunnelTicketMessage,
  type TunnelTicketClaims,
  type TunnelTicketPurpose,
};

export type TunnelTicketRefusal =
  | "peer_tunnel_ticket_invalid"
  | "peer_tunnel_ticket_expired"
  | "peer_tunnel_ticket_replayed"
  | "peer_tunnel_overloaded";

export type TunnelTicketVerdict =
  | { readonly ok: true; readonly claims: TunnelTicketClaims }
  | { readonly ok: false; readonly status: 403 | 503; readonly code: TunnelTicketRefusal };

export interface TunnelTicketVerifierOptions {
  /** 32-byte raw Ed25519 public key as 64 lowercase hex characters. */
  readonly publicKeyHex: string;
  /** Entry hostnames accepted in `aud` in addition to the shared `"lane"` audience. */
  readonly audiences?: readonly string[];
  readonly clock: () => number;
  readonly maxNoncesPerRelay?: number;
  /**
   * Whether a verified ticket's nonce is recorded and checked for replay (default true). False only for a verifier
   * whose verdict is never used (peer-link.ts `#costTickets`): it then holds no nonce at all, so no ticket, however
   * many or for whatever relay name, grows its memory.
   */
  readonly recordNonces?: boolean;
}

/**
 * Verifies Ed25519 tunnel tickets and tracks seen nonces until their `exp`, partitioned per relay.
 *
 * Signature and claim checks run before touching the replay table so unauthenticated traffic cannot
 * consume replay capacity. Partitioning per relay ensures one relay saturating its nonce cap only
 * fails closed (503) for itself and never blocks other relays. Unexpired nonces are never evicted.
 */
export class TunnelTicketVerifier {
  readonly #publicKey: Uint8Array;
  readonly #audiences: ReadonlySet<string>;
  readonly #clock: () => number;
  readonly #maxNoncesPerRelay: number;
  readonly #recordNonces: boolean;
  /** `relay -> (nonce -> expMs)` for verified tickets whose expiry has not yet passed. */
  readonly #seenByRelay = new Map<string, Map<string, number>>();

  constructor(options: TunnelTicketVerifierOptions) {
    const bytes = isTunnelTicketPublicKey(options.publicKeyHex) ? lowerHexBytes(options.publicKeyHex) : null;
    if (bytes === null || bytes.length !== 32) {
      throw new Error("tunnel ticket public key must be 64 lowercase hex (32-byte Ed25519 public key)");
    }
    this.#publicKey = bytes;
    const aud = new Set<string>(["lane"]);
    for (const name of options.audiences ?? []) {
      const normalized = name.trim().toLowerCase();
      if (TUNNEL_TICKET_AUD_PATTERN.test(normalized)) aud.add(normalized);
    }
    this.#audiences = aud;
    this.#clock = options.clock;
    this.#maxNoncesPerRelay = options.maxNoncesPerRelay ?? TUNNEL_TICKET_LIMITS.maxNoncesPerRelay;
    this.#recordNonces = options.recordNonces ?? true;
  }

  /** Whether verified nonces are recorded (`TunnelTicketVerifierOptions.recordNonces`). */
  get recordsNonces(): boolean {
    return this.#recordNonces;
  }

  /** Total unexpired nonces held across all relays (for tests and diagnostics). */
  get nonceCount(): number {
    let total = 0;
    for (const seen of this.#seenByRelay.values()) total += seen.size;
    return total;
  }

  /** Unexpired nonces currently held for one relay (for tests and diagnostics). */
  nonceCountFor(relay: string): number {
    return this.#seenByRelay.get(relay)?.size ?? 0;
  }

  async verify(raw: string, expectedRelay: string): Promise<TunnelTicketVerdict> {
    const parsed = parseTunnelTicket(raw);
    if (parsed === null) return { ok: false, status: 403, code: "peer_tunnel_ticket_invalid" };
    const { claims, signature } = parsed;
    if (claims.relay !== expectedRelay) return { ok: false, status: 403, code: "peer_tunnel_ticket_invalid" };
    if (!this.#audiences.has(claims.aud)) return { ok: false, status: 403, code: "peer_tunnel_ticket_invalid" };
    if (claims.exp <= claims.iat || claims.exp - claims.iat > TUNNEL_TICKET_LIMITS.maxTtlSeconds) {
      return { ok: false, status: 403, code: "peer_tunnel_ticket_invalid" };
    }
    const nowMs = this.#clock();
    const nowSec = nowMs / 1000;
    if (claims.iat > nowSec + TUNNEL_TICKET_LIMITS.maxSkewSeconds) {
      return { ok: false, status: 403, code: "peer_tunnel_ticket_invalid" };
    }
    if (nowSec >= claims.exp) {
      return { ok: false, status: 403, code: "peer_tunnel_ticket_expired" };
    }
    // Verify the Ed25519 signature BEFORE consulting or mutating the replay cache.
    const verified = await ed25519Verify(this.#publicKey, tunnelTicketMessage(claims), signature);
    if (!verified) return { ok: false, status: 403, code: "peer_tunnel_ticket_invalid" };
    if (!this.#recordNonces) return { ok: true, claims };
    this.#pruneRelay(expectedRelay, nowMs);
    let seen = this.#seenByRelay.get(expectedRelay);
    if (seen !== undefined && seen.has(claims.nonce)) {
      return { ok: false, status: 403, code: "peer_tunnel_ticket_replayed" };
    }
    if (seen !== undefined && seen.size >= this.#maxNoncesPerRelay) {
      return { ok: false, status: 503, code: "peer_tunnel_overloaded" };
    }
    if (seen === undefined) {
      seen = new Map<string, number>();
      this.#seenByRelay.set(expectedRelay, seen);
    }
    seen.set(claims.nonce, claims.exp * 1000);
    return { ok: true, claims };
  }

  #pruneRelay(relay: string, nowMs: number): void {
    const seen = this.#seenByRelay.get(relay);
    if (seen === undefined) return;
    for (const [nonce, expMs] of seen) {
      if (nowMs >= expMs) seen.delete(nonce);
    }
    if (seen.size === 0) this.#seenByRelay.delete(relay);
  }
}
