import { bytesToLowerHex, ed25519Verify, jcsBytes, lowerHexBytes } from "@gray/attest";
import { LANE_RELAY_ID_PATTERN } from "@gray/control";
import { base64Url, base64UrlBytes } from "@gray/lane-wire";

/**
 * The entry's side of the outbound-only channel (docs/design/relay-outbound-only.md sections 3.5, 3.6 and 5): which
 * WebSocket session a stack VM's peerlink attached belongs to which relay and boot, and whether it may carry requests.
 *
 * A session is attached with `GET /v1/peer/attach` and five required headers (`PEER_ATTACH_HEADERS`): the relay, the
 * VM's keyset digest (its boot), the session id the VM's lane chose, the time the VM signed, and the Ed25519 signature
 * of that keyset's receipt key over `"gray-lane-attach/v1\n" ‖ JCS{relay, keyset, entry, entry_spki, session, issued_ms}`.
 *
 * For cold-start protection (entry restart, replica handoff, VM reboot/rollout, or 60 s pin gap), a stack VM also sends
 * an Ed25519 co-signature in `x-gray-peer-attach-bridge` signed by its provisioned `LANE_BRIDGE_KEY_SEED` under the
 * distinct domain prefix `"gray-peer-attach-v1\n"` over the same canonical attach claims. The entry verifies this
 * co-signature against the relay's registered bridge public keys (polled from `lane-bridge` `entry.stack_keys`,
 * including overlapping keys during a rotation handoff window) BEFORE reserving any slot:
 *
 * - Pinned keyset (checked first): when a valid pin exists, the pin decides and no bridge co-signature is required or
 *   checked (so a lagging bridge key cache never refuses an attested VM). Receipt signature is verified under
 *   `pin.receiptKeys` before reserving a slot; pinned admission counts only pinned sessions so co-signed unverified
 *   sessions can never crowd out attested VMs.
 * - Valid co-signature (unpinned cold start): takes a per-relay-bounded co-signed unverified budget
 *   (`perKeyset = 4`, `cosignedUnverifiedPerRelay = 8` across keysets, isolated from both pinned and legacy unsigned
 *   pools) and preempts unsigned unverified sessions of that relay.
 * - Missing co-signature when relay has registered bridge keys (`bridgeKeys.length > 0`): refused with 403
 *   `peer_attach_bridge_required` before touching any pool (no unsigned cold-start admission).
 * - Invalid co-signature (when bridge keys are loaded): forces one rate-limited cache refresh and re-verifies once
 *   before returning 403 `peer_attach_forged`, never falling back to the unsigned pool.
 * - Bridge keys unavailable at boot (`bridgeKeysOf(relay) === null`) or relay with no registered bridge keys
 *   (`bridgeKeys.length === 0`): falls back to the strictly bounded legacy unsigned cold-start pool (`2/relay`,
 *   `2/keyset`, `64` total), never exposed on `/v1/peer/relays/<relay>/boots`, and never replacing an active/held
 *   session id (only a `missed` record of the same `(relay, keyset)`).
 * - Redial monotonicity & clock skew: non-decreasing `issued_ms` (equal or greater) is accepted when replacing a pinned
 *   or co-signed session of the same `(relay, keyset)` without downgrading a live/held pinned session (strictly older
 *   `issued_ms`, downgrades from a live/held pinned session, and cross-relay/keyset redials are refused); a pinned or
 *   co-signed attach always replaces an unsigned unverified session (preventing unsigned session-id squatting), and a
 *   `missed` record (absent from peerlink on a post-handover read) is replaceable by a same-`(relay, keyset)` redial of
 *   any kind, unsigned legacy included. All attaches use the ±10 min clock-skew window (`issuedMaxAgeMs`) so legacy
 *   partner VMs with >30 s drift can still cold-start after an entry restart before the stack co-signing rollout
 *   completes. Any attach whose `issued_ms` differs from `now` by more than 30 s (`clockSkewLogMs`) logs
 *   `lane_peer_attach_clock_skew` (`relay`, `skew_ms`).
 */

/** The domain line the receipt-key attach signature starts with. */
export const PEER_ATTACH_DOMAIN = "gray-lane-attach/v1\n";

/**
 * Distinct domain separation prefix for the stack VM's `LANE_BRIDGE_KEY_SEED` attach co-signature
 * (`x-gray-peer-attach-bridge`). Disjoint from both `PEER_ATTACH_DOMAIN` (`gray-lane-attach/v1\n`)
 * and `@gray/lane-wire`'s bridge request domain (`gray-lane-bridge-v1\n`), so no bridge request
 * signature can verify as an attach co-signature and vice versa.
 */
export const PEER_ATTACH_BRIDGE_DOMAIN = "gray-peer-attach-v1\n";

/** The attach route, the tunnel route's prefix and the health route's prefix on the entry (sections 3.5 and 5). */
export const PEER_ATTACH_PATH = "/v1/peer/attach";
export const PEER_TUNNEL_PREFIX = "/v1/peer/tunnel/";
export const PEER_RELAYS_PREFIX = "/v1/peer/relays/";

/**
 * The headers of an attach, as peerlink (PR #377, `deploy/tee/peerlink/README.md` "Interface") sends them: the keyset
 * as its digest's 64 lowercase hex (no `sha256:`), `issued_ms` in decimal, and signatures as unpadded base64url.
 */
export const PEER_ATTACH_HEADERS = Object.freeze({
  relay: "x-gray-peer-relay",
  keyset: "x-gray-peer-keyset",
  session: "x-gray-peer-session",
  issued: "x-gray-peer-issued",
  signature: "x-gray-peer-attach",
  /** Optional Ed25519 co-signature under `LANE_BRIDGE_KEY_SEED` with domain `PEER_ATTACH_BRIDGE_DOMAIN`. */
  bridgeSignature: "x-gray-peer-attach-bridge",
});

/**
 * A stack VM's proof on its own `GET /v1/aci/attestation?nonce=`, so that the entry answers it from quotes kept for
 * stack VMs (attestation.ts `AttestationGuard`) whatever the public asks for: `<relay id> <issued_ms> <signature>`, the
 * signature by the VM's `LANE_BRIDGE_KEY_SEED` over the domain line and JCS{relay, entry, nonce, issued_ms}. It opens
 * nothing else: the report is public, and a request without a proof the entry can check is answered as the public's.
 */
export const PEER_ATTEST_HEADER = "x-gray-peer-attest";
/** Distinct from the attach domains and the bridge's request domain, so no other signature of the key is a proof. */
export const PEER_ATTEST_DOMAIN = "gray-peer-attest-v1\n";

/** Section 3.5's bounds. */
export const PEER_ATTACH_LIMITS = Object.freeze({
  /** How old or ahead an attach's `issued_ms` may be (±10 min). */
  issuedMaxAgeMs: 10 * 60_000,
  /** Threshold above which an attach's `|issued_ms - now|` logs `lane_peer_attach_clock_skew` (30 s). */
  clockSkewLogMs: 30_000,
  /** Legacy unsigned cold-start unverified sessions one (relay, keyset) may hold before first attestation. */
  unverifiedPerKeyset: 2,
  /** Legacy unsigned cold-start unverified sessions one relay may hold at once (§3.5: 2, isolated from reserved slots). */
  unverifiedPerRelay: 2,
  /** Total legacy unsigned cold-start unverified sessions across all relays (strictly isolated from reserved slots). */
  maxUnverifiedTotal: 64,
  /** Co-signed unverified sessions one relay may hold across all keysets (prevents a leaked bridge key from exhausting global slots). */
  cosignedUnverifiedPerRelay: 8,
  /** How long an unverified session may stay un-seen by peerlink (handshake deadline). */
  unverifiedHandshakeMs: 5_000,
  /** How long a handshaken unverified session waits for the registry's attestation. */
  unverifiedMs: 60_000,
  /** How long a keyset whose attestation failed is refused. */
  refusedMs: 5 * 60_000,
  /** Reserved sessions per attested or co-signed (relay, keyset): 2 active + 2 handoff/restart slots. */
  perKeyset: 4,
  /** Pinned sessions in all: `perStackRelay` × stack relays + `totalSlack` (isolated from unverified pools). */
  perStackRelay: 4,
  totalSlack: 64,
  /** Open tunnels per relay in total (section 5): all 16 public when unsplit, else 8 authenticated + 8 public. */
  tunnelsPerRelay: 16,
  /** Reserved authenticated-ticket tunnels per relay when `LANE_TUNNEL_TICKET_PUBLIC_KEY` is configured. */
  tunnelsAuthPerRelay: 8,
  /** Bounded public/legacy tunnels per relay when `LANE_TUNNEL_TICKET_PUBLIC_KEY` is configured. */
  tunnelsPublicPerRelay: 8,
  /** A pin with no session for this long ends (section 3.5, O6). */
  pinIdleMs: 60_000,
  /** Maximum refused (relay, keyset) entries held in memory at once. */
  maxRefused: 1024,
  /** Maximum (relay, keyset) recency/birth entries held in memory at once. */
  maxSeen: 1024,
});

/** The signed facts of one attach. */
export interface AttachClaims {
  readonly relay: string;
  /** The VM's current keyset digest as 64 lowercase hex (the channel's form; the registry's is `sha256:<hex>`). */
  readonly keyset: string;
  /** The entry name the VM dialed (`lane.usefallback.com`). */
  readonly entry: string;
  /** The entry's TLS SPKI SHA-256 the VM observed and pinned, 64 lowercase hex. */
  readonly entry_spki: string;
  /** 32 lowercase hex digits, chosen by the VM's lane per session slot. */
  readonly session: string;
  readonly issued_ms: number;
}

/** The snapshot's own relay id rule (`@gray/control`), so every routed relay can attach. */
const RELAY_ID = LANE_RELAY_ID_PATTERN;
const KEYSET = /^[0-9a-f]{64}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const SESSION = /^[0-9a-f]{32}$/;
/** 64 bytes as unpadded base64url. */
const SIGNATURE = /^[A-Za-z0-9_-]{86}$/;
const ISSUED = /^[0-9]{1,15}$/;

/** Whether `value` is a relay id as the snapshot names them. */
export function isRelayId(value: string): boolean {
  return RELAY_ID.test(value);
}

/** Whether `value` is a keyset digest in the channel's form (64 lowercase hex). */
export function isKeysetDigest(value: string): boolean {
  return KEYSET.test(value);
}

/** The channel's keyset form (64 hex) of a registry digest (`sha256:<hex>`), or the value as it is. */
export function channelKeyset(digest: string): string {
  return digest.startsWith("sha256:") ? digest.slice("sha256:".length) : digest;
}

function attachDomainMessage(domainLine: string, claims: AttachClaims): Uint8Array {
  return underDomain(domainLine, jcsBytes({ relay: claims.relay, keyset: claims.keyset, entry: claims.entry, entry_spki: claims.entry_spki, session: claims.session, issued_ms: BigInt(claims.issued_ms) }));
}

function underDomain(domainLine: string, body: Uint8Array): Uint8Array {
  const domain = new TextEncoder().encode(domainLine);
  const out = new Uint8Array(domain.length + body.length);
  out.set(domain);
  out.set(body, domain.length);
  return out;
}

/** The bytes the receipt-key attach signature covers. */
export function attachMessage(claims: AttachClaims): Uint8Array {
  return attachDomainMessage(PEER_ATTACH_DOMAIN, claims);
}

/** The bytes the `LANE_BRIDGE_KEY_SEED` attach co-signature covers (`PEER_ATTACH_BRIDGE_DOMAIN`). */
export function attachBridgeMessage(claims: AttachClaims): Uint8Array {
  return attachDomainMessage(PEER_ATTACH_BRIDGE_DOMAIN, claims);
}

/** The VM's lane signs one attach with its keyset's receipt key (`LaneProcessState.signer`). */
export async function signAttach(signer: { sign(message: Uint8Array): Promise<Uint8Array> }, claims: AttachClaims): Promise<string> {
  return base64Url(await signer.sign(attachMessage(claims)));
}

/** The VM's lane co-signs one attach with its provisioned bridge key (`LaneProcessState.bridgeSigner`). */
export async function signAttachBridge(signer: { sign(message: Uint8Array): Promise<Uint8Array> }, claims: AttachClaims): Promise<string> {
  return base64Url(await signer.sign(attachBridgeMessage(claims)));
}

async function verifyUnderDomain(domainLine: string, publicKeys: readonly string[], claims: AttachClaims, signature: string): Promise<boolean> {
  return verifyMessage(publicKeys, attachDomainMessage(domainLine, claims), signature);
}

async function verifyMessage(publicKeys: readonly string[], message: Uint8Array, signature: string): Promise<boolean> {
  if (!SIGNATURE.test(signature)) return false;
  const sig = base64UrlBytes(signature);
  if (sig === null || sig.length !== 64) return false;
  for (const key of publicKeys) {
    const bytes = HEX64.test(key) ? lowerHexBytes(key) : null;
    if (bytes !== null && (await ed25519Verify(bytes, message, sig))) return true;
  }
  return false;
}

/** Whether `signature` (unpadded base64url) verifies over `claims` under one of `publicKeys` (64 hex each). */
export async function verifyAttach(publicKeys: readonly string[], claims: AttachClaims, signature: string): Promise<boolean> {
  return verifyUnderDomain(PEER_ATTACH_DOMAIN, publicKeys, claims, signature);
}

/** Whether `signature` (unpadded base64url) verifies as a `LANE_BRIDGE_KEY_SEED` attach co-signature under one of `publicKeys` (64 hex each). */
export async function verifyAttachBridge(publicKeys: readonly string[], claims: AttachClaims, signature: string): Promise<boolean> {
  return verifyUnderDomain(PEER_ATTACH_BRIDGE_DOMAIN, publicKeys, claims, signature);
}

/** The facts a stack VM's attestation proof signs (`PEER_ATTEST_HEADER`). */
export interface AttestProofClaims {
  readonly relay: string;
  /** The entry name the VM asked. */
  readonly entry: string;
  readonly nonce: string;
  readonly issued_ms: number;
}

const attestProofMessage = (claims: AttestProofClaims): Uint8Array =>
  underDomain(PEER_ATTEST_DOMAIN, jcsBytes({ relay: claims.relay, entry: claims.entry, nonce: claims.nonce, issued_ms: BigInt(claims.issued_ms) }));

/** The value of `PEER_ATTEST_HEADER` for `claims`. */
export async function signAttestProof(signer: { sign(message: Uint8Array): Promise<Uint8Array> }, claims: AttestProofClaims): Promise<string> {
  return `${claims.relay} ${claims.issued_ms} ${base64Url(await signer.sign(attestProofMessage(claims)))}`;
}

/** The relay a request for `nonce` at `entry` proves it is a VM of, or null: no proof, one too old, or one no registered key of the relay made. */
export async function provenAttestRelay(value: string | null, entry: string, nonce: string, nowMs: number, bridgeKeysOf: (relay: string) => readonly string[] | null): Promise<string | null> {
  const parts = value?.split(" ") ?? [];
  if (parts.length !== 3) return null;
  const [relay, issued, signature] = parts as [string, string, string];
  if (!RELAY_ID.test(relay) || !ISSUED.test(issued) || Math.abs(nowMs - Number(issued)) > PEER_ATTACH_LIMITS.issuedMaxAgeMs) return null;
  const keys = bridgeKeysOf(relay);
  if (keys === null || keys.length === 0) return null;
  return (await verifyMessage(keys, attestProofMessage({ relay, entry, nonce, issued_ms: Number(issued) }), signature)) ? relay : null;
}

/** An attach's headers, read strictly: null when one is missing or malformed. `entry` is the host the VM dialed. */
export function readAttach(
  headers: Headers,
  entry: string,
  entrySpki: string,
): { readonly claims: AttachClaims; readonly signature: string; readonly bridgeSignature: string | null } | null {
  const relay = headers.get(PEER_ATTACH_HEADERS.relay);
  const keyset = headers.get(PEER_ATTACH_HEADERS.keyset);
  const session = headers.get(PEER_ATTACH_HEADERS.session);
  const issued = headers.get(PEER_ATTACH_HEADERS.issued);
  const signature = headers.get(PEER_ATTACH_HEADERS.signature);
  if (relay === null || keyset === null || session === null || issued === null || signature === null) return null;
  if (!RELAY_ID.test(relay) || !KEYSET.test(keyset) || !SESSION.test(session) || !ISSUED.test(issued) || !SIGNATURE.test(signature)) return null;
  const bridgeSignature = headers.get(PEER_ATTACH_HEADERS.bridgeSignature);
  if (bridgeSignature !== null && !SIGNATURE.test(bridgeSignature)) return null;
  return { claims: { relay, keyset, entry, entry_spki: entrySpki, session, issued_ms: Number(issued) }, signature, bridgeSignature };
}

/** One row of peerlink's session table (`GET /v1/sessions`: `{id, relay, keyset, state, opened_ms, streams}`). */
export interface LiveSession {
  readonly session: string;
  readonly relay: string;
  readonly keyset: string;
  /** Open streams on this session (requests and tunnels). */
  readonly tunnels: number;
}

export type SessionState = "unverified" | "pinned";

/**
 * Explicit presence lifecycle of an admitted session relative to peerlink's table:
 * - `admitted`: admitted by the lane; upgrade to peerlink is still in flight (carries nothing; releasable by `abortPending`).
 * - `handed_over`: peerlink accepted the upgrade; a read from `heldFrom` on lists it while peerlink holds it.
 * - `missed`: a read from `heldFrom` on did not list it (kept until `PENDING_MS` in case peerlink was still accepting).
 * - `live`: listed by peerlink's `/v1/sessions` table.
 */
export type PeerSessionPresence =
  | { readonly kind: "admitted" }
  | { readonly kind: "handed_over"; readonly heldFrom: number }
  | { readonly kind: "missed" }
  | { readonly kind: "live" };

export interface PeerSession {
  readonly session: string;
  readonly relay: string;
  readonly keyset: string;
  state: SessionState;
  /** Whether this session's attach carried a verified `LANE_BRIDGE_KEY_SEED` co-signature. */
  readonly cosigned: boolean;
  readonly attachedMs: number;
  readonly claims: AttachClaims;
  readonly signature: string;
  tunnels: number;
  presence: PeerSessionPresence;
}

/**
 * How long an admitted session may be missing from peerlink's table before it is forgotten: the upgrade's way. Such a
 * session counts against the caps meanwhile, but carries nothing (`isHeld`): the boot it names is routed only over the
 * sessions peerlink holds.
 */
export const PENDING_MS = 10_000;

/**
 * Whether peerlink holds the session as far as this boot knows: its last read listed it (`live`), or peerlink took
 * the hand-over and no read since missed it (`handed_over`). Only such a session makes its boot routable and is
 * counted (tee peer e2e D3).
 */
function isHeld(session: PeerSession): boolean {
  return session.presence.kind === "live" || session.presence.kind === "handed_over";
}

/** A keyset pinned by the registry: its receipt keys (64 hex each) and how long the pin holds. */
export interface KeysetPin {
  readonly receiptKeys: readonly string[];
  readonly notAfterMs: number;
}

export interface PeerSessionsDeps {
  readonly clock: () => number;
  /** Whether the snapshot routes to `relay` as a stack relay. */
  readonly isStackRelay: (relay: string) => boolean;
  /** How many stack relays the snapshot names (the total cap). */
  readonly stackRelays: () => number;
  /** The registry's pin of (relay, keyset), or null. */
  readonly pinOf: (relay: string, keyset: string) => KeysetPin | null;
  /**
   * Registered stack-VM Ed25519 bridge public keys (64 hex) for `relay` (including rotation handoff keys),
   * or `null` when the entry has not yet loaded the key registry (e.g. `lane-bridge` unreachable at boot).
   */
  readonly bridgeKeysOf?: (relay: string) => readonly string[] | null;
  /**
   * Rate-limited forced refresh invoked once when an unpinned attach's bridge co-signature fails against
   * cached keys (e.g. rotation or newly provisioned relay). Returns true when a refresh ran.
   */
  readonly refreshBridgeKeysOnMismatch?: () => Promise<boolean>;
  readonly log: (line: Record<string, unknown>) => void;
}

/** An attach's verdict: forward it to peerlink in `state`, or refuse it. */
export type AttachVerdict =
  | { readonly ok: true; readonly state: SessionState; readonly cosigned: boolean; readonly preempted: readonly string[] }
  | { readonly ok: false; readonly status: 403 | 404 | 429; readonly code: AttachRefusal };

export type AttachRefusal = "peer_relay_unknown" | "peer_keyset_refused" | "peer_attach_forged" | "peer_attach_bridge_required" | "peer_attach_busy";

/** What `promote` and `refuse` ask peerlink to do. */
export interface SessionChanges {
  readonly promoted: readonly string[];
  readonly closed: readonly string[];
}

/** The sessions of one entry boot (section 3.5). */
export class PeerSessions {
  readonly #deps: PeerSessionsDeps;
  readonly #sessions = new Map<string, PeerSession>();
  /** Previous session replaced by a pending `admitted` redial, restored by `abortPending` if peerlink refuses it. */
  readonly #replacedBy = new WeakMap<AttachClaims, PeerSession>();
  /** Pending `admitted` claims whose upgrade failed before hand-over, so chained aborts skip dead intermediates. */
  readonly #abortedClaims = new WeakSet<AttachClaims>();
  readonly #refused = new Map<string, number>();
  /** When each (relay, keyset) last had a session: its pin ends `pinIdleMs` after (O6). */
  readonly #lastSeen = new Map<string, number>();
  /**
   * When each (relay, keyset) first attached since it last went `pinIdleMs` without a session: the boot's age as this
   * entry boot knows it (docs/design/relay-zero-downtime.md, the order of two boots of one relay).
   */
  readonly #firstSeen = new Map<string, number>();
  /** The reads of peerlink's table begun (`beginRead`). */
  #reads = 0;
  /** Highest read number applied by `sync`: any older or duplicate read (`read <= #appliedRead`) is ignored. */
  #appliedRead = 0;

  constructor(deps: PeerSessionsDeps) {
    this.#deps = deps;
  }

  /** Highest read number applied by `sync` so far. */
  get appliedRead(): number {
    return this.#appliedRead;
  }

  /** A read of peerlink's table begins, before its call: its number, for `sync`. */
  beginRead(): number {
    this.#reads += 1;
    return this.#reads;
  }

  /**
   * peerlink answered the hand-over of `session` (it took the upgrade): a read begun from now on lists it while it
   * holds it. When `claims` is provided, guards against mutating a newer redial that replaced `session` concurrently.
   */
  handedOver(session: string, claims?: AttachClaims): void {
    const known = this.#sessions.get(session);
    if (known !== undefined && (claims === undefined || known.claims === claims) && known.presence.kind === "admitted") {
      this.#replacedBy.delete(known.claims);
      known.presence = { kind: "handed_over", heldFrom: this.#reads + 1 };
    }
  }

  /**
   * Releases an admitted pending session whose peerlink upgrade failed or threw before hand-over, so failed upgrades
   * never leak slots. If the pending redial replaced an earlier session record, restores that record rather than
   * deleting the session id so the real session peerlink still holds is not closed as a stranger on the next sync.
   * (If a restored record itself had `presence.kind === "admitted"` from a concurrent in-flight attach, the next sync
   * transitions it to `live` if peerlink holds it, or purges it after `PENDING_MS` if not.) Guarded by exact `claims`
   * object identity and `presence.kind === "admitted"` so a newer redial or an already-live session is never clobbered.
   */
  abortPending(session: string, claims: AttachClaims): boolean {
    this.#abortedClaims.add(claims);
    const known = this.#sessions.get(session);
    if (known === undefined || known.claims !== claims || known.presence.kind !== "admitted") return false;
    let prev = this.#replacedBy.get(claims);
    this.#replacedBy.delete(claims);
    while (prev !== undefined && this.#abortedClaims.has(prev.claims)) {
      const next = this.#replacedBy.get(prev.claims);
      this.#replacedBy.delete(prev.claims);
      prev = next;
    }
    if (prev !== undefined) this.#sessions.set(session, prev);
    else this.#sessions.delete(session);
    return true;
  }

  /**
   * peerlink's table as read by read number `read` (`beginRead`): a stale out-of-order read (`read <= #appliedRead`)
   * is ignored so an older poll never deletes live sessions, marks them missed, or flags closed sessions as strangers.
   * Otherwise a session peerlink no longer holds is forgotten (one admitted within PENDING_MS may not be in it yet;
   * one peerlink took is no longer held once a read begun after it took it does not list it), and the tunnel counts
   * are peerlink's. Returns the sessions peerlink holds that this boot never admitted: the caller closes them.
   */
  sync(live: readonly LiveSession[], read: number): readonly string[] {
    if (read <= this.#appliedRead) return [];
    this.#appliedRead = read;
    const now = this.#deps.clock();
    this.#prune(now);
    const open = new Map(live.map((row) => [row.session, row]));
    const strangers: string[] = [];
    for (const row of live) {
      const known = this.#sessions.get(row.session);
      if (known === undefined || known.relay !== row.relay || known.keyset !== row.keyset) strangers.push(row.session);
    }
    for (const [id, session] of this.#sessions) {
      const row = open.get(id);
      if (row === undefined) {
        if (session.presence.kind === "live" || now - session.attachedMs >= PENDING_MS) this.#sessions.delete(id);
        else if (session.presence.kind === "handed_over" && read >= session.presence.heldFrom) {
          session.presence = { kind: "missed" };
          this.#deps.log({ level: "warn", event: "lane_peer_session_ended", relay: session.relay, keyset_digest: session.keyset, session: session.session, age_ms: now - session.attachedMs });
        }
        continue;
      }
      if (row.relay !== session.relay || row.keyset !== session.keyset) {
        this.#sessions.delete(id);
        continue;
      }
      session.presence = { kind: "live" };
      session.tunnels = row.tunnels;
      if (session.state === "pinned") this.#touchSeen(pairKey(session.relay, session.keyset), now);
    }
    return strangers;
  }

  /** Section 3.5's checks for one attach. Admitted sessions are recorded; peerlink is told their state. */
  async admit(claims: AttachClaims, signature: string, bridgeSignature: string | null = null): Promise<AttachVerdict> {
    const { clock, isStackRelay, stackRelays, pinOf } = this.#deps;
    const now = clock();
    this.#prune(now);
    if (!isStackRelay(claims.relay)) return { ok: false, status: 404, code: "peer_relay_unknown" };
    const skewMs = claims.issued_ms - now;
    if (Math.abs(skewMs) > PEER_ATTACH_LIMITS.issuedMaxAgeMs) {
      this.#deps.log({ level: "warn", event: "lane_peer_attach_refused", relay: claims.relay, keyset_digest: claims.keyset, code: "peer_attach_forged" });
      return { ok: false, status: 403, code: "peer_attach_forged" };
    }
    const refusedUntil = this.#refused.get(pairKey(claims.relay, claims.keyset));
    if (refusedUntil !== undefined) {
      if (now < refusedUntil) return { ok: false, status: 403, code: "peer_keyset_refused" };
      this.#refused.delete(pairKey(claims.relay, claims.keyset));
    }
    this.#expire(now);

    const pin = pinOf(claims.relay, claims.keyset);
    let state: SessionState;
    let cosigned = false;
    let verifiedPin: KeysetPin | null = null;
    const preempted: string[] = [];

    if (pin !== null && now < pin.notAfterMs) {
      // When a valid pin exists, the pin decides and no bridge co-signature is required or checked,
      // so a lagging bridge key cache (rotation or new relay) never refuses an attested VM.
      if (!(await this.#signed(claims, signature, pin, now))) {
        this.#deps.log({ level: "warn", event: "lane_peer_attach_refused", relay: claims.relay, keyset_digest: claims.keyset, code: "peer_attach_forged" });
        return { ok: false, status: 403, code: "peer_attach_forged" };
      }
      verifiedPin = pin;
      state = "pinned";
    } else {
      // Unpinned cold-start path: verify LANE_BRIDGE_KEY_SEED co-signature BEFORE touching any pool.
      // - If the relay has registered bridge keys (`bridgeKeys.length > 0`) and `x-gray-peer-attach-bridge` is omitted:
      //   refuse 403 `peer_attach_bridge_required` immediately without admitting into the unsigned cold-start pool.
      // - If bridge keys are loaded (`!== null`) and a co-signature is presented: on mismatch, force one rate-limited
      //   refresh and re-verify once before returning a hard 403 (never falling back to unsigned).
      // - If bridge keys have not loaded yet (`=== null`, e.g. lane-bridge unreachable at boot) or this relay has no
      //   registered bridge keys (`length === 0`) and no co-signature was sent: fall back to legacy unsigned (bounded
      //   and never exposed on `/v1/peer/relays/<relay>/boots`).
      let bridgeKeys = this.#deps.bridgeKeysOf?.(claims.relay) ?? null;
      if (bridgeSignature === null) {
        if (bridgeKeys !== null && bridgeKeys.length > 0) {
          this.#deps.log({
            level: "warn",
            event: "lane_peer_attach_refused",
            relay: claims.relay,
            keyset_digest: claims.keyset,
            code: "peer_attach_bridge_required",
            reason: "bridge_cosign_missing",
          });
          return { ok: false, status: 403, code: "peer_attach_bridge_required" };
        }
      } else if (bridgeKeys !== null) {
        let verified = bridgeKeys.length > 0 && (await verifyAttachBridge(bridgeKeys, claims, bridgeSignature));
        if (!verified && this.#deps.refreshBridgeKeysOnMismatch !== undefined) {
          const refreshed = await this.#deps.refreshBridgeKeysOnMismatch();
          if (refreshed) {
            bridgeKeys = this.#deps.bridgeKeysOf?.(claims.relay) ?? null;
            verified = bridgeKeys !== null && bridgeKeys.length > 0 && (await verifyAttachBridge(bridgeKeys, claims, bridgeSignature));
          }
        }
        if (bridgeKeys !== null && !verified) {
          this.#deps.log({ level: "warn", event: "lane_peer_attach_refused", relay: claims.relay, keyset_digest: claims.keyset, code: "peer_attach_forged", reason: "bridge_cosign_invalid" });
          return { ok: false, status: 403, code: "peer_attach_forged" };
        }
        if (verified) cosigned = true;
      }
      state = "unverified";
    }

    // Synchronous commit phase after all async signature/key-refresh awaits: re-check relay, refusal ban,
    // pin liveness, previous session fencing, and pool caps with zero interleaved awaits before inserting.
    const commitNow = clock();
    this.#prune(commitNow);
    this.#expire(commitNow);
    if (!isStackRelay(claims.relay)) return { ok: false, status: 404, code: "peer_relay_unknown" };
    const refusedAfter = this.#refused.get(pairKey(claims.relay, claims.keyset));
    if (refusedAfter !== undefined) {
      if (commitNow < refusedAfter) return { ok: false, status: 403, code: "peer_keyset_refused" };
      this.#refused.delete(pairKey(claims.relay, claims.keyset));
    }
    const previous = this.#sessions.get(claims.session);

    if (state === "pinned") {
      const livePin = pinOf(claims.relay, claims.keyset);
      if (livePin === null || commitNow >= livePin.notAfterMs) {
        this.#deps.log({ level: "warn", event: "lane_peer_attach_refused", relay: claims.relay, keyset_digest: claims.keyset, code: "peer_attach_forged", reason: "pin_lapsed" });
        return { ok: false, status: 403, code: "peer_attach_forged" };
      }
      verifiedPin = livePin;
      // Non-decreasing issued_ms (equal or greater) and same (relay, keyset) apply when replacing a pinned or
      // co-signed session (so a VM redialing with its still-valid token after a half-open or clean drop replaces
      // the dead slot immediately, while strictly older tokens and cross-relay/keyset redials stay refused).
      // A pinned attach always replaces an unsigned unverified session (blocking session-id squatting).
      if (previous !== undefined && (previous.state === "pinned" || previous.cosigned)) {
        if (previous.relay !== claims.relay || previous.keyset !== claims.keyset) {
          return { ok: false, status: 403, code: "peer_attach_forged" };
        }
        if (claims.issued_ms < previous.claims.issued_ms) {
          this.#deps.log({ level: "warn", event: "lane_peer_attach_refused", relay: claims.relay, keyset_digest: claims.keyset, code: "peer_attach_forged", reason: "stale_redial_issued_ms" });
          return { ok: false, status: 403, code: "peer_attach_forged" };
        }
      }
      // Pinned admission counts only pinned sessions so co-signed-but-unattested sessions can never crowd out attested VMs.
      const pinnedOthers = [...this.#sessions.values()].filter((s) => s.session !== claims.session && s.state === "pinned");
      if (pinnedOthers.length >= PEER_ATTACH_LIMITS.perStackRelay * stackRelays() + PEER_ATTACH_LIMITS.totalSlack) return this.#busy(claims, "total");
      if (pinnedOthers.filter((s) => s.relay === claims.relay && s.keyset === claims.keyset).length >= PEER_ATTACH_LIMITS.perKeyset) return this.#busy(claims, "keyset");
    } else {
      const livePin = pinOf(claims.relay, claims.keyset);
      if (livePin !== null && commitNow < livePin.notAfterMs) {
        // A valid pin arrived while this unpinned-path attach sat across async awaits: return a retryable
        // refusal so the VM redials straight into the pinned path rather than sitting unverified for up to 60 s.
        return this.#busy(claims, "pin_arrived");
      }
      if (cosigned) {
      // Cold-start attach verified with the relay's registered LANE_BRIDGE_KEY_SEED:
      // never downgrades a live/held pinned session (a 'missed' record is replaceable by same-(relay, keyset));
      // requires same (relay, keyset) and non-decreasing issued_ms (equal or greater) when replacing a
      // pinned/co-signed session; always replaces an unsigned unverified session.
      if (previous !== undefined && (previous.state === "pinned" || previous.cosigned)) {
        const downgradeBlocked = previous.state === "pinned" && previous.presence.kind !== "missed";
        if (downgradeBlocked || previous.relay !== claims.relay || previous.keyset !== claims.keyset || claims.issued_ms < previous.claims.issued_ms) {
          this.#deps.log({ level: "warn", event: "lane_peer_attach_refused", relay: claims.relay, keyset_digest: claims.keyset, code: "peer_attach_forged", reason: "stale_redial_issued_ms" });
          return { ok: false, status: 403, code: "peer_attach_forged" };
        }
      }
      // Co-signed unverified sessions are bounded per relay across keysets, per (relay, keyset), and
      // globally at min(8N, 4N + 64) (consistent with peerlink's maxCosignedUnverifiedSessions), isolated from pinned sessions.
      const cosignedUnverifiedOthers = [...this.#sessions.values()].filter(
        (s) => s.session !== claims.session && s.state === "unverified" && s.cosigned,
      );
      const cosignedTotalCap = Math.min(
        PEER_ATTACH_LIMITS.cosignedUnverifiedPerRelay * stackRelays(),
        PEER_ATTACH_LIMITS.perStackRelay * stackRelays() + PEER_ATTACH_LIMITS.totalSlack,
      );
      if (cosignedUnverifiedOthers.length >= cosignedTotalCap) {
        return this.#busy(claims, "cosigned_total");
      }
      if (cosignedUnverifiedOthers.filter((s) => s.relay === claims.relay).length >= PEER_ATTACH_LIMITS.cosignedUnverifiedPerRelay) {
        return this.#busy(claims, "cosigned_relay");
      }
      const keysetReservedOthers = [...this.#sessions.values()].filter(
        (s) => s.session !== claims.session && s.relay === claims.relay && s.keyset === claims.keyset && (s.state === "pinned" || s.cosigned),
      );
      if (keysetReservedOthers.length >= PEER_ATTACH_LIMITS.perKeyset) return this.#busy(claims, "keyset");
      for (const s of this.#sessions.values()) {
        if (s.session !== claims.session && s.relay === claims.relay && s.state === "unverified" && !s.cosigned) {
          preempted.push(s.session);
        }
      }
      for (const id of preempted) this.#sessions.delete(id);
      } else {
      // Legacy unsigned cold-start unverified attach: uses the same ±10 min window as signed attaches so legacy
      // partner VMs with >30 s clock drift still cold-start after entry restarts; stays strictly inside the isolated
      // unsigned unverified pool. May replace:
      // - an existing unsigned unverified record with identical (relay, keyset, non-zero issued_ms, signature) so a
      //   legacy VM recovers immediately from a half-open drop before first pinning (Ed25519 is deterministic);
      // - a 'missed' pinned record of the same (relay, keyset) with non-decreasing issued_ms (e.g. clean drop +
      //   lapsed pin; pinned attaches do not run yamux handshake, whereas an unverified 'missed' record may still be
      //   in peerlink's yamux handshake and would 409 on a mismatched unsigned redial).
      // Never replaces a live/held pinned or co-signed session.
      if (previous !== undefined) {
        const sameUnsignedToken =
          previous.state === "unverified" &&
          !previous.cosigned &&
          previous.relay === claims.relay &&
          previous.keyset === claims.keyset &&
          previous.claims.issued_ms > 0 &&
          previous.claims.issued_ms === claims.issued_ms &&
          previous.signature === signature;
        const missedPinnedSameBoot =
          previous.state === "pinned" &&
          previous.presence.kind === "missed" &&
          previous.relay === claims.relay &&
          previous.keyset === claims.keyset &&
          claims.issued_ms >= previous.claims.issued_ms;
        if (!sameUnsignedToken && !missedPinnedSameBoot) {
          this.#deps.log({ level: "warn", event: "lane_peer_attach_refused", relay: claims.relay, keyset_digest: claims.keyset, code: "peer_attach_forged", reason: "unverified_session_conflict" });
          return { ok: false, status: 403, code: "peer_attach_forged" };
        }
      }
      const unverifiedAll = [...this.#sessions.values()].filter((s) => s.session !== claims.session && s.state === "unverified" && !s.cosigned);
      if (unverifiedAll.length >= PEER_ATTACH_LIMITS.maxUnverifiedTotal) return this.#busy(claims, "unverified_total");
      const unverifiedRelay = unverifiedAll.filter((s) => s.relay === claims.relay);
      if (unverifiedRelay.filter((s) => s.keyset === claims.keyset).length >= PEER_ATTACH_LIMITS.unverifiedPerKeyset) return this.#busy(claims, "unverified_keyset");
      if (unverifiedRelay.length >= PEER_ATTACH_LIMITS.unverifiedPerRelay) return this.#busy(claims, "unverified");
      }
    }

    if (previous !== undefined) {
      this.#replacedBy.set(claims, previous);
    }
    this.#sessions.set(claims.session, {
      session: claims.session,
      relay: claims.relay,
      keyset: claims.keyset,
      state,
      cosigned,
      attachedMs: commitNow,
      claims,
      signature,
      tunnels: 0,
      presence: { kind: "admitted" },
    });
    // Only record boot-age and pin-retention timestamps once ownership of the keyset is verified, so an
    // unauthenticated caller cannot spoof boot ordering or grow `#lastSeen`/`#firstSeen` with arbitrary keysets.
    if (state === "pinned") {
      const key = pairKey(claims.relay, claims.keyset);
      this.#touchSeen(key, commitNow);
      if (this.firstSeenOf(claims.relay, claims.keyset) === null) {
        let earliest = commitNow;
        if (verifiedPin !== null) {
          for (const existing of [...this.#sessions.values()]) {
            if (existing.session === claims.session || existing.relay !== claims.relay || existing.keyset !== claims.keyset) continue;
            if (existing.attachedMs >= earliest) continue;
            if (existing.state === "pinned" || (await verifyAttach(verifiedPin.receiptKeys, existing.claims, existing.signature))) {
              earliest = existing.attachedMs;
            }
          }
        }
        if (this.#sessions.get(claims.session)?.claims === claims && this.firstSeenOf(claims.relay, claims.keyset) === null) {
          this.#setFirstSeen(key, earliest);
        }
      }
    }
    if (Math.abs(skewMs) > PEER_ATTACH_LIMITS.clockSkewLogMs) {
      this.#deps.log({ level: "warn", event: "lane_peer_attach_clock_skew", relay: claims.relay, skew_ms: skewMs });
    }
    this.#deps.log({ level: "info", event: "lane_peer_attached", relay: claims.relay, keyset_digest: claims.keyset, session: claims.session, state, cosigned, ...(preempted.length > 0 ? { preempted: preempted.length } : {}) });
    return { ok: true, state, cosigned, preempted };
  }

  /**
   * The registry pinned (relay, keyset) by an attestation over one of its sessions: each unverified session of it whose
   * signature verifies under the pin is promoted, any other is closed (a liar that guessed the digest).
   */
  async promote(relay: string, keyset: string, pin: KeysetPin): Promise<SessionChanges> {
    const now = this.#deps.clock();
    this.#prune(now);
    const promoted: string[] = [];
    const closed: string[] = [];
    let earliestPromoted = Number.POSITIVE_INFINITY;
    for (const session of this.#sessions.values()) {
      if (session.relay !== relay || session.keyset !== keyset || session.state !== "unverified") continue;
      if (await this.#signed(session.claims, session.signature, pin, now)) {
        session.state = "pinned";
        promoted.push(session.session);
        if (session.attachedMs < earliestPromoted) earliestPromoted = session.attachedMs;
        // If an in-flight redial is later aborted (e.g. peerlink 409), peerlink may already have promoted the
        // replaced session under this id; mirror that promotion on any replaced record whose own signature verifies
        // under the pin so TS does not expire it at unverifiedMs (60 s).
        let replaced = this.#replacedBy.get(session.claims);
        while (replaced !== undefined) {
          if (replaced.relay === relay && replaced.keyset === keyset && replaced.state === "unverified") {
            if (await this.#signed(replaced.claims, replaced.signature, pin, now)) {
              replaced.state = "pinned";
            }
          }
          replaced = this.#replacedBy.get(replaced.claims);
        }
      } else closed.push(session.session);
    }
    for (const id of closed) this.#sessions.delete(id);
    if (promoted.length > 0) {
      const key = pairKey(relay, keyset);
      if (this.firstSeenOf(relay, keyset) === null) this.#setFirstSeen(key, earliestPromoted);
      this.#touchSeen(key, now);
    }
    if (closed.length > 0) this.#deps.log({ level: "warn", event: "lane_peer_attach_refused", relay, keyset_digest: keyset, code: "peer_attach_forged", sessions: closed.length });
    return { promoted, closed };
  }

  /**
   * The registry's attestation of (relay, keyset) failed: its sessions are closed and the keyset refused for `forMs`,
   * 5 min by default; the registry passes its LIST_REREAD_MS (`peer.ts`) for a boot refused only because the list does
   * not name its release yet, so its redial is attested again once the list may be read again.
   */
  refuse(relay: string, keyset: string, forMs: number = PEER_ATTACH_LIMITS.refusedMs): SessionChanges {
    const now = this.#deps.clock();
    this.#prune(now);
    this.#setRefused(pairKey(relay, keyset), now + forMs);
    const closed: string[] = [];
    for (const session of this.#sessions.values()) if (session.relay === relay && session.keyset === keyset) closed.push(session.session);
    for (const id of closed) this.#sessions.delete(id);
    this.#deps.log({ level: "error", event: "lane_peer_refused", relay, keyset_digest: keyset, code: "peer_keyset_refused", sessions: closed.length, refused_ms: forMs });
    return { promoted: [], closed };
  }

  /**
   * Closes only unverified sessions of (relay, keyset) without placing the keyset in `#refused`. Used when
   * attestation fails without cryptographic proof that the caller owns `keyset`'s private receipt key, so an
   * unauthenticated attacker cannot trigger a 5-min global ban against a real boot.
   */
  closeUnverified(relay: string, keyset: string): SessionChanges {
    const closed: string[] = [];
    for (const session of this.#sessions.values()) {
      if (session.relay === relay && session.keyset === keyset && session.state === "unverified") closed.push(session.session);
    }
    for (const id of closed) this.#sessions.delete(id);
    if (closed.length > 0) this.#deps.log({ level: "warn", event: "lane_peer_unverified_closed", relay, keyset_digest: keyset, sessions: closed.length });
    return { promoted: [], closed };
  }

  /**
   * Refuses (relay, keyset) for `forMs` ONLY after cryptographically verifying that the attached session(s) own
   * `keyset`'s receipt signing key (or the boot already holds a pinned session). If any unverified session fails
   * signature verification under `receiptKeys`, only the forged session(s) are closed and no ban is recorded.
   */
  async refuseVerified(relay: string, keyset: string, receiptKeys: readonly string[], forMs: number = PEER_ATTACH_LIMITS.refusedMs): Promise<SessionChanges & { readonly banned: boolean }> {
    const now = this.#deps.clock();
    this.#prune(now);
    if (this.#admittedPinned(relay, keyset)) return { ...this.refuse(relay, keyset, forMs), banned: true };
    const unverified: PeerSession[] = [];
    for (const session of this.#sessions.values()) {
      if (session.relay === relay && session.keyset === keyset && session.state === "unverified") unverified.push(session);
    }
    if (unverified.length === 0 || receiptKeys.length === 0) return { promoted: [], closed: [], banned: false };
    const forged: string[] = [];
    let verified = 0;
    const pin: KeysetPin = { receiptKeys, notAfterMs: Number.POSITIVE_INFINITY };
    for (const session of unverified) {
      if (await this.#signed(session.claims, session.signature, pin, now)) verified += 1;
      else forged.push(session.session);
    }
    if (forged.length > 0) {
      for (const id of forged) this.#sessions.delete(id);
      this.#deps.log({ level: "warn", event: "lane_peer_attach_refused", relay, keyset_digest: keyset, code: "peer_attach_forged", sessions: forged.length });
      return { promoted: [], closed: forged, banned: false };
    }
    if (verified === 0) return { promoted: [], closed: [], banned: false };
    return { ...this.refuse(relay, keyset, forMs), banned: true };
  }

  /** A pin mismatch on a stream of `session` (section 3.5): that session is condemned, the pin stays. */
  condemn(session: string): SessionChanges {
    const known = this.#sessions.get(session);
    if (known === undefined) return { promoted: [], closed: [] };
    this.#sessions.delete(session);
    this.#deps.log({ level: "warn", event: "lane_peer_session_condemned", relay: known.relay, keyset_digest: known.keyset, session });
    return { promoted: [], closed: [session] };
  }

  /** Unverified sessions held past `unverifiedMs` without an attestation: to close. */
  expired(): readonly string[] {
    return this.#expire(this.#deps.clock());
  }

  /**
   * The verified keysets of `relay` that have sessions peerlink holds (`isHeld`) — pinned or bridge-co-signed only,
   * never unverified unsigned sessions — the newest boot first (first seen, then latest attach), each with those
   * sessions by state, its open streams (peerlink's count at the last sync: requests and tunnels) and when it was first
   * seen.
   */
  keysetsOf(relay: string): readonly { readonly keyset: string; readonly pinned: number; readonly unverified: number; readonly streams: number; readonly firstSeenMs: number }[] {
    const by = new Map<string, { keyset: string; pinned: number; unverified: number; streams: number; firstSeenMs: number; newest: number }>();
    for (const s of this.#sessions.values()) {
      if (s.relay !== relay || !isHeld(s)) continue;
      if (s.state !== "pinned" && !s.cosigned) continue;
      const row = by.get(s.keyset) ?? { keyset: s.keyset, pinned: 0, unverified: 0, streams: 0, firstSeenMs: this.firstSeenOf(relay, s.keyset) ?? s.attachedMs, newest: 0 };
      if (s.state === "pinned") row.pinned += 1;
      else row.unverified += 1;
      row.streams += s.tunnels;
      row.newest = Math.max(row.newest, s.attachedMs);
      by.set(s.keyset, row);
    }
    return [...by.values()]
      .sort((a, b) => b.firstSeenMs - a.firstSeenMs || b.newest - a.newest)
      .map(({ keyset, pinned, unverified, streams, firstSeenMs }) => ({ keyset, pinned, unverified, streams, firstSeenMs }));
  }

  /** When (relay, keyset) first attached, or null when it has had no session within `pinIdleMs` (it is forgotten). */
  firstSeenOf(relay: string, keyset: string): number | null {
    const key = pairKey(relay, keyset);
    if (!this.pinWanted(relay, keyset)) {
      this.#firstSeen.delete(key);
      return null;
    }
    return this.#firstSeen.get(key) ?? null;
  }

  /** Whether (relay, keyset) has a pinned session peerlink holds now (`isHeld`): routing goes only to such a boot (O5). */
  hasPinnedSession(relay: string, keyset: string): boolean {
    for (const s of this.#sessions.values()) if (s.relay === relay && s.keyset === keyset && s.state === "pinned" && isHeld(s)) return true;
    return false;
  }

  /** Whether (relay, keyset) has an admitted pinned session, held or not: its attach was signed under the pin. */
  #admittedPinned(relay: string, keyset: string): boolean {
    for (const s of this.#sessions.values()) if (s.relay === relay && s.keyset === keyset && s.state === "pinned") return true;
    return false;
  }

  /** Whether the pin of (relay, keyset) may stay: a session now, or one within `pinIdleMs` (O6). */
  pinWanted(relay: string, keyset: string): boolean {
    for (const s of this.#sessions.values()) if (s.relay === relay && s.keyset === keyset) return true;
    const key = pairKey(relay, keyset);
    const seen = this.#lastSeen.get(key);
    if (seen === undefined) return false;
    if (this.#deps.clock() - seen < PEER_ATTACH_LIMITS.pinIdleMs) return true;
    this.#lastSeen.delete(key);
    this.#firstSeen.delete(key);
    return false;
  }

  /** The sessions held (for `/healthz` and tests). */
  get sessions(): readonly PeerSession[] {
    return [...this.#sessions.values()];
  }

  /** Map sizes for tests and diagnostics. */
  get trackedCounts(): { readonly refused: number; readonly lastSeen: number; readonly firstSeen: number } {
    return { refused: this.#refused.size, lastSeen: this.#lastSeen.size, firstSeen: this.#firstSeen.size };
  }

  async #signed(claims: AttachClaims, signature: string, pin: KeysetPin, now: number): Promise<boolean> {
    if (Math.abs(now - claims.issued_ms) > PEER_ATTACH_LIMITS.issuedMaxAgeMs) return false;
    return verifyAttach(pin.receiptKeys, claims, signature);
  }

  #expire(now: number): string[] {
    this.#prune(now);
    const out: string[] = [];
    for (const s of this.#sessions.values()) {
      if (s.state !== "unverified") continue;
      const deadline = s.presence.kind === "live" ? PEER_ATTACH_LIMITS.unverifiedMs : PEER_ATTACH_LIMITS.unverifiedHandshakeMs;
      if (now - s.attachedMs >= deadline) out.push(s.session);
    }
    for (const id of out) this.#sessions.delete(id);
    return out;
  }

  #activePairs(): Set<string> {
    const active = new Set<string>();
    for (const s of this.#sessions.values()) active.add(pairKey(s.relay, s.keyset));
    return active;
  }

  #prune(now: number): void {
    for (const [key, until] of this.#refused) {
      if (now >= until) this.#refused.delete(key);
    }
    while (this.#refused.size > PEER_ATTACH_LIMITS.maxRefused) {
      const oldest = this.#refused.keys().next().value;
      if (oldest === undefined) break;
      this.#refused.delete(oldest);
    }
    const active = this.#activePairs();
    for (const [key, seen] of this.#lastSeen) {
      if (now - seen >= PEER_ATTACH_LIMITS.pinIdleMs && !active.has(key)) {
        this.#lastSeen.delete(key);
        this.#firstSeen.delete(key);
      }
    }
    for (const key of this.#firstSeen.keys()) {
      if (!this.#lastSeen.has(key) && !active.has(key)) this.#firstSeen.delete(key);
    }
    if (this.#lastSeen.size > PEER_ATTACH_LIMITS.maxSeen) {
      for (const key of this.#lastSeen.keys()) {
        if (this.#lastSeen.size <= PEER_ATTACH_LIMITS.maxSeen) break;
        if (active.has(key)) continue;
        this.#lastSeen.delete(key);
        this.#firstSeen.delete(key);
      }
    }
    if (this.#firstSeen.size > PEER_ATTACH_LIMITS.maxSeen) {
      for (const key of this.#firstSeen.keys()) {
        if (this.#firstSeen.size <= PEER_ATTACH_LIMITS.maxSeen) break;
        if (active.has(key)) continue;
        this.#firstSeen.delete(key);
      }
    }
  }

  #setRefused(key: string, until: number): void {
    this.#refused.delete(key);
    this.#refused.set(key, until);
    while (this.#refused.size > PEER_ATTACH_LIMITS.maxRefused) {
      const oldest = this.#refused.keys().next().value;
      if (oldest === undefined) break;
      this.#refused.delete(oldest);
    }
  }

  #touchSeen(key: string, now: number): void {
    this.#lastSeen.delete(key);
    this.#lastSeen.set(key, now);
    if (this.#lastSeen.size > PEER_ATTACH_LIMITS.maxSeen) this.#prune(now);
  }

  #setFirstSeen(key: string, at: number): void {
    this.#firstSeen.delete(key);
    this.#firstSeen.set(key, at);
    if (this.#firstSeen.size > PEER_ATTACH_LIMITS.maxSeen) this.#prune(this.#deps.clock());
  }

  #busy(claims: AttachClaims, cap: string): AttachVerdict {
    this.#deps.log({ level: "warn", event: "lane_peer_attach_busy", relay: claims.relay, keyset_digest: claims.keyset, cap });
    return { ok: false, status: 429, code: "peer_attach_busy" };
  }
}

function pairKey(relay: string, keyset: string): string {
  return `${relay}\n${keyset}`;
}

/** A random session id (16 bytes, 32 lowercase hex). */
export function newSessionId(): string {
  return bytesToLowerHex(crypto.getRandomValues(new Uint8Array(16)));
}

/** Whether `value` is 64 lowercase hex (an SPKI SHA-256). */
export function isSpkiHex(value: string): boolean {
  return HEX64.test(value);
}
