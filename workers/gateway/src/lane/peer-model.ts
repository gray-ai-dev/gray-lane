import type { KeyedPublicKey, PeerFailedCode } from "@gray/attest";
import type { Json } from "@gray/json";
import type { BridgeSigner, PeerAttemptState, PeerEndDto, PeerHeadDto, PeerProtocol, StackTraceDto } from "@gray/lane-wire";
import type { StackTrace } from "@gray/request-index";
import type { StreamTimers } from "../client.ts";
import type { GatewaySnapshot } from "../snapshot.ts";

/**
 * The peer client as the request path sees it (docs/confidential-lane-stack-routing.md sections 4.3–4.7): the peers the
 * registry holds, what an attempt over the hop is made of, and the parts of the registry and of an attempt that
 * `InferenceRun` calls. `peer-client.ts` implements them.
 *
 * This module imports types alone and nothing of the peer check: `peer-client.ts` reaches `@gray/lane-verify` (and,
 * through `peer.ts`, its DCAP adapter), whose dependencies' typings bring Node's into a program. The request path, and
 * so every program that type-checks against it (console, e2e), names only this module.
 */

/**
 * Pure peer/relay body-capability constants and parsers live in this zero-import leaf module (re-exported by
 * `lane/body-limits.ts`) so `peer-model.ts` and `lane/state.ts` stay decoupled from `@gray/errors`/`@gray/limits`
 * for `console`, `content`, and `jobs` type-checking and `ci-map.mjs` unit isolation.
 */
export const PEER_DEFAULT_MAX_BODY_BYTES = 4 * 1024 * 1024;

/** Upper bound for raw Tier B bodies on the confidential lane and negotiated stack peers (32 MiB). */
export const LANE_BODY_RAW_MAX_BYTES = 32 * 1024 * 1024;

const BYTES_PER_MIB = 1024 * 1024;

/** Formats `bytes` in exact MiB (whole integer when divisible by 1 MiB, otherwise 2 decimals). */
export function formatMiB(bytes: number): string {
  if (bytes % BYTES_PER_MIB === 0) return `${bytes / BYTES_PER_MIB} MiB`;
  return `${(bytes / BYTES_PER_MIB).toFixed(2)} MiB`;
}

const POSITIVE_INT_HEADER = /^[1-9][0-9]{0,14}$/;

/**
 * Parses a partner relay's `X-Gray-Max-Body-Bytes` header value: positive ASCII decimal integer clamped to
 * `[4 MiB, 32 MiB]`; returns `null` when absent or invalid so callers keep their conservative default.
 */
export function parseObservedRelayMaxBodyBytes(headerValue: string | null): number | null {
  if (headerValue === null) return null;
  const trimmed = headerValue.trim();
  if (!POSITIVE_INT_HEADER.test(trimmed)) return null;
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) return null;
  return Math.min(LANE_BODY_RAW_MAX_BYTES, Math.max(PEER_DEFAULT_MAX_BODY_BYTES, parsed));
}

/**
 * Parses an advertised `max_body_bytes` JSON field from a peer's `/v1/peer/hello` or `/healthz` answer
 * (`bigint` from strict/serde JSON or safe `number`): positive integer upper-clamped to 32 MiB, or `null`
 * when absent or invalid (callers fall back conservatively to `PEER_DEFAULT_MAX_BODY_BYTES`, 4 MiB).
 */
export function parsePeerMaxBodyBytes(raw: unknown): number | null {
  if (typeof raw === "bigint") {
    if (raw <= 0n) return null;
    return raw > BigInt(LANE_BODY_RAW_MAX_BYTES) ? LANE_BODY_RAW_MAX_BYTES : Number(raw);
  }
  if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw <= 0) return null;
    return Math.min(raw, LANE_BODY_RAW_MAX_BYTES);
  }
  return null;
}

/** A route's lane record, as the snapshot carries it. */
export type RouteLane = NonNullable<GatewaySnapshot["routes"][number]["lane"]>;

/** One stack VM origin of a relay, as the lane snapshot names it, with the relay's signing key (S57). */
export interface PeerTarget {
  readonly relayId: string;
  /** `https://<host>`: port 443, no path (section 4.2). */
  readonly origin: string;
  /** The relay's signing key from its lane record, 64 hex: the identity the stack VM's boot measured must name it. */
  readonly relayKey: string;
  /**
   * A boot reached over the outbound-only channel (docs/design/relay-outbound-only.md section 3.5): its keyset digest as
   * 64 hex. Such a peer has no origin to dial (`origin` is `channel:<keyset>`); egress reaches it through peerlink's
   * sessions of (relay, keyset).
   */
  readonly keyset?: string;
}

/** The pseudo-origin of a channel peer (`PeerTarget.keyset`). */
export function channelOrigin(keyset: string): string {
  return `channel:${keyset}`;
}

export type PeerStatus = "unverified" | "attesting" | "pinned" | "refused" | "down";

/** What a verified attestation proved of one boot of a stack VM: the pin, and the facts its receipts commit to. */
export interface PeerPin {
  /** The stack VM's keyset digest, `sha256:<64 hex>`: every envelope's `aud`. */
  readonly keysetDigest: string;
  /** The same digest's 64 hex: egress's pin name and the `/peer/<digest>/` path. */
  readonly digest: string;
  readonly spkiSha256: string;
  readonly notAfterMs: number;
  /** The attested keyset's own `not_after` (Unix seconds): the pin above is renewed before it, never past it. */
  readonly keysetNotAfter: number;
  readonly composeHash: string;
  readonly osImageHash: string;
  readonly relayImage: string;
  /**
   * A phase-2 boot in the empty slot (docs/design/relay-no-always-on-host.md §3.3, 13.11 P2d): no boot box was delivered,
   * so it runs no relay image (`relayImage` is "") and serves nothing. It is pinned so that the relay's own tool reaches
   * it through `GET /v1/peer/tunnel/<relay>` to attest it and deliver (P4b), and no request is ever routed to it.
   */
  readonly emptySlot?: boolean;
  /** The boot's dstack app id (its `app-id` event, 40 lower-case hex), null when the report names none. */
  readonly appId?: string | null;
  /**
   * The boot's dstack instance id (its `instance-id` event, 40 lower-case hex), null when the report names none: during
   * an image rollout two instances of the relay's app run (docs/design/relay-zero-downtime.md), and the provisioner
   * tells their boots apart by it (the boots route). Absent on a pin made before it.
   */
  readonly instanceId?: string | null;
  /** The report the entry verified, served beside the outer receipt (`GET /v1/aci/receipts/{id}/peers/{n}`, section 4.8). */
  readonly report: Json;
  /** The nonce the report was verified for, so a customer can verify it again. */
  readonly nonce: string;
  /** The receipt keys of the keyset the report bound: a late inner receipt is checked under them. */
  readonly receiptKeys: readonly KeyedPublicKey[];
}

/** What the attempts route answered (`GET /v1/peer/attempts/<rid>`, section 4.5's late facts). */
export interface PeerAttemptsReply {
  readonly state: PeerAttemptState;
  readonly receipt: Json | null;
  /** The attempt's trace once done, from a stack VM that serves it (`attempts_trace`); absent from an older one. */
  readonly trace?: StackTraceDto;
}

/**
 * One peer attempt of an outer receipt, kept with it for its lifetime (section 4.8): what
 * `GET /v1/aci/receipts/{id}/peers/{n}` serves, and how the inner receipt is asked for when the entry does not hold it.
 * It holds no request content: the report, the boot facts, the inner receipt's digest and bytes, and a closure over the
 * entry's signer and egress alone.
 */
export interface StoredPeerAttempt {
  /** The entry's attempt number (the outer events' `n`). */
  readonly n: number;
  /** The entry's request id: the stack VM's attempts key and the inner `peer.entry.rid`. */
  readonly rid: string;
  /** The stack VM's report as the entry verified it, with what it verified it under. */
  readonly attestation: { readonly report: Json; readonly nonce: string; readonly tlsSpkiSha256: string; readonly host: string; readonly relayId: string };
  /** The stack VM's keyset digest and its receipt keys (from the verified report). */
  readonly keysetDigest: string;
  readonly receiptKeys: readonly KeyedPublicKey[];
  /** The outer `peer.answered.inner`, or null: the hop ended without `end`, or the attempt failed. */
  readonly inner: { readonly receiptId: string; readonly receiptSha256: string } | null;
  /** The inner receipt's JCS bytes, when the entry holds them (in band, or fetched late and checked). */
  readonly receipt: Uint8Array | null;
  /** `GET /v1/peer/attempts/<rid>` on the pinned session within `untilMs`; null when no answer came. */
  readonly fetchLate: (untilMs: number) => Promise<PeerAttemptsReply | null>;
  /**
   * `POST /v1/peer/debug/<rid>` on the pinned session within `untilMs` (docs/design/relay-debug-sharing.md §4): the
   * stack VM takes the attempt's record from the relay's container for its gray-relay. Asked only for a request whose
   * customer authorized it; the envelope names the customer's request id and the attempt's inner receipt.
   */
  readonly shareDebug: (input: PeerDebugInput) => Promise<PeerDebugReply>;
}

/** What the entry names in a debug hop besides the attempt's own facts. */
export interface PeerDebugInput {
  /** The customer's `x-request-id`. */
  readonly requestId: string;
  /** The outer receipt's id. */
  readonly receiptId: string;
  /** The attempt's inner receipt id (`rcpt_` and the container's rid). */
  readonly innerReceiptId: string;
  readonly untilMs: number;
}

/**
 * The stack VM's answer to a debug hop: its signed share (as sent, and as read; not yet verified), a refusal of its own
 * limits (`refused`), or nothing usable (`unavailable`: no session, a reboot, a timeout, another refusal).
 */
export type PeerDebugReply =
  | { readonly outcome: "shared"; readonly value: Json }
  | { readonly outcome: "refused"; readonly code: string }
  | { readonly outcome: "unavailable"; readonly code: string };

/** One peer the registry holds. */
export class Peer {
  readonly target: PeerTarget;
  status: PeerStatus = "unverified";
  pin: PeerPin | null = null;
  /** Until when the stack VM keeps this entry's hello (its answer's `not_after_ms`). */
  helloUntil = 0;
  /** Why it is refused or down: a closed code. */
  code: string | null = null;
  /** When a refused peer is checked again, or a down one dialed again. */
  retryAt = 0;
  backoffMs = 0;
  /**
   * Dials and probes that sent nothing in a row since the last that went through, and when the first of them came: the
   * peer rests once they reach `PeerTiming.downAfter` within `downMaxMs` (`PeerRegistry.failed`).
   */
  unsent = 0;
  unsentSince = 0;
  probedAt = 0;
  /**
   * Whether the boot holds this relay's sealed credentials (its `/healthz?relay=` `sealed_version`), from the last probe;
   * null before one answered. Of two boots of a relay, a sealed one is sent requests first (`PeerRegistry.usable`).
   */
  sealed: boolean | null = null;
  /**
   * Maximum request body bytes advertised by this peer on `/v1/peer/hello` and `/healthz` (`max_body_bytes`).
   * Defaults conservatively to 4 MiB (`PEER_DEFAULT_MAX_BODY_BYTES`) for older peers that omit it, and is
   * downgraded to 4 MiB if the peer or its egress refuses a >4 MiB body with `body_over_stack_limit`.
   */
  maxBodyBytes: number = PEER_DEFAULT_MAX_BODY_BYTES;
  /**
   * The boot's hello advertised `account_accepted_clients`: its egress enforces the accounts' client lists, and it reads
   * `client_class` in the envelope and the read word `decline_client_refused`. False until a hello says so.
   */
  acceptsClients = false;
  work: Promise<void> | null = null;
  /** Monotonic fencing token of the current background job (`PeerRegistry.maintain`): superseded jobs cannot mutate this peer. */
  workId = 0;
  /** Abort controller cancelled when `work` lapses or the peer is removed so superseded in-flight calls stop promptly. */
  workAbort: AbortController | null = null;
  /** When the job in `work` is let go (`PeerRegistry.maintain`): its start plus its calls' bounds. */
  workUntil = 0;

  constructor(target: PeerTarget) {
    this.target = target;
  }

  get key(): string {
    return peerKey(this.target.relayId, this.target.origin);
  }

  get host(): string {
    return this.target.keyset === undefined ? this.target.origin.slice("https://".length) : "";
  }

  /** Whether this boot is reached over the channel (no origin). */
  get channel(): boolean {
    return this.target.keyset !== undefined;
  }

  /** Whether a request may be sent to it now (L1): pinned, pin and hello current, not resting. */
  usable(now: number): boolean {
    return this.status === "pinned" && this.pin !== null && this.pin.notAfterMs > now && this.helloUntil > now;
  }
}

export function peerKey(relayId: string, origin: string): string {
  return `${relayId} ${origin}`;
}


/** The parts of the registry (`peer-client.ts` `PeerRegistry`) an attempt and the request path call. */
export interface LanePeerRegistry {
  /** The usable peers of `relayId`, newest pin first (L1). Nothing is attested here (L5). */
  usable(relayId: string): Peer[];
  /**
   * What a request's dial found that sent nothing (section 4.7, row 1). `session` is the channel session egress named
   * (`x-gray-peer-session`), for a pin mismatch on a channel peer.
   */
  failed(peer: Peer, code: string, session?: string | null): void;
  /** A request went through. */
  answered(peer: Peer): void;
  /** After `401 peer_unknown`: the hello once more, within `untilMs` (section 5, row 8). */
  rehello(peer: Peer, untilMs: number): Promise<boolean>;
  /** Everything due, in the background. */
  maintain(): Promise<void>;
}

export interface PeerCallInput {
  readonly registry: LanePeerRegistry;
  /** The relay's usable peers for the route, in its origins' order: a dial that sent nothing goes to the next (section 4.7). */
  readonly peers: readonly Peer[];
  /** This entry's keyset digest (the envelope's `entry`) and its receipt key's signer. */
  readonly entry: string;
  readonly signer: BridgeSigner;
  /** The entry's request id (32 hex) and this attempt's number within the request (from 1). */
  readonly rid: string;
  readonly n: number;
  readonly receiptId: string | null;
  readonly route: { readonly endpoint: string; readonly protocol: PeerProtocol; readonly model: string };
  /** The client's path and raw query (`/v1/messages?…`), as the stack VM serves it. */
  readonly path: string;
  /** The client's own headers the stack path reads (`stack.ts` `stackClientHeaders`, `@gray/lane-wire` stack-client-headers.ts). */
  readonly headers: Readonly<Record<string, string>>;
  /** The client's exact bytes. */
  readonly body: Uint8Array;
  /** What the request has left (the envelope's `budget_ms`). */
  readonly budgetMs: number;
  /**
   * The request's conversation id at the route's relay (`affinity.ts` CONVERSATION_DOMAIN, 32 lower hex), absent when
   * the client named no session: the envelope's `conversation`.
   */
  readonly conversation?: string;
  /**
   * The customer chose relays that change nothing (routing preference `relay_changes: "exclude"`,
   * docs/relay-request-changes.md): the envelope's `relay_changes`, so the stack VM registers the request without
   * `relay_changes`. Absent otherwise.
   */
  readonly relayChanges?: "exclude";
  /**
   * The class of the request's client (`route-clients.ts` `clientClassOf`): the envelope's `client_class`, for a peer
   * that advertised it alone.
   */
  readonly clientClass?: string;
  /** True for an Anthropic token-counting request (`POST /v1/messages/count_tokens`); absent on generation calls. */
  readonly countTokens?: boolean;
  /**
   * Name `fill_output` in the hop's reads (lane/fill-output-gate.ts): the stack VM fills a streamed Codex answer's empty
   * terminal output and declares it in the inner receipt. Absent: the stream goes as the vendor sent it.
   */
  readonly fillOutput?: boolean;
  /**
   * Gray's public request id, sent beside the envelope (`PEER_REQUEST_ID_HEADER`) so a violation the stack VM reports
   * names the request (docs/design/relay-ejection.md section 3). Absent, none is sent.
   */
  readonly requestId?: string;
  readonly egress: (input: string, init: RequestInit) => Promise<Response>;
  readonly clock: () => number;
  readonly timers: StreamTimers;
  readonly signal: AbortSignal;
}

/** How a peer attempt's request went, before anything of an answer reached the request path. */
export type PeerSent =
  /** `head` 200: the answer committed on the stack VM; `response` carries the `data` bytes. */
  | { readonly kind: "answered"; readonly response: Response }
  /** `head` and `end` with nothing released, or the vendor's error released: `end` says which. */
  | { readonly kind: "ended"; readonly head: PeerHeadDto; readonly end: PeerEndDto; readonly body: Uint8Array }
  /** Nothing reached a vendor: a dial that sent nothing at every origin, a refusal before any frame. */
  | { readonly kind: "unsent"; readonly code: PeerFailedCode | string; readonly retryAfterSeconds?: number }
  /** The request may have reached the stack VM and nothing says whether a vendor was dialed: the follow-up decides. */
  | { readonly kind: "unknown"; readonly code: PeerFailedCode }
  /** The attempt ended first: its signal (the client left, the attempt's bound). */
  | { readonly kind: "aborted" };


/** One attempt over the hop as the request path drives it (`peer-client.ts` `PeerCall`). */
export interface LanePeerCall {
  /** The peer the request went to last. */
  readonly peer: Peer;
  /** The peers that refused the hop's stream at their capacity (`PEER_CAPACITY_CODES`) in this call, in order. */
  readonly capacityRefused?: readonly Peer[];
  /** Byte length of the hop payload carried to the peer (including any ZDR expansion or Codex wrap). */
  readonly bodyBytes: number;
  /** The attempt's number within the request (the envelope's `n`). */
  readonly n: number;
  /** When the attempt was made, by the entry's clock. */
  readonly startedAt: number;
  /** The relay's S43 trace of the attempt (`end.trace`, offsets from `startedAt`), or null when `end` carried none. */
  readonly trace: StackTrace | null;
  /** The envelope's digest, once one was signed (`peer.forwarded`). */
  readonly envelopeSha256: string | null;
  readonly head: PeerHeadDto | null;
  /**
   * When the entry read the answering peer's `head`, by its clock: what the stack VM's `end.upstream_stream_timing`
   * ages count back from (inference/peer-end.ts `peerStreamTiming`). Null before a head was read.
   */
  readonly headReceivedAtMs: number | null;
  readonly end: PeerEndDto | null;
  /** Why the hop gave no answer (`peer.failed`). */
  readonly failure: { readonly code: PeerFailedCode; readonly sent: boolean } | null;
  /** Egress refused the request itself, nothing sent: its body budget full (`capacity`), oversized (`body_too_large`), or anything else (`refused`). */
  readonly egressRefusal: "capacity" | "refused" | "body_too_large" | null;
  /**
   * A token count whose every stack VM refused it as a release before the count hop does (`peer_malformed` before any
   * frame, for a header that reads as an envelope): its route has no counter (`PeerCall.predatesCountHop`).
   */
  readonly predatesCountHop: boolean;
  /** Whether a vendor was dialed, as `end`, `head` or the follow-up said; null when none did. */
  readonly dialed: boolean | null;
  /** The relay account of `end` (S27), or null. */
  readonly accountId: string | null;
  /** The stack VM's attempt served this request (a released answer, or the vendor's error). */
  served: boolean;
  /** Resolves when the hop's answer is over: its `end`, or null. */
  readonly ended: Promise<PeerEndDto | null>;
  /** The hop's `end`, waited for until `untilMs` by the entry's clock; null when none came by then (`PeerCall.endWithin`). */
  endWithin(untilMs: number): Promise<PeerEndDto | null>;
  send(): Promise<PeerSent>;
  /**
   * Non-destructive read-only `GET /v1/peer/attempts/<rid>` within `untilMs`: checks whether the stack VM
   * has dialed a vendor without closing the in-flight hop or mutating `followed`, late trace, or late receipt.
   */
  peekState(untilMs: number, signal?: AbortSignal): Promise<PeerAttemptState | null>;
  followUp(untilMs: number): Promise<PeerAttemptsReply | null>;
  /**
   * The attempt's trace from the follow-up when its hop ended without `end` (the entry let go of it first), asked until
   * `untilMs`; then `trace` has it. Nothing to ask when `end` came or the attempt was never sent.
   */
  traceLate(untilMs: number): Promise<void>;
  /**
   * The stack VM's inner receipt from the follow-up when its hop ended after `head` without `end`, asked until `untilMs`
   * while the stack VM reports the attempt registered or dialed; null when none came by then. Not checked: the caller
   * binds it (`bindInner`) only once it checks (`peer-inner.ts` `checkedInner`).
   */
  receiptLate(untilMs: number): Promise<Json | null>;
  /** Binds a checked late inner receipt: `inner()`, `commitment()` and `stored()` name it as one `end` carried. */
  bindInner(receipt: Json): void;
  /** Releases the retained request payload bytes once no further send or `peer_unknown` retry can run. Idempotent. */
  releaseBody(): void;
  close(): void;
  /** The commitment naming the peer in the outer receipt (`@gray/attest` `peerCommitment`). */
  commitment(): string;
  /** The inner receipt's id and digest, when `end` carried one or a checked late one was bound (`bindInner`). */
  inner(): { readonly receiptId: string; readonly receiptSha256: string } | null;
  /** What the outer receipt keeps of this attempt (section 4.8), or null when nothing was sent to a pinned peer. */
  stored(): StoredPeerAttempt | null;
  /** Whether the request path's reading of the answer's usage is `end.usage`. */
  usageAgrees(rawUsage: Json | null): boolean;
}

/**
 * Whether `peer`'s `end` reports a stream its stack VM asked of its vendor for a buffered hop: the `end` carries
 * `upstream_stream_timing`, the client did not ask for a stream, and the hop's `head` was not one.
 */
export function peerReportsStream(peer: Pick<LanePeerCall, "end" | "head">, clientStream: boolean): boolean {
  return peer.end?.upstream_stream_timing !== undefined && !clientStream && peer.head?.stream === false;
}
