import { parseStrict } from "@gray/json";
import { aciJson, LANE_ORIGIN_HEADER } from "./receipts.ts";
import type { PeerChannel } from "./peer-client.ts";
import { KeyedSingleFlight, SingleFlight } from "./single-flight.ts";
import {
  PEER_TUNNEL_TICKET_HEADER,
  TunnelTicketVerifier,
  type TunnelTicketRefusal,
} from "./tunnel-ticket.ts";
import {
  PEER_ATTACH_HEADERS,
  PEER_ATTACH_PATH,
  PEER_RELAYS_PREFIX,
  channelKeyset,
  PEER_TUNNEL_PREFIX,
  PeerSessions,
  isKeysetDigest,
  isRelayId,
  readAttach,
  type AttachRefusal,
  type KeysetPin,
  type LiveSession,
  type PeerSessionsDeps,
  type SessionChanges,
} from "./peer-attach.ts";

/**
 * The entry's three public routes of the outbound-only channel (docs/design/relay-outbound-only.md sections 3.5, 5):
 *
 * - `GET /v1/peer/attach` (WebSocket): a stack VM's peerlink attaches a session; `PeerSessions` decides, then the
 *   upgrade goes to the entry's peerlink (`/attach` on its unix socket) and its un-accepted WebSocket is returned as it
 *   is, so workerd pumps the two sockets natively and no JavaScript runs per message (X-O3);
 * - `GET /v1/peer/tunnel/<relay>[?keyset=<digest>]` (WebSocket, public, R3): gray-relay, a customer or Gray's tools run
 *   TLS through it to the VM's workerd; the entry picks a session and hands the upgrade to peerlink's `/tunnel`; it
 *   carries bytes only (O7). `?keyset=` names one boot: while an image rollout runs two instances of the relay's app,
 *   gray-relay reaches each of its replicas' VMs by it. Without it, the relay's newest boot (docs/design/relay-zero-
 *   downtime.md): its newest pinned one, else (a VM that just started) peerlink's newest unverified session;
 * - `GET /v1/peer/relays/<relay>/healthz` (public, R4): the VM's own `/healthz` through egress's pinned stream, of the
 *   boot a request would go to (the registry's usable boots, a sealed one first), with `x-gray-peer-keyset` and
 *   `x-gray-peer-sessions`;
 * - `GET /v1/peer/relays/<relay>/boots` (public): every boot of the relay with a session, newest first: its keyset, app
 *   and instance ids, relay image, sessions, open streams, and whether it is ready (pinned, usable, holding the relay's
 *   sealed credentials). The provisioner's image rollout reads it to know the new instance serves and the old one has
 *   drained; gray-relay reads it to find a new instance's boot to seal beside the one it serves.
 *
 * peerlink's unix socket (the workerd `external` service `PEERLINK`) also serves the lane's session control, as PR #377's
 * `deploy/tee/peerlink/README.md` ("Interface") defines it: `GET /v1/sessions` (its table),
 * `POST /v1/sessions/<id>/promote` and `DELETE /v1/sessions/<id>`.
 */

/** The entry's peerlink on its unix socket, as the lane's `PEERLINK` service binding names it. */
export const PEERLINK_ORIGIN = "http://peerlink";

/** The header the lane adds to an attach it forwards: the state peerlink records the session in. */
export const PEER_SESSION_STATE_HEADER = "x-gray-peer-state";
/** Internal-only header set by PeerLink when the attach's `LANE_BRIDGE_KEY_SEED` co-signature verified. */
export const PEER_SESSION_COSIGNED_HEADER = "x-gray-peer-cosigned";

/**
 * Internal-only header set by PeerLink on the local peerlink socket to select the tunnel pool:
 * - `"shared"`: ticket key not configured on this entry — all 16 slots per relay stay public;
 * - `"public"`: ticket key configured, no ticket presented — uses the 8-slot bounded public/legacy pool;
 * - `"authenticated"`: verified short-lived Ed25519 tunnel ticket — uses the 8-slot reserved pool.
 */
export const PEER_TUNNEL_POOL_HEADER = "x-gray-peer-tunnel-pool";
export type TunnelPool = "shared" | "public" | "authenticated";

/** The client's WebSocket handshake headers, and nothing else of its request. */
function upgradeHeaders(request: Request): Headers {
  const headers = new Headers();
  for (const name of ["upgrade", "connection", "sec-websocket-key", "sec-websocket-version", "sec-websocket-protocol", "sec-websocket-extensions"]) {
    const value = request.headers.get(name);
    if (value !== null) headers.set(name, value);
  }
  return headers;
}

export interface PeerLinkDeps extends Omit<PeerSessionsDeps, "pinOf"> {
  /** The PEERLINK binding's fetch. */
  readonly peerlink: (request: Request) => Promise<Response>;
  /** The EGRESS binding's fetch (the health route's pinned stream). */
  readonly egress: (input: string, init: RequestInit) => Promise<Response>;
  /** This boot's TLS SPKI SHA-256 (`TLS_SPKI_SHA256`): what a VM's attach must name. */
  readonly entrySpki: string;
  /** This boot's keyset digest, for the ACI headers of the answers. */
  readonly keysetDigest: string;
  /** An entry replica's own origin, named beside the digest (docs/design/entry-replicas.md ER6); absent or null without one. */
  readonly laneOrigin?: string | null;
  /** The registry's pin of (relay, keyset), or null. */
  readonly pinOf: (relay: string, keyset: string) => KeysetPin | null;
  /** What the registry knows of one boot (`PeerRegistry.bootOf`), for the boots and health routes; without it no boot is usable. */
  readonly bootOf?: (relay: string, keyset: string) => { readonly appId: string | null; readonly instanceId: string | null; readonly relayImage: string | null; readonly usable: boolean; readonly sealed: boolean | null } | null;
  /** An entry replica stopping (docs/design/entry-replicas.md ER9 as revised, `entry-role.ts`): attaches and tunnels are refused. */
  readonly stopping?: () => boolean;
  /** Dedicated Ed25519 public key (64 lower hex) verifying `x-gray-tunnel-ticket`; unset/null keeps all 16 tunnel slots public. */
  readonly tunnelTicketPublicKey?: string | null;
  /** Entry hostnames accepted as tunnel ticket `aud` alongside the shared `"lane"` audience. */
  readonly tunnelAudiences?: readonly string[];
  /** Optional cap on unexpired ticket nonces held per relay (defaults to TUNNEL_TICKET_LIMITS.maxNoncesPerRelay). */
  readonly tunnelTicketMaxNoncesPerRelay?: number;
  /** Optional hook to refresh registered stack-VM bridge public keys on demand before admitting a co-signed attach. */
  readonly refreshBridgeKeys?: () => Promise<void>;
  /**
   * Whether `relay` is a group's dedicated relay (peer-client.ts `reservedStackRelaysOf`): its health and boots routes
   * answer only a caller with a valid tunnel ticket, and every other caller what an unknown relay gets. Absent: none is.
   */
  readonly isReservedRelay?: (relay: string) => boolean;
  /** How long a health or boots answer is given again (`PEER_PROBE_CACHE_MS` when absent; tests of other behaviour set 0). */
  readonly probeCacheMs?: number;
}

/**
 * An Ed25519 public key no one can sign for (`PeerLink.#costTickets`): its seed was generated once, the public half
 * read off, and the seed discarded without being written anywhere. It only gives a refused name the same signature check
 * a configured ticket key gives; its verdict is never used, and its verifier records no nonce.
 */
export const FIXED_COST_TICKET_KEY = "574041c4dd74fdd81c052e96dbe9577d5a719eaab5c5de51f4e6db0b8207e7da";

/** How long a boot's stack VM health answer is given again to the next health caller (`PeerLink.#vmHealth`). */
export const PEER_PROBE_CACHE_MS = 3_000;
/** The most of a stack VM's health answer kept: it is a few hundred bytes. */
const PEER_PROBE_MAX_BYTES = 64 * 1024;

/** A boot's stack VM health answer as egress gave it; null when egress threw or the body passed `PEER_PROBE_MAX_BYTES`. */
type VmHealth = { readonly status: number; readonly contentType: string | null; readonly body: Uint8Array } | null;

/** The answer's bytes, or null past `limit` (the body cancelled). */
async function readProbeBody(response: Response, limit: number): Promise<Uint8Array | null> {
  if (response.body === null) return new Uint8Array(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.byteLength;
    if (length > limit) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(length);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.byteLength;
  }
  return out;
}

/** The entry's channel: its sessions and its three routes; the registry's `PeerChannel`. */
export class PeerLink implements PeerChannel {
  readonly #deps: PeerLinkDeps;
  readonly #tunnelTickets: TunnelTicketVerifier | null;
  /**
   * The verifier a ticket meets on a name this entry does not route publicly when no ticket key is configured here: a
   * fixed key nobody can sign with, the same audiences and clock, so the request pays the same signature check it would
   * pay with a key (`#gate`). Its answer is never used, and it records no nonce, so it holds no memory per request.
   */
  readonly #costTickets: TunnelTicketVerifier;
  /** How many sessions peerlink's table listed at the last read (`sync`). */
  #listed = 0;
  /** Each boot's stack VM health answer last read, by relay and keyset (`#vmHealth`). */
  readonly #vmHealthAnswers = new Map<string, { readonly atMs: number; readonly answer: VmHealth }>();
  readonly #vmHealthFlights = new KeyedSingleFlight<string, VmHealth>();
  /** One session table read for every health or boots caller asking at once (`#probeSync`). */
  readonly #probeSyncFlight = new SingleFlight<boolean>();
  readonly sessions: PeerSessions;

  constructor(deps: PeerLinkDeps) {
    this.#deps = deps;
    this.sessions = new PeerSessions({
      clock: deps.clock,
      isStackRelay: deps.isStackRelay,
      stackRelays: deps.stackRelays,
      pinOf: deps.pinOf,
      bridgeKeysOf: deps.bridgeKeysOf,
      refreshBridgeKeysOnMismatch: deps.refreshBridgeKeysOnMismatch,
      log: deps.log,
    });
    this.#costTickets = new TunnelTicketVerifier({
      publicKeyHex: FIXED_COST_TICKET_KEY,
      audiences: deps.tunnelAudiences,
      clock: deps.clock,
      recordNonces: false,
    });
    this.#tunnelTickets =
      deps.tunnelTicketPublicKey !== undefined && deps.tunnelTicketPublicKey !== null && deps.tunnelTicketPublicKey !== ""
        ? new TunnelTicketVerifier({
            publicKeyHex: deps.tunnelTicketPublicKey,
            audiences: deps.tunnelAudiences,
            clock: deps.clock,
            maxNoncesPerRelay: deps.tunnelTicketMaxNoncesPerRelay,
          })
        : null;
  }

  /** Whether `path` is one of the channel's routes. */
  static handles(path: string): boolean {
    return path === PEER_ATTACH_PATH || path.startsWith(PEER_TUNNEL_PREFIX) || path.startsWith(PEER_RELAYS_PREFIX);
  }

  /** One request on a channel route. */
  async route(request: Request, url: URL): Promise<Response> {
    const path = url.pathname;
    if (request.method !== "GET") return this.#error(405, "peer_method_not_allowed", "Only GET is served here.", { allow: "GET" });
    if (path === PEER_ATTACH_PATH) return this.attach(request, url);
    if (path.startsWith(PEER_TUNNEL_PREFIX)) {
      const relay = path.slice(PEER_TUNNEL_PREFIX.length);
      // `?keyset=` takes the digest as 64 hex or as `sha256:<hex>`. Without one, the relay's newest pinned boot: while an
      // image rollout runs two instances, the new one (docs/design/relay-zero-downtime.md); with none pinned, peerlink's
      // newest unverified session (a VM that just started, which gray-relay attests itself).
      const asked = url.searchParams.get("keyset");
      const keyset = asked === null ? null : channelKeyset(asked);
      if (!isRelayId(relay) || (keyset !== null && !isKeysetDigest(keyset))) return this.#error(404, "peer_relay_unknown", "No relay by that name is routed here.");
      return this.tunnel(request, relay, keyset ?? this.#newestPinned(relay) ?? undefined);
    }
    const rest = path.slice(PEER_RELAYS_PREFIX.length);
    const slash = rest.indexOf("/");
    const relay = slash < 0 ? rest : rest.slice(0, slash);
    if (slash < 0 || !isRelayId(relay)) return this.#error(404, "not_found", "No such route.");
    const probe = rest.slice(slash);
    if (probe !== "/healthz" && probe !== "/boots") return this.#error(404, "not_found", "No such route.");
    if (!(await this.#gate(request, relay))) return this.#error(404, "peer_relay_unknown", "No relay by that name is routed here.");
    if (probe === "/healthz") return this.health(relay);
    if (probe === "/boots") return this.boots(relay);
    return this.#error(404, "not_found", "No such route.");
  }

  /**
   * The session table read for the keyless health and boots routes: callers asking at once share one peerlink read, so a
   * burst of a flood costs one. Each later caller reads again, so a session gone or a new boot shows at once.
   */
  #probeSync(): Promise<boolean> {
    return this.#probeSyncFlight.run(() => this.sync());
  }

  /**
   * A boot's stack VM health answer through egress, given again for `PEER_PROBE_CACHE_MS` to every health caller of the
   * same relay and keyset, with one call in flight (`KeyedSingleFlight`). Keyed by the boot, so a new boot, a re-pin or a
   * rollout's second boot is asked afresh; the answer, a failure included, lasts no longer than the window. Without it
   * each request of a keyless flood was a call through the relay's tunnel to its stack VM. Only names past `#gate` reach
   * it, so the map holds no more than the boots of the relays this entry routes.
   */
  async #vmHealth(relay: string, keyset: string): Promise<VmHealth> {
    const key = `${relay} ${keyset}`;
    const kept = this.#vmHealthAnswers.get(key);
    if (kept !== undefined && this.#deps.clock() - kept.atMs < (this.#deps.probeCacheMs ?? PEER_PROBE_CACHE_MS)) return kept.answer;
    return this.#vmHealthFlights.run(key, async () => {
      let answer: VmHealth = null;
      try {
        const response = await this.#deps.egress(`http://egress/peer/${keyset}/healthz`, { method: "GET" });
        const body = await readProbeBody(response, PEER_PROBE_MAX_BYTES);
        answer = body === null ? null : { status: response.status, contentType: response.headers.get("content-type"), body };
      } catch {
        answer = null;
      }
      this.#vmHealthAnswers.set(key, { atMs: this.#deps.clock(), answer });
      return answer;
    });
  }

  /**
   * Whether the caller may reach a relay's health, boots or tunnel: a relay this entry routes publicly, always; a group's
   * dedicated relay, only with a tunnel ticket that verifies for it (no ticket key configured here: never); any other
   * name, never. A refusal is the unknown relay's answer, word for word, and costs the same: whenever a ticket comes with
   * a name that is not a public relay, its signature is checked once (the configured key's verifier, else
   * `#costTickets`), so neither the answer nor its time tells a dedicated relay from no relay. A forged ticket takes no
   * nonce: the verifier checks the signature before the nonce (tunnel-ticket.ts).
   */
  async #gate(request: Request, relay: string): Promise<boolean> {
    const reserved = this.#deps.isReservedRelay?.(relay) === true;
    if (this.#deps.isStackRelay(relay) && !reserved) return true;
    const raw = request.headers.get(PEER_TUNNEL_TICKET_HEADER);
    if (raw === null) return false;
    const checked = await (this.#tunnelTickets ?? this.#costTickets).verify(raw, relay);
    if (!reserved || this.#tunnelTickets === null) return false;
    if (!checked.ok) this.#deps.log({ level: "warn", event: "lane_peer_probe_ticket_refused", relay, code: checked.code });
    return checked.ok;
  }

  /** The relay's newest boot with a pinned session (64 hex), or null. */
  #newestPinned(relay: string): string | null {
    return this.sessions.keysetsOf(relay).find((row) => row.pinned > 0)?.keyset ?? null;
  }

  /** `GET /v1/peer/attach` (section 3.5). */
  async attach(request: Request, url: URL): Promise<Response> {
    if (!isUpgrade(request)) return this.#error(426, "peer_upgrade_required", "Attach with a WebSocket upgrade.", { upgrade: "websocket" });
    // ER9 as revised: a stopping replica takes no session; the VM's peerlink redials with its backoff.
    if (this.#deps.stopping?.() === true) return this.#error(503, "peer_link_unavailable", "The entry cannot take sessions right now; try again shortly.");
    const read = readAttach(request.headers, url.hostname, this.#deps.entrySpki);
    if (read === null) return this.#error(400, "peer_attach_invalid", "The attach headers are missing or malformed.");
    if (!this.#deps.isStackRelay(read.claims.relay)) return this.#error(404, "peer_relay_unknown", "No relay by that name is routed here.");
    const synced = await this.sync();
    if (!synced) return this.#error(503, "peer_link_unavailable", "The entry cannot take sessions right now; try again shortly.");
    const pin = this.#deps.pinOf(read.claims.relay, read.claims.keyset);
    const hasValidPin = pin !== null && this.#deps.clock() < pin.notAfterMs;
    if (!hasValidPin && this.#deps.refreshBridgeKeys !== undefined) {
      await this.#deps.refreshBridgeKeys();
    }
    const verdict = await this.sessions.admit(read.claims, read.signature, read.bridgeSignature);
    if (!verdict.ok) return this.#error(verdict.status, verdict.code, ATTACH_MESSAGES[verdict.code]);
    let handedOver = false;
    try {
      if (verdict.preempted.length > 0) {
        await this.apply({ promoted: [], closed: verdict.preempted });
      }
      const headers = upgradeHeaders(request);
      for (const name of [PEER_ATTACH_HEADERS.relay, PEER_ATTACH_HEADERS.keyset, PEER_ATTACH_HEADERS.session, PEER_ATTACH_HEADERS.issued]) {
        headers.set(name, request.headers.get(name)!);
      }
      // The verdict and co-signature flag are the lane's alone: whatever the caller sent under these names is not forwarded.
      headers.set(PEER_SESSION_STATE_HEADER, verdict.state);
      if (verdict.cosigned) headers.set(PEER_SESSION_COSIGNED_HEADER, "1");
      // The un-accepted WebSocket peerlink answers is returned as it is: workerd pumps it (X-O3).
      const answer = await this.#deps.peerlink(new Request(`${PEERLINK_ORIGIN}/v1/attach`, { method: "GET", headers }));
      // peerlink took the session: from the next read on, its table says whether it still holds it.
      if (answer.status < 300) {
        this.sessions.handedOver(read.claims.session, read.claims);
        handedOver = true;
      }
      return answer;
    } catch {
      return this.#error(503, "peer_link_unavailable", "The entry cannot take sessions right now; try again shortly.");
    } finally {
      if (!handedOver) this.sessions.abortPending(read.claims.session, read.claims);
    }
  }

  /**
   * `GET /v1/peer/tunnel/<relay>` (section 5). peerlink picks the session (a pinned one, of `keyset` when given, else
   * the newest unverified one) and holds the tunnel pools per relay atomically with its table; its refusals
   * (`503 peer_session_missing`, `429 peer_tunnel_busy`, `503 peer_session_refused`, `{"error": "<code>"}`) reach the
   * caller as peerlink gave them.
   */
  async tunnel(request: Request, relay: string, keyset?: string): Promise<Response> {
    if (!isUpgrade(request)) return this.#error(426, "peer_upgrade_required", "Open the tunnel with a WebSocket upgrade.", { upgrade: "websocket" });
    // ER9 as revised: a stopping replica opens no tunnel; the caller asks another replica.
    if (this.#deps.stopping?.() === true) return this.#error(503, "peer_link_unavailable", "The entry cannot open tunnels right now; try again shortly.");
    let pool: TunnelPool = "shared";
    if (!this.#deps.isStackRelay(relay) || this.#deps.isReservedRelay?.(relay) === true) {
      // A name not routed publicly here: a group's dedicated relay opens only with a ticket that verifies for it (spent
      // here, once), and it and every unknown name are refused alike, word for word and at the same cost (`#gate`).
      if (!(await this.#gate(request, relay))) return this.#error(404, "peer_relay_unknown", "No relay by that name is routed here.");
      pool = "authenticated";
    } else if (this.#tunnelTickets !== null) {
      const rawTicket = request.headers.get(PEER_TUNNEL_TICKET_HEADER);
      if (rawTicket === null) {
        pool = "public";
      } else {
        const checked = await this.#tunnelTickets.verify(rawTicket, relay);
        if (!checked.ok) {
          this.#deps.log({ level: "warn", event: "lane_peer_tunnel_ticket_refused", relay, code: checked.code });
          return this.#error(checked.status, checked.code, TUNNEL_TICKET_MESSAGES[checked.code]);
        }
        pool = "authenticated";
      }
    }
    const headers = upgradeHeaders(request);
    headers.set(PEER_ATTACH_HEADERS.relay, relay);
    if (keyset !== undefined) headers.set(PEER_ATTACH_HEADERS.keyset, keyset);
    // Pool selection is the lane's alone: upgradeHeaders() drops any external x-gray-* header.
    headers.set(PEER_TUNNEL_POOL_HEADER, pool);
    try {
      return await this.#deps.peerlink(new Request(`${PEERLINK_ORIGIN}/v1/tunnel`, { method: "GET", headers }));
    } catch {
      return this.#error(503, "peer_link_unavailable", "The entry cannot open tunnels right now; try again shortly.");
    }
  }

  /**
   * `GET /v1/peer/relays/<relay>/healthz` (section 5, fault test 13). It asks the boot a request would go to
   * (`PeerRegistry.usable`): of the boots the registry holds usable, a sealed one, the newest of them, else the oldest.
   * During an image rollout a new boot is pinned before it can serve; asking it then answered 502 (2026-11-11).
   */
  async health(relay: string): Promise<Response> {
    if (!this.#deps.isStackRelay(relay)) return this.#error(404, "peer_relay_unknown", "No relay by that name is routed here.");
    if (!(await this.#probeSync())) return this.#error(503, "peer_link_unavailable", "The entry cannot reach its sessions right now; try again shortly.");
    // keysetsOf lists the newest boot first.
    const usable = this.sessions
      .keysetsOf(relay)
      .filter((row) => row.pinned > 0 && this.#deps.pinOf(relay, row.keyset) !== null)
      .map((row) => ({ row, boot: this.#deps.bootOf?.(relay, row.keyset) ?? null }))
      .filter(({ boot }) => boot?.usable === true);
    const keyset = (usable.find(({ boot }) => boot?.sealed === true) ?? usable.at(-1))?.row;
    if (keyset === undefined) return this.#error(503, "peer_session_missing", "The relay's stack VM is not connected to this entry right now.");
    const answer = await this.#vmHealth(relay, keyset.keyset);
    if (answer === null) return this.#error(502, "peer_health_failed", "The relay's stack VM did not answer its health check.");
    const headers = new Headers({ "content-type": answer.contentType ?? "application/json", "cache-control": "no-store" });
    headers.set("x-gray-peer-keyset", keyset.keyset);
    headers.set("x-gray-peer-sessions", String(keyset.pinned));
    if (answer.status !== 200) return this.#error(502, "peer_health_failed", "The relay's stack VM did not answer its health check.", { "x-gray-peer-keyset": keyset.keyset, "x-gray-peer-sessions": String(keyset.pinned) });
    return new Response(answer.body.slice(), { status: 200, headers });
  }

  /**
   * `GET /v1/peer/relays/<relay>/boots` (docs/design/relay-zero-downtime.md): every boot of the relay with a session,
   * newest first. Counts and public values only (keyset digests and app ids are in every receipt and attestation).
   */
  async boots(relay: string): Promise<Response> {
    if (!this.#deps.isStackRelay(relay)) return this.#error(404, "peer_relay_unknown", "No relay by that name is routed here.");
    if (!(await this.#probeSync())) return this.#error(503, "peer_link_unavailable", "The entry cannot reach its sessions right now; try again shortly.");
    const boots = this.sessions.keysetsOf(relay).map((row) => {
      const known = this.#deps.bootOf?.(relay, row.keyset) ?? null;
      const usable = known !== null && known.usable && row.pinned > 0;
      return {
        keyset: row.keyset,
        app_id: known?.appId ?? null,
        instance_id: known?.instanceId ?? null,
        relay_image: known?.relayImage ?? null,
        first_seen_ms: row.firstSeenMs,
        sessions: { pinned: row.pinned, unverified: row.unverified },
        streams: row.streams,
        sealed: known?.sealed ?? null,
        ready: usable && known.sealed === true,
      };
    });
    return aciJson(200, { relay_id: relay, boots }, this.#deps.keysetDigest, { "cache-control": "no-store", ...this.#origin() });
  }

  /** Reads peerlink's table into the sessions, and closes the unverified sessions held too long. False when peerlink did not answer. */
  async sync(): Promise<boolean> {
    const read = this.sessions.beginRead();
    let rows: LiveSession[];
    try {
      const answer = await this.#deps.peerlink(new Request(`${PEERLINK_ORIGIN}/v1/sessions`, { method: "GET" }));
      if (answer.status !== 200) return false;
      rows = readSessions(await answer.text());
    } catch {
      return false;
    }
    if (read <= this.sessions.appliedRead) return true;
    this.#listed = rows.length;
    const strangers = this.sessions.sync(rows, read);
    const closed = [...strangers, ...this.sessions.expired()];
    if (strangers.length > 0) this.#deps.log({ level: "warn", event: "lane_peer_session_unknown", sessions: strangers.length });
    if (closed.length > 0) await this.apply({ promoted: [], closed });
    return true;
  }

  /** The registry pinned (relay, keyset): promote its signed sessions, close the rest. */
  async pinned(relay: string, keyset: string, pin: KeysetPin): Promise<SessionChanges> {
    const changes = await this.sessions.promote(relay, keyset, pin);
    await this.apply(changes);
    return changes;
  }

  /** The registry refused (relay, keyset): close its sessions, refuse it `forMs` (5 min by default). */
  async refused(relay: string, keyset: string, forMs?: number): Promise<SessionChanges> {
    const changes = this.sessions.refuse(relay, keyset, forMs);
    await this.apply(changes);
    return changes;
  }

  /** Closes unverified sessions of (relay, keyset) without banning the keyset in `#refused`. */
  async closeUnverified(relay: string, keyset: string): Promise<SessionChanges> {
    const changes = this.sessions.closeUnverified(relay, keyset);
    await this.apply(changes);
    return changes;
  }

  /** Verifies session ownership under `receiptKeys` before recording a refusal ban; closes forged sessions without banning. */
  async refuseVerified(relay: string, keyset: string, receiptKeys: readonly string[], forMs?: number): Promise<SessionChanges & { readonly banned: boolean }> {
    const changes = await this.sessions.refuseVerified(relay, keyset, receiptKeys, forMs);
    await this.apply(changes);
    return changes;
  }

  /** Egress reported `peer_pin_mismatch` on `session`: close that session only. */
  async mismatch(session: string): Promise<void> {
    await this.apply(this.sessions.condemn(session));
  }

  /** Every (relay, keyset) with a session (the registry's channel peers, `PeerChannel`). */
  keysets(): readonly { readonly relay: string; readonly keyset: string }[] {
    const seen = new Map<string, { relay: string; keyset: string }>();
    for (const session of this.sessions.sessions) seen.set(`${session.relay}\n${session.keyset}`, { relay: session.relay, keyset: session.keyset });
    return [...seen.values()];
  }

  hasPinnedSession(relay: string, keyset: string): boolean {
    return this.sessions.hasPinnedSession(relay, keyset);
  }

  pinWanted(relay: string, keyset: string): boolean {
    return this.sessions.pinWanted(relay, keyset);
  }

  bornOf(relay: string, keyset: string): number | null {
    return this.sessions.firstSeenOf(relay, keyset);
  }

  /**
   * An entry replica's stop (docs/design/entry-replicas.md ER9 as revised, `entry-role.ts`): closes every session peerlink
   * holds, pinned or not, so workerd's SIGTERM drain, which waits for open WebSockets, can end. peerlink closes each
   * session's WebSocket with 1000 (coder/websocket's NetConn.Close) and its streams; the VM's peerlink redials that slot
   * with its backoff and keeps its sessions to its other entries.
   *
   * Answers how many sessions peerlink listed before this round's closes (the sessions this boot never admitted are
   * closed by `sync` itself), null when peerlink did not answer: the caller is done only once it answers 0, since a
   * close that failed (`apply` logs and swallows it) leaves its session listed. `idle` is checked again after the read,
   * right before the closes: nothing is closed while a request is in flight.
   */
  async closeAll(idle: () => boolean = () => true): Promise<number | null> {
    if (!(await this.sync())) return null;
    const listed = this.#listed;
    if (listed === 0 || !idle()) return listed;
    await this.apply({ promoted: [], closed: this.sessions.sessions.map((session) => session.session) });
    return listed;
  }

  /** Tells peerlink the promotions and closes. A failure is logged; the next sync shows what peerlink holds. */
  async apply(changes: SessionChanges): Promise<void> {
    const calls: Promise<unknown>[] = [];
    for (const id of changes.promoted) calls.push(this.#control("POST", `${id}/promote`));
    for (const id of changes.closed) calls.push(this.#control("DELETE", id));
    await Promise.all(calls);
  }

  async #control(method: "POST" | "DELETE", path: string): Promise<void> {
    try {
      const answer = await this.#deps.peerlink(new Request(`${PEERLINK_ORIGIN}/v1/sessions/${path}`, { method }));
      if (answer.status >= 300 && answer.status !== 404) this.#deps.log({ level: "error", event: "lane_peerlink_control_failed", method, status: answer.status });
    } catch {
      this.#deps.log({ level: "error", event: "lane_peerlink_control_failed", method });
    }
  }

  /**
   * A refusal before any upgrade: `{"error": "<code>", "message": "..."}`. The code is what gray-relay's tunnel
   * transport and peerlink read (`error` as a string, as the lane's other control answers); the message is for a person.
   */
  #error(status: number, code: string, message: string, extra: Record<string, string> = {}): Response {
    return aciJson(status, { error: code, message }, this.#deps.keysetDigest, { ...extra, ...this.#origin() });
  }

  /**
   * The replica's origin header for the channel's own answers: the entry returns them as they are, without the
   * wrapper that adds it to every other answer (`entry.ts`).
   */
  #origin(): Record<string, string> {
    const origin = this.#deps.laneOrigin ?? null;
    return origin === null ? {} : { [LANE_ORIGIN_HEADER]: origin };
  }
}

const ATTACH_MESSAGES: Readonly<Record<AttachRefusal, string>> = {
  peer_relay_unknown: "No relay by that name is routed here.",
  peer_keyset_refused: "This boot's attestation was refused recently; it is not accepted for a few minutes.",
  peer_attach_forged: "The attach is not signed by this boot's receipt key, is too old, or names another entry.",
  peer_attach_bridge_required: "Unpinned attaches for this relay require a bridge co-signature (x-gray-peer-attach-bridge).",
  peer_attach_busy: "Too many sessions are attached for this relay; try again later.",
};

const TUNNEL_TICKET_MESSAGES: Readonly<Record<TunnelTicketRefusal, string>> = {
  peer_tunnel_ticket_invalid: "The tunnel ticket is malformed, targets another relay or entry, or failed signature verification.",
  peer_tunnel_ticket_expired: "The tunnel ticket has expired; request a fresh ticket.",
  peer_tunnel_ticket_replayed: "This tunnel ticket has already been used; request a fresh ticket.",
  peer_tunnel_overloaded: "The entry's tunnel ticket verifier is saturated right now; try again shortly.",
};

function isUpgrade(request: Request): boolean {
  return request.headers.get("upgrade")?.toLowerCase() === "websocket";
}

/** peerlink's `GET /v1/sessions` body, read strictly: rows with a bad field are dropped. */
export function readSessions(text: string): LiveSession[] {
  const parsed = parseStrict(text) as unknown;
  const rows = Array.isArray(parsed) ? parsed : typeof parsed === "object" && parsed !== null && Array.isArray((parsed as { sessions?: unknown }).sessions) ? (parsed as { sessions: unknown[] }).sessions : null;
  if (rows === null) throw new Error("peerlink sessions: not a list");
  const out: LiveSession[] = [];
  for (const row of rows) {
    if (typeof row !== "object" || row === null) continue;
    // `{id, relay, keyset, state, opened_ms, streams}` (PR #377); `state` and `opened_ms` are the lane's own to know.
    const { id, relay, keyset, streams } = row as Record<string, unknown>;
    const count = typeof streams === "bigint" ? Number(streams) : (streams ?? 0);
    if (typeof id !== "string" || typeof relay !== "string" || typeof keyset !== "string" || typeof count !== "number" || !Number.isSafeInteger(count) || count < 0) continue;
    out.push({ session: id, relay, keyset, tunnels: count });
  }
  return out;
}
