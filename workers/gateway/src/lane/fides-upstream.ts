import { bytesToLowerHex, sha256BareHex, utf8Bytes } from "@gray/attest";
import { toJsonString, type Json } from "@gray/json";
import { ENTRY_ROUTE_DENY_SUFFIXES, endpointRouteKey, endpointRouteTarget } from "@gray/snapshot";
import { readReleaseListText, verifyAttestedUpstreamSession, type AttestedUpstreamAnchor, type QuoteVerifier } from "@gray/lane-verify";
import {
  FIDES_CVM_PROTOCOL,
  FIDES_LIMITS,
  FIDES_SESSION_VERSION,
  fidesCollateralPlan,
  fidesFloorKey,
  fidesTrustAnchors,
  ocspAnswerTimes,
  rimOcspPlan,
  verifyFidesNode,
  type FidesServedUnit,
  type FidesUpstreamAnchor,
  type OcspQuery,
  type VerifiedFidesFacts,
} from "@gray/lane-verify/fides";
import {
  FIDES_EVIDENCE_LIMITS,
  FIDES_EVIDENCE_RECORD_VERSION,
  fidesEvidencePieceId,
  fidesUnitFor,
  serializeFidesEvidenceBundle,
  serializeFidesEvidenceRecord,
  verifyFidesSessionEvidence,
  type FidesEvidenceRecord,
} from "@gray/lane-verify/fides-evidence";
// Types only: the quote library stays out of every bundle that reads this file for its constants (inference/send.ts in
// the ordinary gateway); the evidence check's quote verifier comes in as a dependency, from the lane entry.
import type { Collateral } from "@gray/lane-verify/dcap-offline";
import {
  EVIDENCE_PIECE_MAX_BYTES,
  EVIDENCE_PUT_MAX_PIECES,
  EVIDENCE_RECORD_MAX_BYTES,
  evidencePutRequestDtoOf,
  GPU_COLLATERAL_MAX_OCSP,
  GPU_COLLATERAL_MAX_RIMS,
  LANE_BACKGROUND_CALL_MS,
  computeAttestedSessionId,
  serializeFidesSession,
  type AttestGpuCollateralRequestDto,
  type AttestedFloorAdvanceAnswer,
  type AttestedFloorReadAnswer,
  type FidesSessionDocument,
  type GpuCollateralItems,
  type SessionPutOutcome,
} from "@gray/lane-wire";
import { ATTESTED_ORIGIN, ATTESTED_PUSH_HEADER, ATTESTED_VERSION_HEADER, type AttestedReleaseVerifier } from "./attested-upstream.ts";
import { VerifiedList } from "./verified-list.ts";

/**
 * The entry's registry of `fides-cvm/v1` attested upstreams: it verifies their machines and pins them in egress, and
 * sends no customer request (that is the dispatch's, which reads `pinned`). One per entry boot, like
 * `AttestedUpstreamRegistry` for `c8s/attest-lb/v1`.
 *
 * Per endpoint route on a fides anchor's host, and per model the route maps to, a machine is verified at a time:
 * 1. The owners' allowlist from the provider's gateway (egress `GET /fides/attest/<host>/allowlist`) moves the anchor's
 *    floor through the bridge (`attested.allowlist_advance`) BEFORE anything is pinned; an equivocated floor
 *    quarantines the anchor, as for c8s.
 * 2. The evidence of the machine the gateway picks (egress `GET /fides/attest/<host>/evidence?nonce=…`, the model in
 *    `X-Gray-Fides-Model`; egress names the machine's TLS key in `X-Gray-Attested-Spki`).
 * 3. Intel's collateral through the quote verifier; NVIDIA's through the bridge (`attest.gpu_collateral`): the
 *    manifests, then OCSP answers for the device chains and the manifests' signers. A missing item leaves the machine
 *    unverified, never "verified without GPUs".
 * 4. `verifyFidesNode` against the anchor, at the floor's version.
 * 5. The machine's `fides-session/1` document goes to `sessions.put`; then its pin. A pin's `not_after` is the
 *    verification's end (`validUntilMs`, at most `FIDES_LIMITS.MAX_SESSION_MS` after the challenge), to the second, the
 *    same moment as the document's `not_after_ms`: a request is never sent to a machine outside its window.
 *
 * Kept between verifications: manifests for `RIM_KEEP_MS`, and only OCSP answers that took part in a successful
 * verification, until the earlier of their `nextUpdate` and `thisUpdate` + `OCSP_KEEP_MS`. When NVIDIA cannot be read,
 * the kept answers carry a route for at most that long; then its machines' pins run out within their window, the route
 * leaves, and other routes are untouched.
 *
 * Verifications run one at a time, each (route, model) again every `FIDES_REFRESH_INTERVAL_MS` with a random spread, so
 * the pins of a route do not all run out together and the entry's thread is never held by several at once. One
 * `maintain` works through what is due for up to `FIDES_MAINTAIN_BUDGET_MS`, each verification under
 * `FIDES_VERIFY_DEADLINE_MS`. The next one is always of the host whose last attempt is oldest, and in it of the endpoint
 * whose last attempt is oldest (one never tried first), so nothing due is passed over twice. A host whose gateway does not answer for
 * its allowlist waits `FIDES_RETRY_MS` as a whole, so its endpoints do not each pay a call's timeout. An endpoint on an
 * anchor's host has at most `FIDES_MAX_MODELS_PER_ENDPOINT` models verified. A verification that ran past its deadline
 * stops at its next step: it pins nothing and writes nothing more.
 *
 * Its egress paths are the attestation fetches (`/fides/attest/…`) and the pin table (`/v1/fides/pins`). It sends no
 * customer request: only fides-forward.ts names the send path (its ratchet, test/lane-hooks/fides-forward.test.ts).
 */

export const FIDES_PINS_CONTROL_URL = "http://egress/v1/fides/pins";
export const FIDES_MODEL_HEADER = "x-gray-fides-model";
export const FIDES_SPKI_HEADER = "x-gray-attested-spki";
/** How often each (route, model) verifies a machine, and the spread around it. */
export const FIDES_REFRESH_INTERVAL_MS = 60_000;
export const FIDES_REFRESH_SPREAD_MS = 20_000;
/** After a failed verification. */
export const FIDES_RETRY_MS = 15_000;
/**
 * A search for machines the entry has not met. The provider's gateway picks the machine of every evidence tunnel, and its
 * allowlist names builds, not machines, so the entry can neither ask for one nor know how many there are: it draws
 * again, one verification after another, until `FIDES_SEARCH_DRAWS` in a row met only machines already pinned or
 * `FIDES_SEARCH_MS` passed since the last new one. It searches from a route's first machine on, and when egress refuses a
 * request for a machine it has no pin for, which proves that there is one. Once a minute it met the second of two
 * machines after 406 s (2026-12-29).
 */
export const FIDES_SEARCH_DRAWS = 12;
export const FIDES_SEARCH_MS = 60_000;
/** The least time from the start of one draw of a search to the next; a verification takes longer than that by itself. */
export const FIDES_SEARCH_GAP_MS = 2_000;
/** How long an OCSP answer is kept after its thisUpdate (the verifier accepts one up to an hour old). */
export const OCSP_KEEP_MS = 30 * 60 * 1000;
/** How long a verified manifest is kept. */
export const RIM_KEEP_MS = 6 * 60 * 60 * 1000;
/** The most machines one pin row lists: egress's `fidesMaxNodes` (fides_tunnel.go), which refuses the whole table past it. */
export const FIDES_MAX_NODES = 32;
/** The most rows the pin table holds (egress's `attestedMaxPins`, as for c8s). */
export const FIDES_MAX_ROWS = 1024;
/**
 * The most models of one endpoint on an anchor's host verified; past it the rest are not, with a log line when the count
 * changes, so one endpoint cannot hold the line.
 */
export const FIDES_MAX_MODELS_PER_ENDPOINT = 8;
/** How long one `maintain` works through what is due (it runs behind the entry's probe, about every 10 s). */
export const FIDES_MAINTAIN_BUDGET_MS = 8_000;
/** One verification's deadline, over every call in it (the credential and the quote verifier included). */
export const FIDES_VERIFY_DEADLINE_MS = 30_000;
/** Collateral delivered for an attempt that failed elsewhere is kept this long for the next attempt, unverified. */
export const FIDES_PENDING_KEEP_MS = 2 * 60 * 1000;
/** The most manifests and OCSP answers kept. */
export const RIM_KEEP_MAX = 64;
export const OCSP_KEEP_MAX = 1024;
const QUARANTINE_RECHECK_MS = 60_000;
/** The page for the bridge not keeping a fides session's evidence: no machine pins while it lasts. */
export const FIDES_EVIDENCE_PUT_ALERT_KEY = "fides_evidence_put_failed";
/**
 * How often the page is said again while puts keep failing: under the alert router's quiet close (1 h), so the page stays
 * open while it lasts and closes an hour after puts work again. Each saying is one try of lane.alert through the bridge,
 * so an outage of the bridge itself is said again once the bridge answers.
 */
export const FIDES_EVIDENCE_PUT_RESAY_MS = 30 * 60 * 1000;
/**
 * Whether a GPU refusal speaks against the collateral itself (a manifest, an OCSP answer, a certificate's status), so the
 * kept items it used are dropped. A machine's own fault (its measurements, its GPU's mode, its SPDM report) does not.
 */
export function forgetsCollateral(gpuCode: string): boolean {
  return /^(rim|ocsp|certificate)_/.test(gpuCode);
}

/** The pin id of one (endpoint, model): egress's route id grammar (`[a-z0-9_-]`, at most 64), stable for the pair. */
export function fidesPinId(endpointId: string, model: string): string {
  return `f${sha256BareHex(utf8Bytes(`${endpointId}\u0000${model}`)).slice(0, 40)}`;
}

export interface FidesBridgeClient {
  allowlistAdvance(req: { readonly genesis: string; readonly endpointId: string; readonly allowlist: string }, timeoutMs?: number): Promise<AttestedFloorAdvanceAnswer>;
  floorRead(genesis: string, timeoutMs?: number): Promise<AttestedFloorReadAnswer>;
  sessionsPut(sessionId: string, document: string, timeoutMs?: number): Promise<{ readonly outcome: SessionPutOutcome; readonly sessionId: string }>;
  gpuCollateral(req: AttestGpuCollateralRequestDto, timeoutMs?: number): Promise<GpuCollateralItems>;
  evidencePut(
    input: { readonly sessionId: string; readonly record: string; readonly pieces: ReadonlyMap<string, Uint8Array> },
    timeoutMs?: number,
  ): Promise<{ readonly outcome: "stored" | "already_exists"; readonly sessionId: string }>;
}

export interface FidesUpstreamRegistryDeps {
  readonly egress: (input: string, init: RequestInit) => Promise<Response>;
  readonly verifier: AttestedReleaseVerifier;
  readonly bridge: FidesBridgeClient;
  /** A quote verifier over Intel collateral the entry kept, at a given time (dcap-qvl, given by lane/entry.ts). */
  readonly keptQuoteVerifierFor: (collateral: Json, nowSecs: number) => QuoteVerifier;
  /** The provider key of an endpoint, for the gateway's allowlist and evidence answers; null when it cannot be opened. */
  readonly credential: (endpointId: string) => Promise<string | null>;
  readonly clock: () => number;
  readonly log: (line: Record<string, unknown>) => void;
  readonly randomBytes?: (length: number) => Uint8Array;
  /** In [0, 1): the spread of the next refresh. */
  readonly random?: () => number;
  readonly callMs?: number;
  /** Tests only: one verification's deadline (`FIDES_VERIFY_DEADLINE_MS`). */
  readonly verifyDeadlineMs?: number;
}

/** A route row: an endpoint on a fides anchor's host, with the models it maps to. */
export interface FidesEndpointSyncRow {
  readonly endpointId: string;
  readonly baseUrl: string;
  readonly models: readonly string[];
}

/** One verified machine, pinned until `notAfterSec`. */
export interface FidesMachine {
  readonly spkiSha256: string;
  readonly facts: VerifiedFidesFacts;
  readonly unit: FidesServedUnit;
  readonly sessionId: string;
  /** The machine's `fides-session/1` document as stored, which a receipt citing `sessionId` is checked against. */
  readonly sessionText: string;
  readonly validFromMs: number;
  readonly notAfterSec: number;
}

/**
 * One fides attempt as prepared before its send: the egress route id it goes to, and the machines pinned for it then
 * (by TLS key). The answer is checked against these, so a machine whose window ended after the send still counts.
 */
export interface FidesPrepared {
  readonly pinId: string;
  readonly endpointId: string;
  readonly model: string;
  readonly anchorId: string;
  readonly machines: ReadonlyMap<string, FidesMachine>;
}

export type FidesPrepareRefusal = "fides_route_unknown" | "fides_retired" | "fides_quarantined" | "fides_unpinned";

/** Why an answer is refused at its headers: what can have changed since the send. */
export type FidesAnswerRefusal = "fides_quarantined" | "fides_key_unknown" | "fides_late_send" | "fides_revoked";

/** The skip label of a refusal at the prepare, in the attested set the dispatcher counts (`ATTESTED_REFUSAL_SKIPS`). */
export const FIDES_PREPARE_SKIP: Readonly<Record<FidesPrepareRefusal, string>> = {
  fides_route_unknown: "route_anchors_unverified",
  fides_retired: "route_anchors_unverified",
  fides_quarantined: "attested_refuse_equivocated_quarantined",
  fides_unpinned: "attested_refuse_unverified",
};

/** The attested outcome of a refusal at the answer (the log line keeps the fides reason). */
export const FIDES_ANSWER_OUTCOME = {
  fides_quarantined: "refuse_equivocated_quarantined",
  fides_key_unknown: "refuse_pin_mismatch",
  fides_late_send: "refuse_unverified",
  fides_revoked: "refuse_unverified",
} as const satisfies Readonly<Record<FidesAnswerRefusal, string>>;

export interface FidesPinRow {
  readonly id: string;
  readonly host: string;
  readonly model: string;
  readonly nodes: readonly { readonly spki_sha256: string; readonly not_after: number }[];
}

interface Row {
  readonly endpointId: string;
  readonly host: string;
  /** Every model the route maps to, sorted; the first `FIDES_MAX_MODELS_PER_ENDPOINT` are verified (`verifiedModels`). */
  readonly models: readonly string[];
}

function verifiedModels(row: Row): readonly string[] {
  return row.models.slice(0, FIDES_MAX_MODELS_PER_ENDPOINT);
}

type Target = { readonly row: Row; readonly model: string; readonly anchor: FidesUpstreamAnchor; readonly pinId: string };

export class FidesUpstreamRegistry {
  readonly #deps: FidesUpstreamRegistryDeps;
  readonly #callMs: number;
  readonly #randomBytes: (length: number) => Uint8Array;
  readonly #random: () => number;
  readonly #epoch: number;

  #version = -1;
  #rows = new Map<string, Row>();
  #listed: readonly AttestedUpstreamAnchor[] = [];
  /** The copy `#listed` was read from, while its verification counts. */
  readonly #verifiedList = new VerifiedList();
  #anchors: readonly FidesUpstreamAnchor[] = [];
  #byHost = new Map<string, FidesUpstreamAnchor>();
  #anchorsLoaded = false;

  readonly #floors = new Map<string, number>();
  readonly #quarantined = new Set<string>();
  readonly #recheckAt = new Map<string, number>();
  readonly #machines = new Map<string, Map<string, FidesMachine>>();
  readonly #nextAt = new Map<string, number>();
  readonly #rims = new Map<string, { readonly xml: string; readonly untilMs: number }>();
  readonly #ocsp = new Map<string, { readonly der: Uint8Array; readonly untilMs: number }>();
  /** Delivered for an attempt that failed elsewhere: unverified, for the next attempt only. */
  readonly #pendingRims = new Map<string, { readonly xml: string; readonly untilMs: number }>();
  readonly #pendingOcsp = new Map<string, { readonly der: Uint8Array; readonly untilMs: number }>();
  /** The attempt each (route, model) last started; an abandoned one installs nothing. */
  readonly #attempts = new Map<string, number>();
  /** When each (route, model) last started a verification: `onUnpinned` brings the next no earlier than the retry time. */
  readonly #startedAt = new Map<string, number>();
  /** The search under way of each (route, model), or when its last one ended (`FIDES_SEARCH_DRAWS`). */
  readonly #searches = new Map<string, { readonly draws: number; readonly untilMs: number } | { readonly endedMs: number }>();
  /** When the evidence-put page was last said while puts fail; null once a put works. */
  #evidencePutPagedAt: number | null = null;
  #attemptSeq = 0;
  /** The attempt each host and each endpoint last started: the next verification goes to the oldest. */
  readonly #hostTried = new Map<string, number>();
  readonly #endpointTried = new Map<string, number>();
  /** A host whose gateway did not answer for its allowlist, until when its endpoints wait. */
  readonly #hostWaitUntil = new Map<string, number>();
  /** The endpoints whose models were last logged as capped, with the count logged. */
  #capLogged = new Map<string, number>();

  #busy: Promise<void> | null = null;
  #push = 0;
  #changes = 0;
  #pushedChanges = 0;

  constructor(deps: FidesUpstreamRegistryDeps) {
    this.#deps = deps;
    this.#callMs = deps.callMs ?? LANE_BACKGROUND_CALL_MS;
    this.#randomBytes = deps.randomBytes ?? ((n) => crypto.getRandomValues(new Uint8Array(n)));
    this.#random = deps.random ?? Math.random;
    this.#epoch = Math.max(1, Math.trunc(deps.clock()));
  }

  /** The snapshot's endpoint routes with their models; only those on a fides anchor's host are kept as rows. */
  sync(version: number, routes: readonly FidesEndpointSyncRow[]): void {
    if (version <= this.#version) return;
    this.#version = version;
    const next = new Map<string, Row>();
    for (const route of routes) {
      const target = endpointRouteTarget(route.baseUrl, ENTRY_ROUTE_DENY_SUFFIXES);
      if (target === null || next.has(route.endpointId)) continue;
      next.set(route.endpointId, { endpointId: route.endpointId, host: target.host, models: [...new Set(route.models)].sort() });
    }
    // A pin follows its row: a moved host drops all of an endpoint's pins, a model no longer verified its own.
    for (const [endpointId, was] of this.#rows) {
      const now = next.get(endpointId);
      for (const model of verifiedModels(was)) {
        if (now === undefined || now.host !== was.host || !verifiedModels(now).includes(model)) this.#dropPin(fidesPinId(endpointId, model));
      }
    }
    this.#rows = next;
    const hosts = new Set([...next.values()].map((r) => r.host));
    for (const endpointId of this.#endpointTried.keys()) if (!next.has(endpointId)) this.#endpointTried.delete(endpointId);
    for (const host of this.#hostTried.keys()) if (!hosts.has(host)) this.#hostTried.delete(host);
    for (const host of this.#hostWaitUntil.keys()) if (!hosts.has(host)) this.#hostWaitUntil.delete(host);
    this.#logCaps();
  }

  /** Logs an endpoint on an anchor's host whose models are capped, once per change of its count. */
  #logCaps(): void {
    const capped = new Map<string, number>();
    for (const row of this.#rows.values()) {
      if (!this.#byHost.has(row.host) || row.models.length <= FIDES_MAX_MODELS_PER_ENDPOINT) continue;
      capped.set(row.endpointId, row.models.length);
      if (this.#capLogged.get(row.endpointId) !== row.models.length) {
        this.#deps.log({ level: "warn", event: "fides_endpoint_models_capped", endpoint_id: row.endpointId, models: row.models.length, verified: FIDES_MAX_MODELS_PER_ENDPOINT });
      }
    }
    this.#capLogged = capped;
  }

  #dropPin(pinId: string): void {
    this.#attempts.delete(pinId);
    this.#startedAt.delete(pinId);
    this.#searches.delete(pinId);
    if ((this.#machines.get(pinId)?.size ?? 0) > 0) this.#changes += 1;
    this.#machines.delete(pinId);
  }

  anchorsLoaded(): boolean {
    return this.#anchorsLoaded;
  }

  /** The verified machines pinned for (endpoint, model) now. */
  pinned(endpointId: string, model: string): readonly FidesMachine[] {
    const nowSec = Math.floor(this.#deps.clock() / 1000);
    return [...(this.#machines.get(fidesPinId(endpointId, model))?.values() ?? [])].filter((m) => m.notAfterSec > nowSec);
  }

  /** Count-only summary for `/healthz`. */
  summary(): { readonly anchors: number; readonly targets: number; readonly machines: number; readonly quarantined: number } {
    const nowSec = Math.floor(this.#deps.clock() / 1000);
    let machines = 0;
    for (const set of this.#machines.values()) for (const m of set.values()) if (m.notAfterSec > nowSec) machines += 1;
    return { anchors: this.#anchors.length, targets: this.#targets().length, machines, quarantined: this.#quarantined.size };
  }

  /** Loads the `fides-cvm/v1` anchors of the verified default release list. Never throws. */
  async syncAnchors(): Promise<void> {
    try {
      const list = await this.#deps.verifier.list();
      if (list === null) {
        this.#applyAnchors(this.#listed);
        return;
      }
      const nowSec = Math.floor(this.#deps.clock() / 1000);
      if (this.#verifiedList.holds(list, nowSec)) {
        // The same copy, verified and still counting: applied again, so an anchor's retirement takes effect in time.
        this.#applyAnchors(this.#listed);
        return;
      }
      const read = await readReleaseListText(list.text, {
        publicKey: list.publicKey,
        now: nowSec,
        ...(list.freshness === undefined ? {} : { freshness: list.freshness }),
        requireSignature: true,
      });
      if (!read.ok) {
        this.#deps.log({ level: "warn", event: "fides_anchors_invalid", code: read.code });
        this.#applyAnchors(this.#listed);
        return;
      }
      this.#verifiedList.keep(list, nowSec, read.currentUntil);
      this.#applyAnchors(read.list.attestedUpstreams);
      this.#anchorsLoaded = true;
    } catch {
      this.#deps.log({ level: "warn", event: "fides_anchors_unavailable" });
      // What is held is applied again, so an anchor's retirement takes effect while the list cannot be read.
      this.#applyAnchors(this.#listed);
    }
  }

  /**
   * One step: anchors, then the (route, model)s that are due, verified one at a time within `FIDES_MAINTAIN_BUDGET_MS`
   * and taking turns between endpoints, each under `FIDES_VERIFY_DEADLINE_MS`; then the pin table when it changed or a pin
   * ran out. Never throws; a call while one runs waits for it.
   */
  async maintain(options?: { readonly skipAnchorSync?: boolean }): Promise<void> {
    if (this.#busy !== null) return this.#busy;
    const work = (async () => {
      if (options?.skipAnchorSync !== true) await this.syncAnchors();
      const startedMs = this.#deps.clock();
      if (this.#expire(startedMs)) this.#changes += 1;
      const tried = new Set<string>();
      for (;;) {
        const nowMs = this.#deps.clock();
        if (nowMs - startedMs >= FIDES_MAINTAIN_BUDGET_MS) break;
        const target = this.#nextDue(nowMs, tried);
        if (target === undefined) break;
        tried.add(target.pinId);
        await this.#verifyWithDeadline(target);
      }
      if (this.#pushedChanges < this.#changes) await this.#pushPins();
    })();
    this.#busy = work;
    try {
      await work;
    } finally {
      this.#busy = null;
    }
  }

  /**
   * The next (route, model) to verify: of the hosts with one due and not waiting, the one whose last attempt is oldest;
   * in it, the endpoint whose last attempt is oldest; in that, the target due longest. Never tried comes first; names
   * break ties. `tried` holds what this step already tried.
   */
  #nextDue(nowMs: number, tried: ReadonlySet<string>): Target | undefined {
    let best: Target | undefined;
    let bestKey: readonly [number, string, number, string, number] | undefined;
    for (const t of this.#targets()) {
      if (tried.has(t.pinId) || nowMs < (this.#nextAt.get(t.pinId) ?? 0) || nowMs < (this.#hostWaitUntil.get(t.row.host) ?? 0)) continue;
      const key = [this.#hostTried.get(t.row.host) ?? 0, t.row.host, this.#endpointTried.get(t.row.endpointId) ?? 0, t.row.endpointId, this.#nextAt.get(t.pinId) ?? 0] as const;
      if (bestKey === undefined || compareKeys(key, bestKey) < 0) [best, bestKey] = [t, key];
    }
    return best;
  }

  /** One verification under its deadline; an abandoned one installs nothing when it ends. */
  async #verifyWithDeadline(target: Target): Promise<void> {
    this.#attemptSeq += 1;
    const attempt = this.#attemptSeq;
    this.#attempts.set(target.pinId, attempt);
    this.#startedAt.set(target.pinId, this.#deps.clock());
    this.#hostTried.set(target.row.host, attempt);
    this.#endpointTried.set(target.row.endpointId, attempt);
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<"deadline">((resolve) => {
      timer = setTimeout(() => resolve("deadline"), this.#deps.verifyDeadlineMs ?? FIDES_VERIFY_DEADLINE_MS);
    });
    try {
      const done = await Promise.race([
        this.#verifyOne(target, attempt).then(() => "done" as const, (error: unknown) => {
          this.#fail(target, "verify_error", { error: error instanceof Error ? error.name : "error" });
          return "done" as const;
        }),
        deadline,
      ]);
      if (done === "deadline") {
        // The attempt is no longer current: it stops at its next step (#current) and installs nothing.
        this.#attempts.delete(target.pinId);
        this.#fail(target, "verify_deadline");
      }
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  #applyAnchors(listed: readonly AttestedUpstreamAnchor[]): void {
    const nowSec = BigInt(Math.floor(this.#deps.clock() / 1000));
    const owners = new Map<string, number>();
    for (const anchor of listed) for (const host of new Set(anchor.trusted_hosts.map((h) => h.trim().toLowerCase()))) owners.set(host, (owners.get(host) ?? 0) + 1);
    const anchors = listed.filter((a): a is FidesUpstreamAnchor => a.protocol === FIDES_CVM_PROTOCOL);
    const byHost = new Map<string, FidesUpstreamAnchor>();
    for (const anchor of anchors) {
      if (anchor.retire_after !== undefined && anchor.retire_after !== null && nowSec >= anchor.retire_after) continue;
      for (const raw of anchor.trusted_hosts) {
        const host = raw.trim().toLowerCase();
        // A host two anchors name, of either protocol, is nobody's (as the c8s index decides).
        if (host !== "" && owners.get(host) === 1) byHost.set(host, anchor);
      }
    }
    // A machine verified under an anchor that is gone, retired or changed is no longer pinned.
    for (const [pinId, set] of this.#machines) {
      const target = this.#targets(byHost).find((t) => t.pinId === pinId);
      if (target === undefined || !sameAnchor(target.anchor, this.#byHost.get(target.row.host))) {
        if (set.size > 0) this.#changes += 1;
        this.#machines.delete(pinId);
      }
    }
    this.#listed = listed;
    this.#anchors = anchors;
    this.#byHost = byHost;
    this.#logCaps();
  }

  /** Whether the endpoint is on a fides anchor's host: its requests go only through the fides path. */
  isFidesRoute(endpointId: string): boolean {
    const row = this.#rows.get(endpointId);
    return row !== undefined && this.#byHost.has(row.host);
  }

  /**
   * The send's side of an attempt (ruled 2026-12-24T16:38Z): the route's machines pinned now. With none, nothing is
   * sent: the window is judged at the send.
   */
  prepareFides(endpointId: string, model: string): { readonly ok: true; readonly prepared: FidesPrepared } | { readonly ok: false; readonly reason: FidesPrepareRefusal } {
    const row = this.#rows.get(endpointId);
    const anchor = row === undefined ? undefined : this.#byHost.get(row.host);
    if (row === undefined || anchor === undefined) return { ok: false, reason: "fides_route_unknown" };
    // Retirement by the clock now, not only when the list is next applied: past it, no prompt goes to this upstream.
    const nowSec = BigInt(Math.floor(this.#deps.clock() / 1000));
    if (anchor.retire_after !== undefined && anchor.retire_after !== null && nowSec >= anchor.retire_after) return { ok: false, reason: "fides_retired" };
    if (this.#quarantined.has(anchor.id)) return { ok: false, reason: "fides_quarantined" };
    if (!verifiedModels(row).includes(model)) return { ok: false, reason: "fides_unpinned" };
    const pinned = this.pinned(endpointId, model);
    if (pinned.length === 0) return { ok: false, reason: "fides_unpinned" };
    return {
      ok: true,
      prepared: { pinId: fidesPinId(endpointId, model), endpointId, model, anchorId: anchor.id, machines: new Map(pinned.map((m) => [m.spkiSha256, m])) },
    };
  }

  /**
   * The answer's side (ruled 2026-12-24T16:38Z): only what can have changed since the send. The machine is the one whose
   * TLS key egress names on the answer, among those pinned at the prepare or verified since, and it counts only if its
   * own window held the send. Then the endpoint must not be quarantined, and the session must still pass the reader's
   * check against the list as held now (`verifyAttestedUpstreamSession`, at `sent_at`): an anchor removed, a raised
   * floor, a removed owner key or build refuse it; an ordinary end of the window or retirement after the send do not.
   */
  async checkAnswer(input: {
    readonly prepared: FidesPrepared;
    readonly spkiSha256: string | null;
    readonly sentAtMs: number;
    readonly required: boolean;
  }): Promise<{ readonly ok: true; readonly machine: FidesMachine } | { readonly ok: false; readonly reason: FidesAnswerRefusal; readonly code?: string }> {
    const { prepared, sentAtMs } = input;
    if (this.#quarantined.has(prepared.anchorId)) return { ok: false, reason: "fides_quarantined" };
    const spki = input.spkiSha256?.trim().toLowerCase() ?? "";
    const candidates = [prepared.machines.get(spki), this.#machines.get(prepared.pinId)?.get(spki)].filter((m): m is FidesMachine => m !== undefined);
    // A key verified only after the send was not pinned at it: as unknown as a key never verified.
    const begun = candidates.filter((m) => m.validFromMs <= sentAtMs);
    if (begun.length === 0) return { ok: false, reason: "fides_key_unknown" };
    const machine = begun.find((m) => sentAtMs < m.notAfterSec * 1000);
    if (machine === undefined) return { ok: false, reason: "fides_late_send" };
    const read = await verifyAttestedUpstreamSession({
      event: { sessionId: machine.sessionId, modelId: prepared.model, required: input.required, sentAt: BigInt(Math.floor(sentAtMs / 1000)) },
      servedAt: BigInt(Math.max(Math.floor(sentAtMs / 1000), Math.floor(this.#deps.clock() / 1000))),
      canonicalText: machine.sessionText,
      attestedUpstreams: this.#listed,
    });
    if (!read.ok) return { ok: false, reason: "fides_revoked", code: read.code };
    return { ok: true, machine };
  }

  /**
   * Egress answered that the attempt's machine or route is not pinned (`attested_unpinned`): its table and this registry
   * disagree. The pins are pushed again at the next step, and a search for the machine starts there, unless one is under
   * way or ended less than `FIDES_SEARCH_MS` ago. Then the (route, model) verifies again soon, but no earlier than
   * `FIDES_RETRY_MS` after its last start: a machine that keeps being picked and never verifies costs one verification per
   * retry time, not a search per request.
   */
  onUnpinned(pinId: string): void {
    this.#changes += 1;
    const nowMs = this.#deps.clock();
    const search = this.#searches.get(pinId);
    if (search !== undefined && "draws" in search) return;
    if (search !== undefined && nowMs - search.endedMs >= FIDES_SEARCH_MS) {
      this.#searches.set(pinId, { draws: 0, untilMs: nowMs + FIDES_SEARCH_MS });
      this.#nextAt.set(pinId, nowMs);
      return;
    }
    const floor = (this.#startedAt.get(pinId) ?? 0) + FIDES_RETRY_MS;
    this.#nextAt.set(pinId, Math.min(this.#nextAt.get(pinId) ?? floor, floor));
  }

  #targets(byHost: ReadonlyMap<string, FidesUpstreamAnchor> = this.#byHost): Target[] {
    const out: Target[] = [];
    for (const row of this.#rows.values()) {
      const anchor = byHost.get(row.host);
      if (anchor === undefined) continue;
      for (const model of verifiedModels(row)) out.push({ row, model, anchor, pinId: fidesPinId(row.endpointId, model) });
    }
    return out;
  }

  /** Drops machines past their pin and collateral past its time; whether a pin changed. */
  #expire(nowMs: number): boolean {
    const nowSec = Math.floor(nowMs / 1000);
    let changed = false;
    for (const set of this.#machines.values()) {
      for (const [spki, m] of set) {
        if (m.notAfterSec <= nowSec) {
          set.delete(spki);
          changed = true;
        }
      }
    }
    for (const [k, v] of this.#ocsp) if (v.untilMs <= nowMs) this.#ocsp.delete(k);
    for (const [k, v] of this.#rims) if (v.untilMs <= nowMs) this.#rims.delete(k);
    for (const [k, v] of this.#pendingOcsp) if (v.untilMs <= nowMs) this.#pendingOcsp.delete(k);
    for (const [k, v] of this.#pendingRims) if (v.untilMs <= nowMs) this.#pendingRims.delete(k);
    return changed;
  }

  /** After a verification that pinned: whether the search goes on, its next draw then due. */
  #drawAgain(pinId: string, found: boolean, machines: number, endpointId: string): boolean {
    const nowMs = this.#deps.clock();
    const search = this.#searches.get(pinId);
    if (found) this.#searches.set(pinId, { draws: 0, untilMs: nowMs + FIDES_SEARCH_MS });
    else if (search === undefined || !("draws" in search)) return false;
    else if (search.draws + 1 >= FIDES_SEARCH_DRAWS || nowMs >= search.untilMs) {
      this.#searches.set(pinId, { endedMs: nowMs });
      // What tells an operator that an entry has met the machines there are (the reading after a roll).
      this.#deps.log({ level: "info", event: "fides_search_ended", endpoint_id: endpointId, machines, draws: search.draws + 1 });
      return false;
    } else this.#searches.set(pinId, { draws: search.draws + 1, untilMs: search.untilMs });
    this.#nextAt.set(pinId, (this.#startedAt.get(pinId) ?? nowMs) + FIDES_SEARCH_GAP_MS);
    return true;
  }

  #schedule(target: Target, afterMs: number): void {
    this.#nextAt.set(target.pinId, this.#deps.clock() + afterMs + Math.floor((this.#random() - 0.5) * FIDES_REFRESH_SPREAD_MS));
  }

  #fail(target: Target, code: string, extra?: Record<string, unknown>): void {
    this.#schedule(target, FIDES_RETRY_MS);
    this.#deps.log({ level: "warn", event: "fides_upstream_verify_failed", endpoint_id: target.row.endpointId, code, ...(extra ?? {}) });
  }

  /** Whether `attempt` is still the current one of its (route, model): one past its deadline or whose row changed is not. */
  #current(target: Target, attempt: number): boolean {
    return this.#attempts.get(target.pinId) === attempt;
  }

  /**
   * One verification. After each wait it goes on only while it is the current attempt (#current): one abandoned at its
   * deadline stops there, without a log line, a schedule, a floor, a quarantine, a session or a pin.
   */
  async #verifyOne(target: Target, attempt: number): Promise<void> {
    const { row, model, anchor } = target;
    const floorKey = fidesFloorKey(anchor.id);

    if (this.#quarantined.has(anchor.id)) {
      if (this.#deps.clock() < (this.#recheckAt.get(anchor.id) ?? 0)) return this.#schedule(target, FIDES_RETRY_MS);
      let read: AttestedFloorReadAnswer;
      try {
        read = await this.#deps.bridge.floorRead(floorKey, this.#callMs);
      } catch {
        if (!this.#current(target, attempt)) return;
        this.#recheckAt.set(anchor.id, this.#deps.clock() + QUARANTINE_RECHECK_MS);
        return this.#schedule(target, FIDES_RETRY_MS);
      }
      if (!this.#current(target, attempt)) return;
      if (read.quarantined) {
        this.#recheckAt.set(anchor.id, this.#deps.clock() + QUARANTINE_RECHECK_MS);
        return this.#schedule(target, FIDES_RETRY_MS);
      }
      this.#quarantined.delete(anchor.id);
      this.#recheckAt.delete(anchor.id);
    }

    const credential = await this.#deps.credential(row.endpointId);
    if (!this.#current(target, attempt)) return;
    if (credential === null) return this.#fail(target, "credential_unavailable");
    const auth = { authorization: `Bearer ${credential}` };

    // 1. The allowlist moves the floor before any pin.
    const allowlistBytes = await this.#read(`${ATTESTED_ORIGIN}/fides/attest/${row.host}/allowlist`, { headers: auth }, FIDES_LIMITS.MAX_ALLOWLIST_BYTES);
    if (!this.#current(target, attempt)) return;
    if (!allowlistBytes.ok) {
      // No answer or a gateway error is the host's, not this endpoint's: its other endpoints wait too. A refusal (4xx) is
      // this endpoint's own (its key).
      if (allowlistBytes.status === null || allowlistBytes.status >= 500) this.#hostWaitUntil.set(row.host, this.#deps.clock() + FIDES_RETRY_MS);
      return this.#fail(target, "allowlist_unavailable", { status: allowlistBytes.status });
    }
    this.#hostWaitUntil.delete(row.host);
    let allowlistText: string;
    try {
      allowlistText = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(allowlistBytes.bytes);
    } catch {
      return this.#fail(target, "allowlist_not_utf8");
    }
    let floor: AttestedFloorAdvanceAnswer;
    try {
      floor = await this.#deps.bridge.allowlistAdvance({ genesis: floorKey, endpointId: row.endpointId, allowlist: allowlistText }, this.#callMs);
    } catch (error) {
      if (!this.#current(target, attempt)) return;
      return this.#fail(target, "allowlist_advance_failed", { error: error instanceof Error ? error.name : "error" });
    }
    if (!this.#current(target, attempt)) return;
    if (floor.quarantined || floor.outcome === "equivocated" || floor.outcome === "quarantined") {
      this.#quarantined.add(anchor.id);
      this.#recheckAt.set(anchor.id, this.#deps.clock() + QUARANTINE_RECHECK_MS);
      for (const t of this.#targets()) {
        if (t.anchor.id === anchor.id && (this.#machines.get(t.pinId)?.size ?? 0) > 0) {
          this.#machines.delete(t.pinId);
          this.#changes += 1;
        }
      }
      this.#deps.log({ level: "error", event: "fides_upstream_quarantined", endpoint_id: row.endpointId, reason: floor.quarantineReason ?? floor.outcome });
      return this.#schedule(target, FIDES_RETRY_MS);
    }
    // The floor only moves up: an older answer never lowers it.
    this.#floors.set(anchor.id, Math.max(this.#floors.get(anchor.id) ?? 0, floor.floor.highSeq));
    if (floor.outcome === "behind") {
      // Another replica saw a newer allowlist than the gateway served here: verify again, later, against that floor.
      return this.#fail(target, "allowlist_behind_floor");
    }

    // 2. A machine's evidence over a fresh challenge.
    const nonce = bytesToLowerHex(this.#randomBytes(32));
    const nonceSentAtMs = this.#deps.clock();
    const evidence = await this.#read(
      `${ATTESTED_ORIGIN}/fides/attest/${row.host}/evidence?nonce=${nonce}`,
      { headers: { ...auth, [FIDES_MODEL_HEADER]: model } },
      FIDES_LIMITS.MAX_EVIDENCE_BYTES,
    );
    if (!this.#current(target, attempt)) return;
    if (!evidence.ok) return this.#fail(target, "evidence_unavailable", { status: evidence.status });
    const spki = (evidence.headers.get(FIDES_SPKI_HEADER) ?? "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(spki)) return this.#fail(target, "evidence_spki_missing");

    // 3. NVIDIA's collateral: every item, or no verification.
    let plan: ReturnType<typeof fidesCollateralPlan>;
    try {
      plan = fidesCollateralPlan(evidence.bytes);
    } catch {
      return this.#fail(target, "evidence_unreadable");
    }
    const gpu = await this.#gpuCollateral(plan.rimIds, plan.ocsp);
    if (!this.#current(target, attempt)) return;
    if (gpu === null) return this.#fail(target, "gpu_collateral_missing");

    // 4. The machine, against the anchor at the floor's version and every build it expects: the entry's own check, which
    // the evidence check below never replaces (that one holds only the served unit's build).
    let tdxCollateral: Collateral | null = null;
    const qv = this.#deps.verifier.quoteVerifier((collateral) => {
      tdxCollateral = collateral;
    });
    const nowMs = this.#deps.clock();
    const verified = await verifyFidesNode(
      { allowlist: allowlistBytes.bytes, evidence: evidence.bytes },
      fidesTrustAnchors(anchor, this.#floors.get(anchor.id) ?? 0),
      { observedSpkiSha256: spki, expectedNonce: nonce, nonceSentAtMs, quoteVerifier: qv.verifier, gpuCollateral: gpu, nowMs },
    );
    if (!this.#current(target, attempt)) return;
    if (!verified.ok) {
      // Collateral a refusal speaks against is not used again: a manifest whose signer was revoked, an answer that is no
      // longer good. A machine refused for its own fault (its measurements, its GPU's mode or report) leaves it kept.
      if (verified.gpuCode !== undefined && forgetsCollateral(verified.gpuCode)) this.#forgetCollateral(gpu);
      return this.#fail(target, verified.code, {
        ...(verified.gpuCode === undefined ? {} : { gpu_code: verified.gpuCode }),
        ...(qv.unavailable() ? { reason: "collateral_unavailable" } : {}),
      });
    }
    const facts = verified.facts;
    // The route's model must be one the machine's measured configuration serves, by its model or an API name: never a
    // machine's only unit taken for another model.
    const unit = fidesUnitFor(facts.units, model);
    if (unit === undefined) return this.#fail(target, "model_not_served");
    this.#keepCollateral(gpu, nowMs);

    // 5. The session document, then the pin, ending together.
    const notAfterSec = Math.floor(facts.validUntilMs / 1000);
    if (notAfterSec <= Math.floor(this.#deps.clock() / 1000)) return this.#fail(target, "verification_already_ended");
    const doc: FidesSessionDocument = {
      version: FIDES_SESSION_VERSION,
      anchor_id: anchor.id,
      model_id: model,
      allowlist_version: facts.allowlistVersion,
      allowlist_sha256: facts.allowlistSha256,
      allowlist_signer_fingerprint: facts.allowlistSignerFingerprint,
      serving_spki_sha256: spki,
      evidence_sha256: facts.evidenceSha256,
      config_sha256: facts.configSha256,
      mrtd: facts.measurements.mrtd,
      rtmr0: facts.measurements.rtmr0,
      rtmr1: facts.measurements.rtmr1,
      rtmr2: facts.measurements.rtmr2,
      rtmr3: facts.measurements.rtmr3,
      tcb_status: "UpToDate",
      model: unit.model,
      revision: unit.revision,
      manifest_sha256: unit.weightsManifestSha256,
      gpu_count: facts.gpus.length,
      verifier_version: facts.verifierVersion,
      not_before_ms: Math.floor(facts.verifiedAtMs),
      not_after_ms: notAfterSec * 1000,
    };
    let sessionId: string;
    let sessionText: string;
    try {
      sessionText = serializeFidesSession(doc);
      sessionId = await computeAttestedSessionId(sessionText);
    } catch {
      return this.#fail(target, "session_unwritable");
    }

    // 6. What the receipt's owner will check the machine with: the exact pieces it was checked with, checked here again
    // by the customer's own function at the document's one time, and kept before the session is written. Nothing is
    // pinned whose evidence does not replay or could not be kept (fail closed).
    const kept = keptEvidence({
      sessionId,
      nonce,
      nonceSentAtMs,
      allowlist: allowlistBytes.bytes,
      evidence: evidence.bytes,
      gpu,
      tdxCollateral,
    });
    if (!kept.ok) return this.#fail(target, kept.reason);
    const replay = await verifyFidesSessionEvidence({
      sessionId,
      document: doc,
      record: kept.record,
      pieces: kept.pieces,
      anchor,
      quoteVerifierFor: this.#deps.keptQuoteVerifierFor,
    });
    if (!this.#current(target, attempt)) return;
    if (!replay.ok) return this.#fail(target, "evidence_does_not_replay", { evidence_code: replay.code, ...(replay.replayCode === undefined ? {} : { replay_code: replay.replayCode }) });
    // The put is built here first: one this entry refuses to build is its own refusal, never the bridge's failure, and
    // pages nothing. A bridge that then answers wrongly is the bridge's, and pages.
    const put = { sessionId, record: kept.recordText, pieces: kept.pieces };
    try {
      evidencePutRequestDtoOf(put);
    } catch {
      return this.#fail(target, "evidence_unputtable");
    }
    try {
      await this.#deps.bridge.evidencePut(put, this.#callMs);
      this.#evidencePutPagedAt = null;
    } catch (error) {
      const code = bridgeErrorCode(error);
      const nowMs = this.#deps.clock();
      if (evidencePageDue(this.#evidencePutPagedAt, nowMs)) {
        // No machine pins until the bridge keeps evidence again: said now, and again every FIDES_EVIDENCE_PUT_RESAY_MS.
        this.#evidencePutPagedAt = nowMs;
        this.#deps.log({ level: "alert", event: "fides_evidence_put_failed", alert_key: FIDES_EVIDENCE_PUT_ALERT_KEY, endpoint_id: row.endpointId, error: code });
      }
      if (!this.#current(target, attempt)) return;
      return this.#fail(target, "evidence_put_failed", { error: code });
    }
    if (!this.#current(target, attempt)) return;
    try {
      const put = await this.#deps.bridge.sessionsPut(sessionId, sessionText, this.#callMs);
      if (put.sessionId !== sessionId) return this.#fail(target, "session_put_mismatch");
    } catch (error) {
      if (!this.#current(target, attempt)) return;
      return this.#fail(target, "session_put_failed", { error: error instanceof Error ? error.name : "error" });
    }

    // Post-await guard: this attempt is still the current one, the anchor is still this host's and not quarantined, and
    // the row still names this host and model.
    const current = this.#rows.get(row.endpointId);
    if (
      !this.#current(target, attempt) ||
      this.#quarantined.has(anchor.id) ||
      !sameAnchor(this.#byHost.get(row.host), anchor) ||
      current === undefined ||
      current.host !== row.host ||
      !verifiedModels(current).includes(model)
    ) {
      return;
    }
    let set = this.#machines.get(target.pinId);
    if (set === undefined) {
      set = new Map();
      this.#machines.set(target.pinId, set);
    }
    if (!set.has(spki) && set.size >= FIDES_MAX_NODES) return this.#fail(target, "too_many_machines");
    const found = !set.has(spki);
    set.set(spki, { spkiSha256: spki, facts, unit, sessionId, sessionText, validFromMs: Math.floor(facts.verifiedAtMs), notAfterSec });
    this.#changes += 1;
    if (!this.#drawAgain(target.pinId, found, set.size, row.endpointId)) this.#schedule(target, FIDES_REFRESH_INTERVAL_MS);
    this.#deps.log({ level: "info", event: "fides_upstream_verified", endpoint_id: row.endpointId, machines: set.size, gpus: facts.gpus.length });
  }

  /** NVIDIA's collateral for one machine: kept items, then the bridge for the rest, in two rounds. Null if any is missing. */
  async #gpuCollateral(rimIds: readonly string[], deviceOcsp: readonly OcspQuery[]): Promise<{ rims: Map<string, string>; ocsp: Map<string, Uint8Array> } | null> {
    const nowMs = this.#deps.clock();
    const rims = new Map<string, string>();
    const missingRims: string[] = [];
    for (const id of rimIds) {
      const kept = this.#rims.get(id) ?? this.#pendingRims.get(id);
      if (kept !== undefined && kept.untilMs > nowMs) rims.set(id, kept.xml);
      else missingRims.push(id);
    }
    for (let i = 0; i < missingRims.length; i += GPU_COLLATERAL_MAX_RIMS) {
      const got = await this.#askBridge({ rim_ids: missingRims.slice(i, i + GPU_COLLATERAL_MAX_RIMS), ocsp: [] });
      if (got === null) return null;
      for (const [id, xml] of got.rims) {
        rims.set(id, xml);
        keepBounded(this.#pendingRims, id, { xml, untilMs: nowMs + FIDES_PENDING_KEEP_MS }, RIM_KEEP_MAX);
      }
      if (got.missing.length > 0) return null;
    }
    const queries = [...deviceOcsp];
    for (const xml of rims.values()) {
      try {
        queries.push(...rimOcspPlan(xml));
      } catch {
        return null;
      }
    }
    const ocsp = new Map<string, Uint8Array>();
    const ask: OcspQuery[] = [];
    for (const q of new Map(queries.map((q) => [q.certSha256, q])).values()) {
      const kept = this.#ocsp.get(q.certSha256) ?? this.#pendingOcsp.get(q.certSha256);
      if (kept !== undefined && kept.untilMs > nowMs) ocsp.set(q.certSha256, kept.der);
      else ask.push(q);
    }
    for (let i = 0; i < ask.length; i += GPU_COLLATERAL_MAX_OCSP) {
      const part = ask.slice(i, i + GPU_COLLATERAL_MAX_OCSP);
      const got = await this.#askBridge({ rim_ids: [], ocsp: part.map((q) => ({ cert_sha256: q.certSha256, request: base64(q.request) })) });
      if (got === null) return null;
      for (const [cert, der] of got.ocsp) {
        ocsp.set(cert, der);
        keepBounded(this.#pendingOcsp, cert, { der, untilMs: nowMs + FIDES_PENDING_KEEP_MS }, OCSP_KEEP_MAX);
      }
      if (got.missing.length > 0) return null;
    }
    return { rims, ocsp };
  }

  async #askBridge(req: AttestGpuCollateralRequestDto): Promise<GpuCollateralItems | null> {
    try {
      // What is delivered is kept for the next attempt even when an item is missing; the caller then stops.
      return await this.#deps.bridge.gpuCollateral(req, this.#callMs);
    } catch {
      return null;
    }
  }

  /** Keeps what a successful verification used: manifests for RIM_KEEP_MS, OCSP answers within their age. */
  #keepCollateral(gpu: { readonly rims: ReadonlyMap<string, string>; readonly ocsp: ReadonlyMap<string, Uint8Array> }, nowMs: number): void {
    for (const [id, xml] of gpu.rims) {
      this.#pendingRims.delete(id);
      if (!this.#rims.has(id)) keepBounded(this.#rims, id, { xml, untilMs: nowMs + RIM_KEEP_MS }, RIM_KEEP_MAX);
    }
    for (const [cert, der] of gpu.ocsp) {
      this.#pendingOcsp.delete(cert);
      const times = ocspAnswerTimes(der);
      if (times === null) continue;
      const untilMs = Math.min(times.nextUpdateMs, times.thisUpdateMs + OCSP_KEEP_MS);
      if (untilMs > nowMs) keepBounded(this.#ocsp, cert, { der, untilMs }, OCSP_KEEP_MAX);
    }
  }

  /** Drops kept and pending collateral that took part in a GPU refusal. */
  #forgetCollateral(gpu: { readonly rims: ReadonlyMap<string, string>; readonly ocsp: ReadonlyMap<string, Uint8Array> }): void {
    for (const id of gpu.rims.keys()) {
      this.#rims.delete(id);
      this.#pendingRims.delete(id);
    }
    for (const cert of gpu.ocsp.keys()) {
      this.#ocsp.delete(cert);
      this.#pendingOcsp.delete(cert);
    }
  }

  async #read(url: string, init: { readonly headers: Record<string, string> }, maxBytes: number): Promise<{ ok: true; bytes: Uint8Array; headers: Headers } | { ok: false; status: number | null }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort("fides_attest_timeout"), this.#callMs);
    try {
      const answer = await this.#deps.egress(url, { method: "GET", headers: init.headers, signal: controller.signal });
      if (answer.status !== 200) {
        await answer.body?.cancel().catch(() => undefined);
        return { ok: false, status: answer.status };
      }
      const bytes = await readBounded(answer, maxBytes);
      return bytes === null ? { ok: false, status: answer.status } : { ok: true, bytes, headers: answer.headers };
    } catch {
      return { ok: false, status: null };
    } finally {
      clearTimeout(timer);
    }
  }

  /** The pin rows: each (route, model) with a machine still in its window. */
  pinRows(nowMs: number = this.#deps.clock()): FidesPinRow[] {
    const nowSec = Math.floor(nowMs / 1000);
    const rows: FidesPinRow[] = [];
    for (const t of this.#targets()) {
      if (this.#quarantined.has(t.anchor.id)) continue;
      const nodes = [...(this.#machines.get(t.pinId)?.values() ?? [])]
        .filter((m) => m.notAfterSec > nowSec)
        .map((m) => ({ spki_sha256: m.spkiSha256, not_after: m.notAfterSec }));
      if (nodes.length > 0) rows.push({ id: t.pinId, host: t.row.host, model: t.model, nodes });
    }
    if (rows.length > FIDES_MAX_ROWS) {
      this.#deps.log({ level: "warn", event: "fides_pin_rows_capped", rows: rows.length, pushed: FIDES_MAX_ROWS });
      return rows.slice(0, FIDES_MAX_ROWS);
    }
    return rows;
  }

  async #pushPins(): Promise<void> {
    this.#push += 1;
    const push = this.#push;
    const covers = this.#changes;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort("fides_pins_push_timeout"), this.#callMs);
    try {
      const answer = await this.#deps.egress(FIDES_PINS_CONTROL_URL, {
        method: "PUT",
        headers: { "content-type": "application/json", [ATTESTED_VERSION_HEADER]: String(this.#epoch), [ATTESTED_PUSH_HEADER]: String(push) },
        body: JSON.stringify(this.pinRows()),
        signal: controller.signal,
      });
      await answer.body?.cancel().catch(() => undefined);
      if (answer.status === 204) {
        this.#pushedChanges = Math.max(this.#pushedChanges, covers);
        return;
      }
      this.#deps.log({ level: "warn", event: "fides_pins_push_refused", status: answer.status });
    } catch {
      this.#deps.log({ level: "warn", event: "fides_pins_push_failed" });
    } finally {
      clearTimeout(timer);
    }
  }
}

function sameAnchor(a: FidesUpstreamAnchor | undefined, b: FidesUpstreamAnchor | undefined): boolean {
  if (a === undefined || b === undefined) return false;
  return JSON.stringify(anchorValue(a)) === JSON.stringify(anchorValue(b));
}

function anchorValue(a: FidesUpstreamAnchor): unknown {
  return [a.id, [...a.trusted_hosts].sort(), [...a.owner_keys].sort(), a.min_allowlist_version, a.expected_weights.map((w) => [w.model, w.revision, w.manifest_sha256]).sort(), a.retire_after === undefined || a.retire_after === null ? null : String(a.retire_after)];
}

/** Orders two keys member by member. */
function compareKeys(a: readonly (number | string)[], b: readonly (number | string)[]): number {
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return a[i]! < b[i]! ? -1 : 1;
  return 0;
}

/** Sets `key` in `map`, dropping the earliest-ending entries first when it holds `max`. */
export function keepBounded<V extends { readonly untilMs: number }>(map: Map<string, V>, key: string, value: V, max: number): void {
  map.delete(key);
  while (map.size >= max) {
    let oldest: string | undefined;
    let oldestUntil = Number.POSITIVE_INFINITY;
    for (const [k, v] of map) if (v.untilMs < oldestUntil) [oldest, oldestUntil] = [k, v.untilMs];
    if (oldest === undefined) break;
    map.delete(oldest);
  }
  map.set(key, value);
}

function base64(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

async function readBounded(response: Response, maxBytes: number): Promise<Uint8Array | null> {
  const stated = response.headers.get("content-length");
  if (stated !== null && /^[0-9]+$/.test(stated) && Number(stated) > maxBytes) {
    await response.body?.cancel().catch(() => undefined);
    return null;
  }
  const body = response.body;
  if (body === null) return new Uint8Array(0);
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const next = await reader.read();
    if (next.done) break;
    total += next.value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(next.value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.byteLength;
  }
  return out;
}

/**
 * The egress the registry is given (ruled for PR B, 22d979fa's condition): one that refuses every request but the
 * registry's three, judged on the parsed URL, so a path that names a send in any spelling (`..`, encoded) never leaves.
 * Only fides-forward.ts's `fidesSend` holds an egress that can send.
 */
export function fidesRegistryEgress(egress: (input: string, init: RequestInit) => Promise<Response>): (input: string, init: RequestInit) => Promise<Response> {
  return (input, init) => {
    const method = (init.method ?? "GET").toUpperCase();
    if (!fidesRegistryRequestAllowed(input, method)) return Promise.reject(new Error("fides_registry_path_refused"));
    return egress(input, init);
  };
}

/** Whether `input` is one of the registry's requests: GET allowlist or evidence of one host, or PUT the pin table. */
export function fidesRegistryRequestAllowed(input: string, method: string): boolean {
  if (input === FIDES_PINS_CONTROL_URL) return method === "PUT";
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    return false;
  }
  if (url.origin !== ATTESTED_ORIGIN || url.username !== "" || url.password !== "" || url.hash !== "" || method !== "GET") return false;
  const parts = url.pathname.split("/");
  const host = parts[3] ?? "";
  if (parts.length !== 5 || parts[0] !== "" || parts[1] !== "fides" || parts[2] !== "attest" || !/^[a-z0-9.-]{1,253}$/.test(host)) return false;
  if (parts[4] === "allowlist") return url.search === "";
  return parts[4] === "evidence" && /^\?nonce=[0-9a-f]{64}$/.test(url.search);
}

/**
 * The record and pieces an entry keeps of one verification (lane-verify's `fides-evidence-record/1`): the allowlist and
 * evidence as the gateway gave them, NVIDIA's manifests and OCSP answers the GPUs were checked with, and Intel's
 * collateral the quote was checked with, each by its digest. Refused when the quote verifier named no collateral, or
 * when the bundle a verifier would read is over its bound (it would keep what no verifier reads).
 */
export function keptEvidence(input: {
  readonly sessionId: string;
  readonly nonce: string;
  readonly nonceSentAtMs: number;
  readonly allowlist: Uint8Array;
  readonly evidence: Uint8Array;
  readonly gpu: { readonly rims: ReadonlyMap<string, string>; readonly ocsp: ReadonlyMap<string, Uint8Array> };
  readonly tdxCollateral: Collateral | null;
}):
  | { readonly ok: true; readonly record: FidesEvidenceRecord; readonly recordText: string; readonly pieces: ReadonlyMap<string, Uint8Array> }
  | { readonly ok: false; readonly reason: "evidence_collateral_unseen" | "evidence_too_large" } {
  // What the bridge's evidence.put takes (lane-wire fides-evidence.ts): refused here, it is not the bridge's failure.
  if (input.tdxCollateral === null) return { ok: false, reason: "evidence_collateral_unseen" };
  const pieces = new Map<string, Uint8Array>();
  const put = (bytes: Uint8Array): string => {
    const id = fidesEvidencePieceId(bytes);
    pieces.set(id, bytes);
    return id;
  };
  const byKey = <T>(m: ReadonlyMap<string, T>): [string, T][] => [...m].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const record: FidesEvidenceRecord = {
    version: FIDES_EVIDENCE_RECORD_VERSION,
    session_id: input.sessionId,
    nonce: input.nonce,
    nonce_sent_at_ms: input.nonceSentAtMs,
    allowlist: put(input.allowlist),
    evidence: put(input.evidence),
    rims: byKey(input.gpu.rims).map(([rim_id, xml]) => ({ rim_id, sha256: put(utf8Bytes(xml)) })),
    ocsp: byKey(input.gpu.ocsp).map(([cert_sha256, der]) => ({ cert_sha256, sha256: put(der) })),
    tdx_collateral: put(utf8Bytes(toJsonString(input.tdxCollateral as unknown as Json))),
  };
  if (utf8Bytes(serializeFidesEvidenceBundle(record, pieces)).byteLength > FIDES_EVIDENCE_LIMITS.MAX_BUNDLE_BYTES) return { ok: false, reason: "evidence_too_large" };
  const recordText = serializeFidesEvidenceRecord(record);
  if (utf8Bytes(recordText).byteLength > EVIDENCE_RECORD_MAX_BYTES || pieces.size > EVIDENCE_PUT_MAX_PIECES) return { ok: false, reason: "evidence_too_large" };
  for (const bytes of pieces.values()) if (bytes.byteLength > EVIDENCE_PIECE_MAX_BYTES) return { ok: false, reason: "evidence_too_large" };
  return { ok: true, record, recordText, pieces };
}

/** Whether a failed evidence put pages now: the first since puts last worked, then one every FIDES_EVIDENCE_PUT_RESAY_MS. */
export function evidencePageDue(pagedAtMs: number | null, nowMs: number): boolean {
  return pagedAtMs === null || nowMs - pagedAtMs >= FIDES_EVIDENCE_PUT_RESAY_MS;
}

/** A failed bridge call's code as a lower-case word (the bridge's own code first, then the client's), or `error`. */
export function bridgeErrorCode(error: unknown): string {
  const word = (value: unknown): value is string => typeof value === "string" && /^[a-z0-9_]{1,64}$/.test(value);
  const e = error as { readonly bridgeCode?: unknown; readonly code?: unknown } | null;
  if (e !== null && typeof e === "object") {
    if (word(e.bridgeCode)) return e.bridgeCode;
    if (word(e.code)) return e.code;
  }
  return "error";
}
