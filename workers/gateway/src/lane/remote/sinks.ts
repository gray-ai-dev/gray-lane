import { emitStructuredLog } from "@gray/config/wide-log";
import { asNumber, bridgeCall, laneEventsDtoOf, laneIndexMessageDtoOf, lanePointsDtoOf, laneServiceEventsDtoOf, RECORDS_TARGET, rowHealthExempt, withoutConnReused } from "@gray/lane-wire";
import { deliveredImagesOf, type RouteAttempt } from "@gray/request-index";
import type { RequestIndexMessage, Sinks } from "../../sinks.ts";
import { BridgeCallError, BridgeClient, type BridgeClientOptions } from "./client.ts";

/**
 * The lane's sinks (design v2 section D, M20/M13): the **real** `RequestIndexRow`, the **real**
 * `gray.request/1` wide event and the Analytics Engine point of one request, over the bridge, with
 * the lane-forbidden fields nulled before they leave the CVM.
 *
 * The row and the event are the gateway's own, not a reduced record: the bridge passes each to the
 * same Queue and Pipeline the main lane uses, so PostgreSQL, the stream schema and the console read
 * lane rows exactly as they read main-lane rows. What changes is only what is *not* in them, and
 * `@gray/lane-wire`'s `laneIndexMessageDtoOf` and `laneEventsDtoOf` do that nulling themselves, so a
 * caller cannot forget a field.
 *
 * Two members of `Sinks` are synchronously typed and cannot be awaited: `writePoint` returns
 * `void` and `serviceEvent` returns `void`. They buffer here, and `flushSinks` drains the buffers in
 * the gateway's `ctx.waitUntil` at request end (design v2 section C.10). A failed flush never fails
 * the request (the main lane's `emitRecord` rule: a lost row is found by the hourly reconciliation).
 *
 * `serviceEvent` is carried: today's one service event is `gray.usage_refusal/1`
 * (usage-refusal.ts), and `records.service_events` takes it to the bridge, which validates the
 * envelope against the closed allow-list and writes it exactly as the gateway's
 * `bindingSinks.serviceEvent` does (`console.log(JSON.stringify(event))`), so it lands in the same
 * Workers Logs. The CVM's own log is not that place: a lane log line carries no record (M13).
 */
export interface LaneSinksOptions extends BridgeClientOptions {
  /**
   * Where a downgrade is said (`RemoteSinks.sendIndex`): one warn line, `lane_index_downgraded` with the member taken out
   * as `reason`; the console by default.
   */
  readonly log?: (line: Record<string, unknown>) => void;
}

/** What a flush sent, for the request's own accounting; never a body. */
export interface LaneSinkFlush {
  readonly points: number;
  /** Service events written by the bridge as log lines. */
  readonly serviceEvents: number;
  /** The first failure's name, when one failed; never its message (a message may quote provider text). */
  readonly failed: string | null;
}

/** The row's routing record says how its checks that read the feed were made (`checks`): a bridge before a word refuses it. */
const statesChecks = (row: RequestIndexMessage["rows"][number]): boolean => row.routing !== undefined && row.routing !== null && Object.hasOwn(row.routing, "checks");

/** A routing record without `checks`: what a bridge before it knows (the member left out, not null). */
function withoutChecks<R extends object>(routing: R): R {
  const { checks: _checks, ...rest } = routing as Record<string, unknown>;
  return rest as R;
}

/** A route attempt without the images it delivered (r25): what a bridge before them knows. */
const withoutDeliveredImages = ({ deliveredImages: _images, ...a }: RouteAttempt): RouteAttempt => a;

/** A row whose document carries an attempt's delivered images: one that holds, the only kind `laneIndexRowDtoOf` sends. */
const countsImages = (row: RequestIndexMessage["rows"][number]): boolean => row.routeAttempts?.some((a) => deliveredImagesOf(a) !== undefined) === true;

/** A route attempt without recorded routing estimates (r29): what a bridge before them knows. */
const withoutRecordedEstimates = ({ estimatedTtftP50Ms: _ttft, estimatedOutputTps: _tps, ...a }: RouteAttempt): RouteAttempt => a;

/** A row whose document carries a recorded routing estimate on any route attempt. */
const hasRecordedEstimates = (row: RequestIndexMessage["rows"][number]): boolean =>
  row.routeAttempts?.some((a) => a.estimatedTtftP50Ms !== undefined || a.estimatedOutputTps !== undefined) === true;

/** A route attempt without `inSession` (r28): what a bridge of Z18 knows. */
const withoutInSession = ({ inSession: _inSession, ...a }: RouteAttempt): RouteAttempt => a;

/** A row whose document carries `inSession` on any route attempt. */
const hasInSession = (row: RequestIndexMessage["rows"][number]): boolean => row.routeAttempts?.some((a) => a.inSession !== undefined) === true;

/** A route attempt without `code` / `relayStatus` (closed-list attempt code + relay 4xx status): what a bridge before Z24 knows. */
const withoutAttemptCode = ({ code: _code, relayStatus: _relayStatus, declineStatus: _declineStatus, declinedBy: _declinedBy, ...a }: RouteAttempt): RouteAttempt => a;

/** A row whose document carries `code` or `relayStatus` on any route attempt. */
const hasAttemptCode = (row: RequestIndexMessage["rows"][number]): boolean =>
  row.routeAttempts?.some((a) => a.code !== undefined || a.relayStatus !== undefined) === true;

/** A route attempt without `freeDisconnectClass` (#1691 / Z26): what a bridge before Z26 knows. */
const withoutFreeDisconnectClass = ({ freeDisconnectClass: _cls, ...a }: RouteAttempt): RouteAttempt => a;

/** A row whose document carries `freeDisconnectClass` on any route attempt. */
const hasFreeDisconnectClass = (row: RequestIndexMessage["rows"][number]): boolean =>
  row.routeAttempts?.some((a) => a.freeDisconnectClass !== undefined) === true;

/** A route attempt without its decline's form (`declineStatus`, #2116 follow-up): what a bridge before it knows. */
const withoutDeclineStatus = ({ declineStatus: _declineStatus, ...a }: RouteAttempt): RouteAttempt => a;

/** A row whose document carries `declineStatus` on any route attempt. */
const hasDeclineStatus = (row: RequestIndexMessage["rows"][number]): boolean => row.routeAttempts?.some((a) => a.declineStatus !== undefined) === true;

/** A route attempt without its account-fault window count (`accountFaults`): what a bridge before it knows. */
const withoutAccountFaults = ({ accountFaults: _accountFaults, ...a }: RouteAttempt): RouteAttempt => a;

/** A row whose document carries `accountFaults` on any route attempt. */
const hasAccountFaults = (row: RequestIndexMessage["rows"][number]): boolean => row.routeAttempts?.some((a) => a.accountFaults !== undefined) === true;

/** A route attempt without who declined it (`declinedBy`): what a bridge before it knows. */
const withoutDeclinedBy = ({ declinedBy: _declinedBy, ...a }: RouteAttempt): RouteAttempt => a;

/** A row whose document carries `declinedBy` on any route attempt. */
const hasDeclinedBy = (row: RequestIndexMessage["rows"][number]): boolean => row.routeAttempts?.some((a) => a.declinedBy !== undefined) === true;

/** A route attempt without its closed-list usage note (`usageNote`): what a bridge before it knows. */
const withoutUsageNote = ({ usageNote: _usageNote, ...a }: RouteAttempt): RouteAttempt => a;

/** A row whose document carries `usageNote` on any route attempt. */
const hasUsageNote = (row: RequestIndexMessage["rows"][number]): boolean => row.routeAttempts?.some((a) => a.usageNote !== undefined) === true;

/** A route attempt without its closed-vocabulary usage refusal (`usageRefusal`): what a bridge before it knows. */
const withoutUsageRefusal = ({ usageRefusal: _usageRefusal, ...a }: RouteAttempt): RouteAttempt => a;

/** A row whose document carries `usageRefusal` on any route attempt. */
const hasUsageRefusal = (row: RequestIndexMessage["rows"][number]): boolean => row.routeAttempts?.some((a) => a.usageRefusal !== undefined) === true;

/** A route attempt without its follow-up outcome (`peerFollowUp`): what a bridge before it knows. */
const withoutPeerFollowUp = ({ peerFollowUp: _peerFollowUp, ...a }: RouteAttempt): RouteAttempt => a;

/** A row whose document carries `peerFollowUp` on any route attempt. */
const hasPeerFollowUp = (row: RequestIndexMessage["rows"][number]): boolean => row.routeAttempts?.some((a) => a.peerFollowUp !== undefined) === true;

/** A row whose stack trace carries `conn_reused` on an attempt: a bridge before 2026-12-13 refuses it. */
const hasConnReused = (row: RequestIndexMessage["rows"][number]): boolean =>
  row.stackTrace?.calls.some((c) => c.attempts.some((a) => a.conn_reused !== undefined)) === true;

/** A row whose routing record carries `pool_fallback` (design note item 8): a bridge before it refuses it. */
const hasPoolFallback = (row: RequestIndexMessage["rows"][number]): boolean =>
  row.routing !== undefined && row.routing !== null && Object.hasOwn(row.routing, "pool_fallback");

function withoutPoolFallback<R extends object>(routing: R): R {
  const { pool_fallback: _poolFallback, ...rest } = routing as Record<string, unknown>;
  return rest as R;
}

/** A row whose routing record carries `pool_refusal` (a pool's 503 and why): a bridge before it refuses it. */
const hasPoolRefusal = (row: RequestIndexMessage["rows"][number]): boolean =>
  row.routing !== undefined && row.routing !== null && Object.hasOwn(row.routing, "pool_refusal");

function withoutPoolRefusal<R extends object>(routing: R): R {
  const { pool_refusal: _poolRefusal, ...rest } = routing as Record<string, unknown>;
  return rest as R;
}

/** A row whose confidential routing record carries `skipped` (2026-12-13): a bridge before it refuses it. */
const hasSkipped = (row: RequestIndexMessage["rows"][number]): boolean => row.routing !== undefined && row.routing !== null && Object.hasOwn(row.routing, "skipped");

function withoutSkipped<R extends object>(routing: R): R {
  const { skipped: _skipped, ...rest } = routing as Record<string, unknown>;
  return rest as R;
}

/** A routing record without `dispatch_skip`: what a bridge before it knows (the member left out, not null). */
const hasDispatchSkip = (row: RequestIndexMessage["rows"][number]): boolean =>
  row.routing !== undefined && row.routing !== null && Object.hasOwn(row.routing, "dispatch_skip");

function withoutDispatchSkip<R extends object>(routing: R): R {
  const { dispatch_skip: _dispatchSkip, ...rest } = routing as Record<string, unknown>;
  return rest as R;
}

/** What `withoutRefused` took out of a message: the member it names in its log line. */
type Downgrade = "usage_refusal" | "peer_follow_up" | "declined_by" | "usage_note" | "account_faults" | "skipped" | "conn_reused" | "pool_refusal" | "decline_status" | "pool_fallback" | "dispatch_skip" | "free_disconnect_class" | "attempt_code" | "delivered_images" | "recorded_estimates" | "in_session" | "checks";

/**
 * `message` without what a bridge that answered 400 to it may have refused it for (`RemoteSinks.sendIndex`), and what
 * was taken, the newest member first: its route attempts' `declinedBy` (a bridge before a token count's decliner),
 * `accountFaults` (a bridge before the account-fault guard),
 * `skipped` on `routing` (a bridge before 2026-12-13's confidential skips), `conn_reused` on its stack trace's attempts
 * (a bridge before 2026-12-13),
 * `pool_refusal` on `routing` (a bridge before a pool's refusal reason),
 * its route attempts' `declineStatus` (a bridge before 2026-12-12 refuses it),
 * `pool_fallback` on `routing` (a bridge before the dark pool lane fallback),
 * `dispatch_skip` on `routing`, `freeDisconnectClass` (#1691 / Z26), its route
 * attempts' closed-list `code`, delivered images (r25), recorded routing estimates (r29), `inSession` (r28), then its
 * routing records' `checks`. Null when the failure is another, or no row carries a member of that kind: the failure
 * stands. Release Z18's bridge (main f95e9fa2f), the oldest any environment runs or rolls back to, refuses all seven:
 * it predates `dispatch_skip`, `freeDisconnectClass`, `code`, delivered images, recorded estimates, and `inSession`,
 * and of `checks` it knows `unapplied` and refuses `relaxed` (2026-11-26, docs/utility-routing.md "Constraints and the
 * price cap"). So an entry at a rolled-back bridge, or before its bridge is deployed, loses only those fields rather
 * than dropping rows. Every other member of a row (the route attempts with their measures and provider failure, the
 * routing record and its preset's source, the content reason `confidential`, the serving entry, a stack route's trace)
 * is one Z18's bridge takes, so a refusal of those is not taken for a missing member. Only a bridge's answer comes
 * here: a document the CVM's own check refused (`laneIndexRowDtoOf` projects nothing it would) was never sent.
 */
function withoutRefused(error: unknown, message: RequestIndexMessage): { readonly message: RequestIndexMessage; readonly downgrade: Downgrade } | null {
  if (!(error instanceof BridgeCallError) || error.status !== 400) return null;
  const rows = (map: (row: RequestIndexMessage["rows"][number]) => RequestIndexMessage["rows"][number]) => ({ ...message, rows: message.rows.map(map) });
  if (message.rows.some(hasUsageRefusal)) {
    return { message: rows((row) => (row.routeAttempts === undefined ? row : { ...row, routeAttempts: row.routeAttempts.map(withoutUsageRefusal) })), downgrade: "usage_refusal" };
  }
  if (message.rows.some(hasPeerFollowUp)) {
    return { message: rows((row) => (row.routeAttempts === undefined ? row : { ...row, routeAttempts: row.routeAttempts.map(withoutPeerFollowUp) })), downgrade: "peer_follow_up" };
  }
  if (message.rows.some(hasDeclinedBy)) {
    return { message: rows((row) => (row.routeAttempts === undefined ? row : { ...row, routeAttempts: row.routeAttempts.map(withoutDeclinedBy) })), downgrade: "declined_by" };
  }
  if (message.rows.some(hasUsageNote)) {
    return { message: rows((row) => (row.routeAttempts === undefined ? row : { ...row, routeAttempts: row.routeAttempts.map(withoutUsageNote) })), downgrade: "usage_note" };
  }
  if (message.rows.some(hasAccountFaults)) {
    return { message: rows((row) => (row.routeAttempts === undefined ? row : { ...row, routeAttempts: row.routeAttempts.map(withoutAccountFaults) })), downgrade: "account_faults" };
  }
  if (message.rows.some(hasSkipped)) {
    return { message: rows((row) => (hasSkipped(row) ? { ...row, routing: withoutSkipped(row.routing!) } : row)), downgrade: "skipped" };
  }
  if (message.rows.some(hasConnReused)) {
    return { message: rows((row) => (hasConnReused(row) ? { ...row, stackTrace: withoutConnReused(row.stackTrace!) } : row)), downgrade: "conn_reused" };
  }
  if (message.rows.some(hasPoolRefusal)) {
    return { message: rows((row) => (hasPoolRefusal(row) ? { ...row, routing: withoutPoolRefusal(row.routing!) } : row)), downgrade: "pool_refusal" };
  }
  if (message.rows.some(hasDeclineStatus)) {
    return { message: rows((row) => (row.routeAttempts === undefined ? row : { ...row, routeAttempts: row.routeAttempts.map(withoutDeclineStatus) })), downgrade: "decline_status" };
  }
  if (message.rows.some(hasPoolFallback)) {
    return { message: rows((row) => (hasPoolFallback(row) ? { ...row, routing: withoutPoolFallback(row.routing!) } : row)), downgrade: "pool_fallback" };
  }
  if (message.rows.some(hasDispatchSkip)) {
    return { message: rows((row) => (hasDispatchSkip(row) ? { ...row, routing: withoutDispatchSkip(row.routing!) } : row)), downgrade: "dispatch_skip" };
  }
  if (message.rows.some(hasFreeDisconnectClass)) {
    return { message: rows((row) => (row.routeAttempts === undefined ? row : { ...row, routeAttempts: row.routeAttempts.map(withoutFreeDisconnectClass) })), downgrade: "free_disconnect_class" };
  }
  if (message.rows.some(hasAttemptCode)) {
    return { message: rows((row) => (row.routeAttempts === undefined ? row : { ...row, routeAttempts: row.routeAttempts.map(withoutAttemptCode) })), downgrade: "attempt_code" };
  }
  if (message.rows.some(countsImages)) {
    return { message: rows((row) => (row.routeAttempts === undefined ? row : { ...row, routeAttempts: row.routeAttempts.map(withoutDeliveredImages) })), downgrade: "delivered_images" };
  }
  if (message.rows.some(hasRecordedEstimates)) {
    return { message: rows((row) => (row.routeAttempts === undefined ? row : { ...row, routeAttempts: row.routeAttempts.map(withoutRecordedEstimates) })), downgrade: "recorded_estimates" };
  }
  if (message.rows.some(hasInSession)) {
    return { message: rows((row) => (row.routeAttempts === undefined ? row : { ...row, routeAttempts: row.routeAttempts.map(withoutInSession) })), downgrade: "in_session" };
  }
  if (message.rows.some(statesChecks)) {
    return { message: rows((row) => (statesChecks(row) ? { ...row, routing: withoutChecks(row.routing!) } : row)), downgrade: "checks" };
  }
  return null;
}

interface InFlightSinkFlush {
  promise: Promise<LaneSinkFlush>;
  pointsRemaining: number;
  serviceEventsRemaining: number;
  settled: boolean;
  countedDropped: boolean;
}

export class RemoteSinks extends BridgeClient implements Sinks {
  readonly #points: AnalyticsEngineDataPoint[] = [];
  readonly #serviceEvents: Record<string, unknown>[] = [];
  #flushing: InFlightSinkFlush | null = null;
  readonly #log: (line: Record<string, unknown>) => void;
  #downgrades = 0;
  #droppedFlushes = 0;
  #droppedPoints = 0;
  #droppedServiceEvents = 0;

  constructor(options: LaneSinksOptions) {
    super(options);
    this.#log = options.log ?? ((line) => emitStructuredLog(line, { stream: "warn" }));
  }

  /** How many times these sinks sent index rows again without a member a bridge refused (`withoutRefused`). */
  get downgrades(): number {
    return this.#downgrades;
  }

  /** How many in-flight sink flushes were lost because workerd dropped the flushing request's IoContext. */
  get droppedFlushes(): number {
    return this.#droppedFlushes;
  }

  /** Total Analytics Engine points spliced out by dead-IoContext flushes before bridge acceptance. */
  get droppedPoints(): number {
    return this.#droppedPoints;
  }

  /** Total service events spliced out by dead-IoContext flushes before bridge acceptance. */
  get droppedServiceEvents(): number {
    return this.#droppedServiceEvents;
  }

  /**
   * The index row as it is: `laneIndexMessageDtoOf` nulls the forbidden columns (M20). A bridge that predates the images
   * an image attempt delivered (r25) or a word of the routing record's `checks` refuses the row as it refuses any
   * document that is not the op's: 400 `bad_request` (lane-bridge errors.ts). The rows go again without the newest such
   * member (`withoutRefused`): first without every attempt's count, every other member kept, so they count in no image
   * speed (docs/live-speed.md); then without `checks`, so they are indexed with the record as an entry before the word
   * wrote it. Each is tried once, since rows sent again carry nothing left of it to take out: a document refused for
   * another reason throws. Each downgrade is counted (`downgrades`) and said in one line naming the member, never a value.
   *
   * A ModelTrace fingerprint probe's row goes by `#sendWhole` instead.
   */
  async sendIndex(message: RequestIndexMessage): Promise<void> {
    if (message.rows.some(rowHealthExempt)) return this.#sendWhole(message);
    try {
      await this.#sendIndex(message);
    } catch (error) {
      const without = withoutRefused(error, message);
      if (without === null) throw error;
      this.#downgrades += 1;
      this.#log({ level: "warn", event: "lane_index_downgraded", reason: without.downgrade });
      await this.sendIndex(without.message);
    }
  }

  /**
   * A ModelTrace fingerprint probe's row (`rowHealthExempt`) loses nothing to a 400, whatever the bridge refused it for: an
   * older one that does not read the mark, or one of this version whose read of the body broke off. Without its mark
   * gray-jobs would count its attempts for their route, and without its attempts their detail would be gone for good,
   * since the first row of a request is the one that stays.
   *
   * So the same message goes again at once, as often as any other row like it goes again without a member: `ordinary` is
   * that row, kept to count by and never sent. How often follows from the members the row has (`withoutRefused`), not from
   * how the request ended. The repeats are on the connection this send holds, and each is a bridge call like any other,
   * with a call's whole time (LANE_BRIDGE_CALL_MS). So a send whose every call is slow may take longer than one call, and
   * longer than the request is counted after its answer (REQUEST_TAIL_MAX_MS, ../entry-role.ts `hold`), as an ordinary
   * row's may. A row refused each time fails as at any other refusal, and the request's record sends it again after a wait
   * while its window has room (../../sinks.ts `deliverIndex`).
   */
  async #sendWhole(message: RequestIndexMessage): Promise<void> {
    for (let ordinary = message; ; ) {
      try {
        return await this.#sendIndex(message);
      } catch (error) {
        const without = withoutRefused(error, ordinary);
        if (without === null) throw error;
        ordinary = without.message;
      }
    }
  }

  async #sendIndex(message: RequestIndexMessage): Promise<void> {
    const dto = laneIndexMessageDtoOf(message);
    const answer = await this.call("records.index", bridgeCall("records.index", RECORDS_TARGET), dto);
    const accepted = asNumber(answer.accepted, "accepted");
    if (accepted !== dto.rows.length) throw new Error(`the bridge accepted ${accepted} of ${dto.rows.length} index rows`);
  }

  /** The wide event with every lane-forbidden column removed (`laneEventsDtoOf`, M13). */
  async sendEvents(records: readonly Record<string, unknown>[]): Promise<void> {
    if (records.length === 0) return;
    const dto = laneEventsDtoOf(records);
    const answer = await this.call("records.events", bridgeCall("records.events", RECORDS_TARGET), dto);
    const accepted = asNumber(answer.accepted, "accepted");
    if (accepted !== dto.records.length) throw new Error(`the bridge accepted ${accepted} of ${dto.records.length} events`);
  }

  /** "void in `Sinks`: buffered, and sent by `flushSinks` in the request's `waitUntil`." */
  writePoint(point: AnalyticsEngineDataPoint): void {
    this.#points.push(point);
  }

  /** "void in `Sinks`: buffered, and sent by `flushSinks` in the request's `waitUntil`." */
  serviceEvent(event: Record<string, unknown>): void {
    this.#serviceEvents.push(event);
  }

  /** Service events buffered now (tests and the request's accounting). */
  get bufferedServiceEvents(): number {
    return this.#serviceEvents.length;
  }

  /**
   * Sends what is buffered and never throws (the main lane's `emitRecord` rule). Coalesces with a
   * flush in flight; a later flush sends what arrived meanwhile. If workerd drops the in-flight
   * flush's `IoContext`, any unsent points/service events it had already spliced out are counted
   * once in `droppedPoints`/`droppedServiceEvents`/`droppedFlushes` and logged (`lane_sinks_flush_dropped`).
   */
  async flush(): Promise<LaneSinkFlush> {
    const waited = new Set<InFlightSinkFlush>();
    while (this.#flushing !== null) {
      const inFlight = this.#flushing;
      if (waited.has(inFlight)) {
        if (this.#flushing === inFlight) this.#flushing = null;
        break;
      }
      waited.add(inFlight);
      try {
        await inFlight.promise;
      } catch {
        // `#sendPoints` never throws; a rejection means workerd dropped `inFlight`'s IoContext.
        if (!inFlight.settled && !inFlight.countedDropped) {
          inFlight.countedDropped = true;
          this.#droppedFlushes += 1;
          this.#droppedPoints += inFlight.pointsRemaining;
          this.#droppedServiceEvents += inFlight.serviceEventsRemaining;
          this.#log({
            level: "warn",
            event: "lane_sinks_flush_dropped",
            points: inFlight.pointsRemaining,
            service_events: inFlight.serviceEventsRemaining,
            total_dropped_points: this.#droppedPoints,
            total_dropped_service_events: this.#droppedServiceEvents,
          });
        }
        if (this.#flushing === inFlight) this.#flushing = null;
      }
      if (this.#flushing === inFlight) this.#flushing = null;
    }
    const points = this.#points.splice(0, this.#points.length);
    const events = this.#serviceEvents.splice(0, this.#serviceEvents.length);
    if (points.length === 0 && events.length === 0) return { points: 0, serviceEvents: 0, failed: null };
    const record: InFlightSinkFlush = {
      promise: undefined as unknown as Promise<LaneSinkFlush>,
      pointsRemaining: points.length,
      serviceEventsRemaining: events.length,
      settled: false,
      countedDropped: false,
    };
    const running = this.#sendPoints(points, events, record);
    record.promise = running;
    this.#flushing = record;
    try {
      return await running;
    } finally {
      if (this.#flushing === record) this.#flushing = null;
    }
  }

  /** Sends both buffers; a failure in one does not hide the other's count, and neither throws. */
  async #sendPoints(
    points: readonly AnalyticsEngineDataPoint[],
    events: readonly Record<string, unknown>[],
    record: InFlightSinkFlush,
  ): Promise<LaneSinkFlush> {
    const failures: string[] = [];
    let written = 0;
    if (points.length > 0) {
      try {
        const dto = lanePointsDtoOf(points);
        const answer = await this.call("records.points", bridgeCall("records.points", RECORDS_TARGET), dto);
        written = asNumber(answer.accepted, "accepted");
        record.pointsRemaining = Math.max(0, points.length - written);
        if (written !== dto.points.length) failures.push("records_points");
      } catch (error) {
        failures.push(error instanceof Error ? error.name : "error");
      }
    }
    if (events.length > 0) {
      try {
        // The projection drops every lane-forbidden member before the event leaves the CVM (M13).
        const dto = laneServiceEventsDtoOf(events);
        const answer = await this.call("records.service_events", bridgeCall("records.service_events", RECORDS_TARGET), dto);
        const accepted = asNumber(answer.accepted, "accepted");
        record.serviceEventsRemaining = Math.max(0, events.length - accepted);
        if (accepted !== dto.events.length) failures.push("records_service_events");
      } catch (error) {
        failures.push(error instanceof Error ? error.name : "error");
      }
    }
    record.settled = true;
    return { points: written, serviceEvents: events.length, failed: failures.length === 0 ? null : failures[0]! };
  }
}

/** The lane's sinks over the bridge. */
export function remoteSinks(options: LaneSinksOptions): RemoteSinks {
  return new RemoteSinks(options);
}

/**
 * Flush a request's sink buffer inside `waitUntil` (design v2 section C.10), never throwing: the
 * request has already answered, and a lost record must not turn into an unhandled rejection. A flush
 * that reports a failed send, or a foreign sink's flush that throws, is logged (`lane_sink_flush_failed`)
 * under the request's id when the caller has one: the points and service events it held are lost.
 */
export async function flushSinks(sinks: { readonly flush?: () => Promise<unknown> } | null, requestId: string | null = null): Promise<void> {
  if (sinks === null || sinks.flush === undefined) return;
  const id = requestId === null ? {} : { request_id: requestId };
  let report: unknown;
  try {
    report = await sinks.flush();
  } catch (error) {
    // `RemoteSinks.flush` never throws; this guards a foreign sink implementation. Its name only, never its message.
    emitStructuredLog({ level: "error", event: "lane_sink_flush_failed", ...id, failed: error instanceof Error ? error.name : "unknown" }, { stream: "error" });
    return;
  }
  if (typeof report !== "object" || report === null) return;
  const r = report as Partial<Record<keyof LaneSinkFlush, unknown>>;
  if (typeof r.failed !== "string") return;
  // `failed` is a closed send name (`records_points`, `records_service_events`) or an error's name (`#sendPoints`).
  emitStructuredLog(
    {
      level: "error",
      event: "lane_sink_flush_failed",
      ...id,
      failed: r.failed,
      ...(typeof r.points === "number" ? { points: r.points } : {}),
      ...(typeof r.serviceEvents === "number" ? { service_events: r.serviceEvents } : {}),
    },
    { stream: "error" },
  );
}
