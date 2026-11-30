import { asNumber, bridgeCall, laneEventsDtoOf, laneIndexMessageDtoOf, lanePointsDtoOf, laneServiceEventsDtoOf, RECORDS_TARGET } from "@gray/lane-wire";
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

/**
 * `message` without its routing records' `checks`, after a bridge answered 400 to it (`RemoteSinks.sendIndex`); null when
 * the failure is another, or no row states the member: the failure stands. The routing record's `checks` gains words
 * after release Z18's bridge (main f95e9fa2f) took the member: that bridge knows `unapplied` and refuses `relaxed`
 * (2026-11-26, docs/utility-routing.md "Constraints and the price cap"), so an entry at it, or before its bridge is
 * deployed, loses only the word. Every other member of a row (the route attempts with their measures and provider
 * failure, the routing record and its preset's source, the content reason `confidential`, the serving entry, a stack
 * route's trace) is one Z18's bridge takes, so a refusal of those is not taken for a missing member. Only a bridge's
 * answer comes here: a document the CVM's own check refused (`laneIndexRowDtoOf` projects nothing it would) was never sent.
 */
function withoutRefusedChecks(error: unknown, message: RequestIndexMessage): RequestIndexMessage | null {
  if (!(error instanceof BridgeCallError) || error.status !== 400 || !message.rows.some(statesChecks)) return null;
  return { ...message, rows: message.rows.map((row) => (statesChecks(row) ? { ...row, routing: withoutChecks(row.routing!) } : row)) };
}

export class RemoteSinks extends BridgeClient implements Sinks {
  readonly #points: AnalyticsEngineDataPoint[] = [];
  readonly #serviceEvents: Record<string, unknown>[] = [];
  #flushing: Promise<LaneSinkFlush> | null = null;
  readonly #log: (line: Record<string, unknown>) => void;
  #downgrades = 0;

  constructor(options: LaneSinksOptions) {
    super(options);
    this.#log = options.log ?? ((line) => console.warn(JSON.stringify(line)));
  }

  /** How many times these sinks sent index rows again without a member a bridge refused (`withoutRefusedChecks`). */
  get downgrades(): number {
    return this.#downgrades;
  }

  /**
   * The index row as it is: `laneIndexMessageDtoOf` nulls the forbidden columns (M20). A bridge that predates a word of the
   * routing record's `checks` refuses the row as it refuses any document that is not the op's: 400 `bad_request`
   * (lane-bridge errors.ts). The rows go again once without the member (`withoutRefusedChecks`), so they are indexed with
   * the record as an entry before the word wrote it; a document refused for another reason throws. The downgrade is
   * counted (`downgrades`) and said in one line naming the member, never a value.
   */
  async sendIndex(message: RequestIndexMessage): Promise<void> {
    try {
      await this.#sendIndex(message);
    } catch (error) {
      const without = withoutRefusedChecks(error, message);
      if (without === null) throw error;
      this.#downgrades += 1;
      this.#log({ level: "warn", event: "lane_index_downgraded", reason: "checks" });
      await this.#sendIndex(without);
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
   * flush in flight; a later flush sends what arrived meanwhile.
   */
  async flush(): Promise<LaneSinkFlush> {
    if (this.#flushing !== null) {
      await this.#flushing;
      return this.flush();
    }
    const running = this.#sendPoints();
    this.#flushing = running;
    try {
      return await running;
    } finally {
      if (this.#flushing === running) this.#flushing = null;
    }
  }

  /** Sends both buffers; a failure in one does not hide the other's count, and neither throws. */
  async #sendPoints(): Promise<LaneSinkFlush> {
    const points = this.#points.splice(0, this.#points.length);
    const events = this.#serviceEvents.splice(0, this.#serviceEvents.length);
    if (points.length === 0 && events.length === 0) return { points: 0, serviceEvents: 0, failed: null };
    const failures: string[] = [];
    let written = 0;
    if (points.length > 0) {
      try {
        const dto = lanePointsDtoOf(points);
        const answer = await this.call("records.points", bridgeCall("records.points", RECORDS_TARGET), dto);
        written = asNumber(answer.accepted, "accepted");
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
        if (accepted !== dto.events.length) failures.push("records_service_events");
      } catch (error) {
        failures.push(error instanceof Error ? error.name : "error");
      }
    }
    return { points: written, serviceEvents: events.length, failed: failures.length === 0 ? null : failures[0]! };
  }
}

/** The lane's sinks over the bridge. */
export function remoteSinks(options: LaneSinksOptions): RemoteSinks {
  return new RemoteSinks(options);
}

/**
 * Flush a request's sink buffer inside `waitUntil` (design v2 section C.10), never throwing: the
 * request has already answered, and a lost record must not turn into an unhandled rejection.
 */
export async function flushSinks(sinks: { readonly flush?: () => Promise<unknown> } | null): Promise<void> {
  if (sinks === null || sinks.flush === undefined) return;
  try {
    await sinks.flush();
  } catch {
    // `flush` already swallows its failures; this only guards a foreign sink implementation.
  }
}
