/**
 * A request's and an attempt's timing, held privately (docs/live-speed.md "Time to first token", "durationMs").
 * An instance is the only place these times are kept. A caller tells it what happened and when, and reads values
 * back; nothing outside can write them: the fields are #private, the instance is frozen, and what a getter returns
 * is a value or a frozen object. Only the modules that start a request or an attempt construct one
 * (scripts/import-boundaries.config.mjs); every other module holds the instance by `import type`.
 *
 * No method takes a time to first token. Each takes an event on this gateway's clock (or a stack VM's report, which
 * the owner checks itself), so a time before the start, or a first content after the end, cannot be written.
 *
 * Every instant that enters passes `instantOf` first, at each of the six places one does: the two starts, the queued
 * content, the observed content, the read end, a peer's head, and the clock read at the end. A fraction is cut to its
 * millisecond. A value that is no time (NaN, an infinity) is no event: the call changes nothing, so it neither takes
 * the place of the first valid event nor fixes an end. Every duration that leaves is checked again (`msBetween`), so a
 * time to first token and an elapsed time are always whole numbers of milliseconds, 0 or more, as every decoder
 * requires (@gray/perf-metrics fact-rules.ts).
 */
import type { AttemptTtftMs, RequestTtftMs } from "@gray/perf-metrics";
import { attemptTtftMs, requestTtftMs } from "@gray/perf-metrics/mint";
import { isObservedContentStart, type ObservedContentStart } from "@gray/protocol";
import { peerReportsStream, type LanePeerCall } from "./lane/peer-model.ts";

/**
 * A clock reading as a timing keeps one: a whole number of milliseconds, its fraction cut (as a request's start is,
 * inference.ts `Math.floor(deps.clock())`). Null when it is no time: NaN, an infinity, past 2^53, or not a number at
 * all (a value that reached here through `any`).
 */
function instantOf(at: number): number | null {
  if (typeof at !== "number") return null;
  const whole = Math.floor(at);
  return Number.isSafeInteger(whole) ? whole : null;
}

/**
 * From `from` to `to`, two instants (`instantOf`), as a fact says a duration: a whole number of milliseconds, 0 or
 * more, an instant before `from` counting as `from`. Null when the two are too far apart to be one (past 2^53).
 */
function msBetween(from: number, to: number): number | null {
  const ms = Math.max(0, to - from);
  return Number.isSafeInteger(ms) ? ms : null;
}

/** A request's time to first token: from its start to its first content queued for its client. */
export class RequestTiming {
  readonly #startedAt: number | null;
  #ttftMs: RequestTtftMs | null = null;

  /** `startedAt`: the request's start on the gateway's clock. One that is no time leaves the timing without a start: it measures nothing. */
  constructor(startedAt: number) {
    this.#startedAt = instantOf(startedAt);
    Object.freeze(this);
  }

  /**
   * The request's first content was queued for its client at `at` (relay.ts `onFirstContent`). The first call with a
   * time stands; never before the start. A call whose `at` is no time changes nothing, and the next one can stand.
   */
  firstContentQueued(at: number): void {
    if (this.#ttftMs !== null || this.#startedAt === null) return;
    const queued = instantOf(at);
    const ms = queued === null ? null : msBetween(this.#startedAt, queued);
    if (ms !== null) this.#ttftMs = requestTtftMs(ms);
  }

  get startedAt(): number | null {
    return this.#startedAt;
  }

  get ttftMs(): RequestTtftMs | null {
    return this.#ttftMs;
  }

  toJSON(): { readonly startedAt: number | null; readonly ttftMs: RequestTtftMs | null } {
    return { startedAt: this.#startedAt, ttftMs: this.#ttftMs };
  }
}

/**
 * An attempt's end: when it ended on the gateway's clock and how long it took from its start. `endedAt` is null only
 * for a timing without a start, which measures nothing: its `elapsedMs` is 0.
 */
export interface AttemptEnd {
  readonly endedAt: number | null;
  readonly elapsedMs: number;
}

/** What an attempt's timing holds, as plain values. */
export interface AttemptTimingSnapshot {
  readonly startedAt: number | null;
  readonly ttftMs: AttemptTtftMs | null;
  readonly contentStart: ObservedContentStart | null;
  readonly readEndMs: number | null;
  readonly end: AttemptEnd | null;
}

/**
 * An attempt's own timing: its first content, the end of reading its answer, and its end. Once `end` is taken the
 * timing is final: a later observation, report or read end changes nothing, so an ended attempt's time to first token
 * is never longer than the time it took.
 */
export class AttemptTiming {
  readonly #startedAt: number | null;
  #ttftMs: AttemptTtftMs | null = null;
  #contentStart: ObservedContentStart | null = null;
  #readEndMs: number | null = null;
  #end: AttemptEnd | null = null;

  /** `startedAt`: the attempt's start on the gateway's clock. One that is no time leaves the timing without a start: it measures nothing. */
  constructor(startedAt: number) {
    this.#startedAt = instantOf(startedAt);
    Object.freeze(this);
  }

  /**
   * The attempt's first content was observed at `at`, started as `start` says. The first call that is taken stands. A
   * read end saved before it bounds it; an earlier observation (a priming's, told when the relay starts) keeps its own
   * time; a time before the start counts as the start. Nothing after the end.
   *
   * `start` must be the instance a `ContentStartObserver` returned (@gray/protocol `isObservedContentStart`): a copy
   * of one (`structuredClone`, `Object.assign`, a spread) has the type, is not frozen, and is not taken, so the timing
   * never holds an observation that can still be rewritten. A call that is not taken (a copy, or an `at` that is no
   * time) writes nothing, and the next valid one stands as the first.
   */
  contentObserved(at: number, start: ObservedContentStart): void {
    if (this.#end !== null || this.#ttftMs !== null || this.#startedAt === null) return;
    if (!isObservedContentStart(start)) return;
    const observed = instantOf(at);
    if (observed === null) return;
    const ms = msBetween(this.#startedAt, this.#readEndMs === null ? observed : Math.min(observed, this.#readEndMs));
    if (ms === null) return;
    this.#ttftMs = attemptTtftMs(ms);
    this.#contentStart = start;
  }

  /**
   * A stack VM's report of the stream it read for this buffered hop (docs/live-speed.md "The upstream's form"), as
   * the hop's `end` carries it. True when the peer reports one (`peerReportsStream`: the attempt is then measured as
   * a stream), whether or not an instant was taken. The owner applies the whole rule, so no caller hands it an instant:
   * each instant is the entry's stamp of the hop's `head` less the reported age; an age that would fall before the
   * attempt started is left out; the first content's does nothing after an observation. A head stamp that is no time
   * gives no instant. Nothing after the end.
   */
  peerStreamReported(peer: LanePeerCall, clientStream: boolean): boolean {
    const timing = peer.end?.upstream_stream_timing;
    if (timing === undefined || !peerReportsStream(peer, clientStream)) return false;
    const startedAt = this.#startedAt;
    const head = peer.headReceivedAtMs === null ? null : instantOf(peer.headReceivedAtMs);
    if (this.#end !== null || startedAt === null || head === null) return true;
    const before = (age: bigint | null): number | null => (age === null || age < 0n || Number(age) > head - startedAt ? null : head - Number(age));
    const first = before(timing.first_content_to_head_ms);
    const end = before(timing.read_end_to_head_ms);
    const ms = first === null || this.#ttftMs !== null ? null : msBetween(startedAt, first);
    if (ms !== null) this.#ttftMs = attemptTtftMs(ms);
    if (end !== null) this.readEnded(end);
    return true;
  }

  /**
   * Reading the attempt's answer ended at `at`: never before its first content. The last call with a time before the
   * end stands: one whose `at` is no time changes nothing, and leaves the read end saved before it.
   */
  readEnded(at: number): void {
    if (this.#end !== null || this.#startedAt === null) return;
    const read = instantOf(at);
    if (read === null) return;
    this.#readEndMs = Math.max(read, this.#startedAt + (this.#ttftMs ?? 0));
  }

  /**
   * The attempt's end, taken once: where reading its answer ended, or `now()` without a read, never before its first
   * content. Later calls return the first answer, so its record's duration and its sample's latency are one number
   * however the clock moves while it settles. When no end can be told (no read end, and `now()` is no time), the end
   * is the earliest the timing can prove: its first content, or its start. So what is taken is always a valid end.
   */
  end(now: () => number): AttemptEnd {
    if (this.#end === null) {
      const startedAt = this.#startedAt;
      if (startedAt === null) {
        this.#end = Object.freeze({ endedAt: null, elapsedMs: 0 });
      } else {
        const first = startedAt + (this.#ttftMs ?? 0);
        const read = this.#readEndMs ?? instantOf(now());
        const endedAt = read === null ? first : Math.max(read, first);
        const elapsedMs = msBetween(startedAt, endedAt);
        this.#end = Object.freeze(elapsedMs === null ? { endedAt: first, elapsedMs: this.#ttftMs ?? 0 } : { endedAt, elapsedMs });
      }
    }
    return this.#end;
  }

  get startedAt(): number | null {
    return this.#startedAt;
  }

  get ttftMs(): AttemptTtftMs | null {
    return this.#ttftMs;
  }

  get contentStart(): ObservedContentStart | null {
    return this.#contentStart;
  }

  get readEndMs(): number | null {
    return this.#readEndMs;
  }

  snapshot(): AttemptTimingSnapshot {
    return Object.freeze({ startedAt: this.#startedAt, ttftMs: this.#ttftMs, contentStart: this.#contentStart, readEndMs: this.#readEndMs, end: this.#end });
  }

  toJSON(): AttemptTimingSnapshot {
    return this.snapshot();
  }
}
