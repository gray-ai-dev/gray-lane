/**
 * The bytes one request holds in memory, by part, and the most it held at once (the owner's first
 * hard limit: a Worker isolate has 128 MB, C1, shared by every request it serves). The request path
 * reports each part as it takes and lets go of it; the record keeps the peak (sinks.ts `point`), so
 * staging can compare what requests hold against the isolate's limit, and the tests bound it
 * (test/workerd/memory.test.ts). Local workerd does not enforce the 128 MB, so these counts are what
 * a test can check.
 *
 * - `request_body`: the body as it is received (tiers A and B, and the part buffer of a tier C body
 *   being spooled to R2), then the held body (tiers A and B) until the answer no longer needs it;
 * - `content`: what the request's content writer holds in the isolate's content budget (src/content.ts;
 *   docs/cloudflare-native/content.md 3.2): its answer frames and blocks, compressed records, the sealed
 *   chunks waiting for their upload, a body's rest copied out; never the answer whole;
 * - `held`: the answer's bytes held back: the frames a streamed answer holds (gated tool calls, the
 *   final frames), the bytes of a non-streaming answer not yet sent (before it starts, the tool calls
 *   being checked, its closing bracket);
 * - `frame`: the part of an SSE frame not yet complete (and before a stream commits, the frames its
 *   priming holds; after, the chunks it handed back not yet read again);
 * - `stream_state`: the rest of what a stream weighs (relay.ts `streamWeight`): each held frame's own
 *   cost, the frame buffer's capacity and the decode of the frame being assembled, and what the
 *   decoder, the tool gate, the translation stage and the repair sites keep of the stream;
 * - `answer`: a translated non-streaming answer as it is read and joined (at most BODY_PARSE_MAX_BYTES);
 * - `answer_value`: the value a non-streaming answer's scan is reading, as far as it holds it (a key, or
 *   a value kept whole; any other string only its first 256 code units, answer.ts);
 * - `answer_projection`: the projection of a non-streaming answer and the keys of its open objects;
 * - `tool_ids`: the request's tool-call id handles from their resolution to its end (each resolved
 *   handle with the original it opened, the pairs an attempt restored) and the handles its answer
 *   issued until their rows are stored (tool-ids.ts `heldBytes`; docs/design/tool-call-ids.md: the
 *   originals count against the memory budget until the request ends).
 *
 * What a parse of the body or of a translated answer adds is not counted here: it is bounded through
 * the body tiers (BODY_PARSE_MAX_BYTES) and, on the confidential lane, by the pool's parsed size of held JSON
 * (`AnswerShare.holdJsonParsed`). A non-streaming answer's scan weighs its parts by their
 * measured factors against ANSWER_HELD_MAX_BYTES (answer.ts), a stream its parts by their measured
 * costs (relay.ts `streamWeight`).
 */
import { HeavyTurns } from "./lane/heavy-turns.ts";
import { LargeBodyLine, type LargeBodyBlock } from "./lane/large-body-line.ts";

export type RetainedPart = "request_body" | "content" | "held" | "frame" | "stream_state" | "answer" | "answer_value" | "answer_projection" | "tool_ids";

export class Retained {
  private readonly parts = new Map<RetainedPart, number>();
  private readonly peaks = new Map<RetainedPart, number>();
  private current = 0;
  /** The most bytes held at once so far. */
  peak = 0;

  /** `part` now holds `bytes`. */
  set(part: RetainedPart, bytes: number): void {
    const before = this.parts.get(part) ?? 0;
    this.current += bytes - before;
    this.parts.set(part, bytes);
    if (bytes > (this.peaks.get(part) ?? 0)) this.peaks.set(part, bytes);
    if (this.current > this.peak) this.peak = this.current;
  }

  /** What `part` holds now. */
  of(part: RetainedPart): number {
    return this.parts.get(part) ?? 0;
  }

  /** The most `part` held at once so far (tests). */
  peakOf(part: RetainedPart): number {
    return this.peaks.get(part) ?? 0;
  }

  /** What every part holds now. */
  get bytes(): number {
    return this.current;
  }
}

/** One slow body's part of a `SlowReads`. */
export interface SlowRead {
  /** The body holds `bytes` now; false, and nothing moved, when there is no room for them beside the other slow bodies. */
  readonly hold: (bytes: number) => boolean;
  /** The read ended. Idempotent. */
  readonly end: () => void;
}

/**
 * What the request bodies that are slow to arrive hold together, and each workspace's of them. A body holds its pool's
 * memory from its first bytes to its last, so uploads that never finish could keep a pool full for REQUEST_BODY_MS; with
 * slow bodies held to a part of it, the rest stays free for the ones that arrive.
 */
export class SlowReads {
  private total = 0;
  private readonly byOwner = new Map<string, number>();

  /** What the slow bodies hold now. */
  get bytes(): number {
    return this.total;
  }

  /** A body has become slow. It is held to `limit` with all others and to `ownerLimit` with its owner's; one alone in either always fits. */
  open(owner: string | undefined, limit: number, ownerLimit: number): SlowRead {
    let mine = 0;
    let ended = false;
    const move = (bytes: number): void => {
      this.total += bytes - mine;
      if (owner !== undefined) {
        const next = (this.byOwner.get(owner) ?? 0) + bytes - mine;
        if (next <= 0) this.byOwner.delete(owner);
        else this.byOwner.set(owner, next);
      }
      mine = bytes;
    };
    return {
      hold: (bytes) => {
        if (ended) return true;
        if (bytes > mine) {
          const others = this.total - mine;
          const owners = owner === undefined ? 0 : (this.byOwner.get(owner) ?? 0) - mine;
          if ((others > 0 && others + bytes > limit) || (owners > 0 && owners + bytes > ownerLimit)) return false;
        }
        move(bytes);
        return true;
      },
      end: () => {
        if (ended) return;
        move(0);
        ended = true;
      },
    };
  }
}

/** The last `bytes` of a pool of held JSON (its bytes, or its parsed size), open only to an owner that holds at most `ownerBytes` of the pool. */
export interface JsonPoolReserve {
  readonly bytes: number;
  readonly ownerBytes: number;
}

/** How far a pool may fill for an owner that would then hold `ofOwner` of it (null: a body that names none, which takes all). */
function openTo(limit: number, ofOwner: number | null, reserve: JsonPoolReserve | undefined): number {
  return reserve === undefined || ofOwner === null || ofOwner <= reserve.ownerBytes ? limit : limit - reserve.bytes;
}

/** What else a JSON body's hold goes by (`holdJsonBody`). */
export interface JsonHoldTerms {
  /** The part of the bytes that is held twice for one step, as a body in chunks is joined. */
  readonly transient?: number;
  readonly reserve?: JsonPoolReserve | undefined;
}

/** The bounds a large body starts under (`AnswerShare.largeBodyBlock`): the isolate's, and its owner's part of them. */
export interface LargeBodyLimits {
  readonly owner: string;
  readonly slots: number;
  readonly ownerReading: number;
  readonly pooledBytes: number;
  /** What the isolate's large bodies may take of `pooledBytes` together. */
  readonly largeBytes: number;
  readonly ownerBytes: number;
  /** What its owner's large bodies may take of `ownerBytes` together. */
  readonly ownerLargeBytes: number;
}

/**
 * What the answers in flight in one isolate hold, summed (the owner's first hard limit: one
 * isolate's 128 MB is shared by every request it serves, C1, and past it every request in flight in
 * it fails). Each request's answer is bounded on its own by ANSWER_HELD_MAX_BYTES, as its own check
 * weighs it: a non-streaming answer's weighed parts (answer.ts `answerWeight`), a stream's weight
 * (relay.ts `streamWeight`: its held frames, its frame buffer and what its decoder, gate and
 * translation keep). Without a sum, two answers a bad supplier makes as large
 * as that bound at once (key-sorted Responses items held whole, large held calls) reach the isolate's
 * limit. The pool sums those same numbers and holds the isolate to ANSWER_HELD_MAX_BYTES too: its
 * source keeps one held answer at a third of the 180 MB an isolate reached before it reset
 * (m0/memory.md), and the sum keeps every held answer of the isolate together there.
 *
 * The forms the confidential entry holds whole are summed beside the answers, not among them (`bodyBytes`, against
 * LANE_FORM_HELD_MAX_BYTES; docs/design/standard-media-at-entry.md section 2.3 and D4): the entry's process runs in a
 * CVM, whose memory that bound is measured from, and a sum of its own keeps forms from taking the answers' room or
 * answers the forms'.
 */
export class AnswerPool {
  /** The bodies still being read past SLOW_BODY_MS (lane/body-limits.ts), of the JSON pool and of the forms' pool. */
  readonly slowReads = { json: new SlowReads(), form: new SlowReads() };
  private total = 0;
  private bodies = 0;
  private readonly bodyByOwner = new Map<string, number>();
  private jsonBodies = 0;
  private readonly jsonBodyByOwner = new Map<string, number>();
  private jsonParsed = 0;
  private readonly jsonParsedByOwner = new Map<string, number>();
  private largeBodies = 0;
  private largeHeld = 0;
  private readonly largeHeldByOwner = new Map<string, number>();
  /** An entry's large bodies that wait for a place (lane/large-body-line.ts). */
  readonly line = new LargeBodyLine();
  /** Whose heavy step is next (lane/heavy-turns.ts). */
  readonly heavyTurns = new HeavyTurns();
  private readonly largeReadingByOwner = new Map<string, number>();
  /** The most held at once (tests). */
  peak = 0;
  /** The most the held bodies took at once (tests). */
  bodyPeak = 0;
  /** The most the held confidential-lane JSON request bodies took at once (tests). */
  jsonBodyPeak = 0;
  /** The most concurrent large (>4 MiB) held JSON request bodies in flight at once (tests). */
  largeBodyPeak = 0;
  /**
   * Large-body slots refused because every slot was held, since the isolate started (never reset). An entry's `GET /readyz`
   * reads it to tell slots that are full and turning bodies away from slots that are merely all in use.
   */
  largeBodyRefusals = 0;

  /** What the answers in flight hold now. */
  get bytes(): number {
    return this.total;
  }

  /** What the held bodies in flight take now. */
  get bodyBytes(): number {
    return this.bodies;
  }

  /** What `owner`'s held bodies in flight take now. */
  ownerBodyBytes(owner: string): number {
    return this.bodyByOwner.get(owner) ?? 0;
  }

  /** What the held confidential-lane JSON request bodies in flight take now. */
  get jsonBodyBytes(): number {
    return this.jsonBodies;
  }

  /** What `owner`'s held confidential-lane JSON request bodies in flight take now. */
  ownerJsonBodyBytes(owner: string): number {
    return this.jsonBodyByOwner.get(owner) ?? 0;
  }

  /** What the held confidential-lane JSON request bodies in flight are counted at once parsed (lane/body-limits.ts). */
  get jsonParsedBytes(): number {
    return this.jsonParsed;
  }

  /** The part of it that is `owner`'s. */
  ownerJsonParsedBytes(owner: string): number {
    return this.jsonParsedByOwner.get(owner) ?? 0;
  }

  /** How many large (>4 MiB) held JSON request bodies are active in flight right now. */
  get largeBodyActive(): number {
    return this.largeBodies;
  }

  /** How many of `owner`'s large-body slots are held by bodies still being read. */
  ownerLargeBodyReading(owner: string): number {
    return this.largeReadingByOwner.get(owner) ?? 0;
  }

  /** A request's part of the pool; `release` it when the request ends. */
  share(): AnswerShare {
    return new AnswerShare(this);
  }

  /** Moves `delta` bytes into (or out of) the pool. */
  move(delta: number): void {
    this.total += delta;
    if (this.total > this.peak) this.peak = this.total;
  }

  /** Moves `delta` bytes of held bodies into (or out of) their sum (and optional per-owner bucket). */
  moveBody(delta: number, owner?: string): void {
    this.bodies += delta;
    if (this.bodies > this.bodyPeak) this.bodyPeak = this.bodies;
    if (owner !== undefined) {
      const next = (this.bodyByOwner.get(owner) ?? 0) + delta;
      if (next <= 0) this.bodyByOwner.delete(owner);
      else this.bodyByOwner.set(owner, next);
    }
  }

  /** Moves `delta` bytes of held confidential-lane JSON request bodies into (or out of) their sum (and optional per-owner bucket). */
  moveJsonBody(delta: number, owner?: string): void {
    this.jsonBodies += delta;
    if (this.jsonBodies > this.jsonBodyPeak) this.jsonBodyPeak = this.jsonBodies;
    if (owner !== undefined) {
      const next = (this.jsonBodyByOwner.get(owner) ?? 0) + delta;
      if (next <= 0) this.jsonBodyByOwner.delete(owner);
      else this.jsonBodyByOwner.set(owner, next);
    }
  }

  /** Moves `delta` bytes of parsed size into (or out of) its sum (and optional per-owner bucket). */
  moveJsonParsed(delta: number, owner?: string): void {
    this.jsonParsed += delta;
    if (owner !== undefined) {
      const next = (this.jsonParsedByOwner.get(owner) ?? 0) + delta;
      if (next <= 0) this.jsonParsedByOwner.delete(owner);
      else this.jsonParsedByOwner.set(owner, next);
    }
  }

  /** The part of `jsonBodyBytes` that an entry's large bodies have, stated or arrived (`AnswerShare.countLargeBody`). */
  get largeBodyBytes(): number {
    return this.largeHeld;
  }

  /** The part of it that is `owner`'s. */
  ownerLargeBodyBytes(owner: string): number {
    return this.largeHeldByOwner.get(owner) ?? 0;
  }

  /** Moves bytes of large bodies into (or out of) their sum and `owner`'s. */
  moveLargeBytes(delta: number, owner: string, ownerDelta: number): void {
    this.largeHeld += delta;
    const next = (this.largeHeldByOwner.get(owner) ?? 0) + ownerDelta;
    if (next <= 0) this.largeHeldByOwner.delete(owner);
    else this.largeHeldByOwner.set(owner, next);
  }

  /** Moves `delta` active large-body slots into (+1) or out of (-1) the pool. */
  moveLargeBody(delta: number): void {
    this.largeBodies = Math.max(0, this.largeBodies + delta);
    if (this.largeBodies > this.largeBodyPeak) this.largeBodyPeak = this.largeBodies;
  }

  /** Moves `delta` of `owner`'s large-body slots still reading into (+1) or out of (-1) its count. */
  moveLargeReading(owner: string, delta: number): void {
    const next = (this.largeReadingByOwner.get(owner) ?? 0) + delta;
    if (next <= 0) this.largeReadingByOwner.delete(owner);
    else this.largeReadingByOwner.set(owner, next);
  }
}

/**
 * One request's part of the isolate's AnswerPool: its answer's (`hold`) and its tool-call ids' (the
 * originals its handles opened and the handles its answer issued, `holdIds`), summed against the same
 * limit; a multipart form it holds whole outside the body tiers (`holdBody`); and a confidential-lane
 * JSON request body it holds in memory (`holdJsonBody`), each summed in its own isolated bucket so one
 * pool cannot starve another.
 */
export class AnswerShare {
  private readonly pool: AnswerPool;
  private mine = 0;
  private ids = 0;
  private body = 0;
  private bodyOwner: string | undefined = undefined;
  private jsonBody = 0;
  private jsonBodyOwner: string | undefined = undefined;
  private jsonParsed = 0;
  private jsonParsedOwner: string | undefined = undefined;
  private largeBody = false;
  /** Set for an entry's large body: its bounds, and how many bytes are counted against them. */
  private large: { readonly limits: LargeBodyLimits; counted: number; ownerCounted: number } | undefined;
  /** The owner whose reading count this request's slot is in, while its body is still read. */
  private largeReadingOwner: string | undefined = undefined;
  private released = false;

  constructor(pool: AnswerPool) {
    this.pool = pool;
  }

  /** What this request's answer and ids hold in the pool now. */
  get bytes(): number {
    return this.mine + this.ids;
  }

  /** The most the request's tool-call ids may hold in all, as the pool stands: `limit` less what the others hold, and this request's answer. */
  idsRoom(limit: number): number {
    if (this.released) return limit;
    return limit - (this.pool.bytes - this.ids);
  }

  /**
   * The request's tool-call ids now hold `bytes`: false, and nothing moved, when they grow and the
   * isolate's answers would then hold more than `limit`; letting go always succeeds.
   */
  holdIds(bytes: number, limit: number): boolean {
    if (this.released) return true;
    if (bytes > this.ids && this.pool.bytes - this.ids + bytes > limit) return false;
    this.pool.move(bytes - this.ids);
    this.ids = bytes;
    return true;
  }

  /**
   * The request's answer now holds `bytes`: false, and nothing moved, when it grows and the isolate's
   * answers would then hold more than `limit` (the request that grows past the sum fails, the others
   * go on); letting go always succeeds. After `release` it holds nothing and always succeeds.
   */
  hold(bytes: number, limit: number): boolean {
    if (this.released) return true;
    if (bytes > this.mine && this.pool.bytes - this.mine + bytes > limit) return false;
    this.pool.move(bytes - this.mine);
    this.mine = bytes;
    return true;
  }

  /**
   * The request's held body now takes `bytes` (docs/design/standard-media-at-entry.md section 2.3: a form the
   * entry holds whole counts against the process's memory): false, and nothing moved, when it grows and either
   * the bodies held in the isolate would exceed `limit` together or `owner`'s bodies would exceed `ownerLimit`;
   * letting go always succeeds.
   */
  holdBody(bytes: number, limit: number, owner?: string, ownerLimit?: number): boolean {
    if (this.released) return true;
    const effectiveOwner = owner ?? this.bodyOwner;
    const switchingOwner = this.body > 0 && effectiveOwner !== this.bodyOwner;
    if (bytes > this.body || switchingOwner) {
      if (bytes > this.body && this.pool.bodyBytes - this.body + bytes > limit) return false;
      if (effectiveOwner !== undefined && ownerLimit !== undefined) {
        const currentForOwner = switchingOwner ? 0 : this.body;
        if (this.pool.ownerBodyBytes(effectiveOwner) - currentForOwner + bytes > ownerLimit) {
          return false;
        }
      }
    }
    if (switchingOwner) {
      this.pool.moveBody(-this.body, this.bodyOwner);
      this.bodyOwner = effectiveOwner;
      this.pool.moveBody(bytes, this.bodyOwner);
    } else {
      if (effectiveOwner !== undefined) this.bodyOwner = effectiveOwner;
      this.pool.moveBody(bytes - this.body, this.bodyOwner);
    }
    this.body = bytes;
    if (bytes === 0) this.bodyOwner = undefined;
    return true;
  }

  /**
   * The request's confidential-lane JSON request body now takes `bytes` in the isolate's dedicated JSON
   * body pool: false, and nothing moved, when it grows and either the isolate's held JSON bodies would
   * exceed `limit` together or `owner`'s would exceed `ownerLimit`; shrinking or releasing always succeeds.
   */
  holdJsonBody(bytes: number, limit: number, owner?: string, ownerLimit?: number, terms: JsonHoldTerms = {}): boolean {
    if (this.released) return true;
    const clamped = Math.max(0, bytes);
    const effectiveOwner = owner ?? this.jsonBodyOwner;
    const switchingOwner = this.jsonBody > 0 && effectiveOwner !== this.jsonBodyOwner;
    if (this.jsonBodyRefusal(bytes, limit, owner, ownerLimit, terms) !== null) return false;
    if (switchingOwner) {
      this.pool.moveJsonBody(-this.jsonBody, this.jsonBodyOwner);
      this.jsonBodyOwner = effectiveOwner;
      this.pool.moveJsonBody(clamped, this.jsonBodyOwner);
    } else {
      if (effectiveOwner !== undefined) this.jsonBodyOwner = effectiveOwner;
      this.pool.moveJsonBody(clamped - this.jsonBody, this.jsonBodyOwner);
    }
    this.jsonBody = clamped;
    this.countLargeBytes(terms.transient);
    if (clamped === 0) this.jsonBodyOwner = undefined;
    return true;
  }

  /**
   * Which limit would refuse this request `bytes` of JSON body now: `json_pool_full` (the isolate's pool),
   * `workspace_json_full` (`owner`'s part of it), or null when they fit, as shrinking always does.
   */
  jsonBodyRefusal(bytes: number, limit: number, owner?: string, ownerLimit?: number, { transient = 0, reserve }: JsonHoldTerms = {}): "json_pool_full" | "workspace_json_full" | null {
    if (this.released) return null;
    const clamped = Math.max(0, bytes);
    const effectiveOwner = owner ?? this.jsonBodyOwner;
    const switchingOwner = this.jsonBody > 0 && effectiveOwner !== this.jsonBodyOwner;
    if (clamped <= this.jsonBody && !switchingOwner) return null;
    const ofOwner = effectiveOwner === undefined ? null : this.pool.ownerJsonBodyBytes(effectiveOwner) - (switchingOwner ? 0 : this.jsonBody) + clamped;
    if (clamped > this.jsonBody && this.pool.jsonBodyBytes - this.jsonBody + clamped > openTo(limit, ofOwner === null ? null : ofOwner - transient, reserve)) return "json_pool_full";
    if (clamped > this.jsonBody && this.large !== undefined) {
      const { large } = this;
      if (this.pool.largeBodyBytes - large.counted + clamped > large.limits.largeBytes) return "json_pool_full";
      // A body in chunks is joined at its end, with both copies held for that step: no more of the customer's bodies.
      if (this.pool.ownerLargeBodyBytes(large.limits.owner) - large.ownerCounted + clamped - transient > large.limits.ownerLargeBytes) return "workspace_json_full";
    }
    if (ofOwner !== null && ownerLimit !== undefined && ofOwner > ownerLimit) return "workspace_json_full";
    return null;
  }

  /** This request's body has become slow to arrive (`SlowReads`); the read ends what it opened. */
  slowRead(pool: "json" | "form", owner: string | undefined, limit: number, ownerLimit: number): SlowRead {
    return this.pool.slowReads[pool].open(owner, limit, ownerLimit);
  }

  /** What the request's JSON body is counted at once parsed. */
  get jsonParsedBytes(): number {
    return this.jsonParsed;
  }

  /**
   * The request's JSON body is now counted at `bytes` once parsed: false, and nothing moved, when it grows and either the
   * isolate's bodies would be counted above `limit` together or `owner`'s above `ownerLimit`. Its owner is the first one named.
   */
  holdJsonParsed(bytes: number, limit: number, owner?: string, ownerLimit?: number, reserve?: JsonPoolReserve): boolean {
    if (this.released) return true;
    if (this.jsonParsedRefusal(bytes, limit, owner, ownerLimit, reserve) !== null) return false;
    const holder = this.jsonParsed > 0 ? this.jsonParsedOwner : owner;
    this.pool.moveJsonParsed(bytes - this.jsonParsed, holder);
    this.jsonParsed = bytes;
    this.jsonParsedOwner = holder;
    return true;
  }

  /** Which limit would refuse this request's JSON body `bytes` of parsed size now, as `jsonBodyRefusal` says it of its bytes. */
  jsonParsedRefusal(bytes: number, limit: number, owner?: string, ownerLimit?: number, reserve?: JsonPoolReserve): "json_parsed_pool_full" | "workspace_json_parsed_full" | null {
    const delta = bytes - this.jsonParsed;
    if (this.released || delta <= 0) return null;
    const holder = this.jsonParsed > 0 ? this.jsonParsedOwner : owner;
    const ofOwner = holder === undefined ? null : this.pool.ownerJsonParsedBytes(holder) + delta;
    if (this.pool.jsonParsedBytes + delta > openTo(limit, ofOwner, reserve)) return "json_parsed_pool_full";
    if (ofOwner !== null && ownerLimit !== undefined && ofOwner > ownerLimit) return "workspace_json_parsed_full";
    return null;
  }

  /** Releases what this request's confidential-lane JSON body holds, its bytes and its parsed size. Idempotent. */
  releaseJsonBody(): void {
    this.holdJsonParsed(0, 0);
    if (this.released || this.jsonBody === 0) return;
    this.pool.moveJsonBody(-this.jsonBody, this.jsonBodyOwner);
    this.jsonBody = 0;
    this.countLargeBytes();
    this.jsonBodyOwner = undefined;
  }

  /**
   * Acquires one concurrent large-body (>4 MiB) admission slot against `maxConcurrent`: idempotent if
   * already held by this request, returns false without mutating the pool when saturated or released.
   * With `reading` given, the slot also counts as `reading.owner`'s while its body is read, and it is refused when
   * that owner already has `reading.max` slots reading; `largeBodyRead` takes it out of that count.
   */
  acquireLargeBody(maxConcurrent: number, reading?: { readonly owner: string; readonly max: number }): boolean {
    if (this.released) return false;
    if (this.largeBody) return true;
    const refusal = this.largeBodyRefusal(maxConcurrent, reading);
    if (refusal !== null) {
      if (refusal === "isolate_full" && Number.isFinite(maxConcurrent) && maxConcurrent >= 1) {
        this.pool.largeBodyRefusals += 1;
      }
      return false;
    }
    this.largeBody = true;
    this.pool.moveLargeBody(1);
    if (reading !== undefined) {
      this.largeReadingOwner = reading.owner;
      this.pool.moveLargeReading(reading.owner, 1);
    }
    return true;
  }

  /**
   * Which limit would refuse this request a large-body slot now: `isolate_full` (every slot of the isolate held, or no
   * slots at all), `workspace_reading` (`reading.owner` already has `reading.max` slots reading), or null when one is free.
   */
  largeBodyRefusal(maxConcurrent: number, reading?: { readonly owner: string; readonly max: number }): "isolate_full" | "workspace_reading" | null {
    if (!Number.isFinite(maxConcurrent) || maxConcurrent < 1 || this.pool.largeBodyActive >= Math.floor(maxConcurrent)) return "isolate_full";
    if (reading !== undefined && this.pool.ownerLargeBodyReading(reading.owner) >= Math.floor(reading.max)) return "workspace_reading";
    return null;
  }

  /**
   * What keeps this request, which holds nothing yet, from a large-body slot and `bytes` of the JSON pool together: a limit
   * of its owner's first, then the isolate's. Null when it can have both.
   */
  largeBodyBlock(bytes: number, limits: LargeBodyLimits): LargeBodyBlock | null {
    const { pool } = this;
    if (pool.ownerLargeBodyReading(limits.owner) >= limits.ownerReading) return "workspace_reading";
    if (pool.ownerJsonBodyBytes(limits.owner) + bytes > limits.ownerBytes || pool.ownerLargeBodyBytes(limits.owner) + bytes > limits.ownerLargeBytes) return "workspace_json_full";
    if (pool.largeBodyActive >= limits.slots) return "isolate_full";
    return pool.jsonBodyBytes + bytes > limits.pooledBytes || pool.largeBodyBytes + bytes > limits.largeBytes ? "json_pool_full" : null;
  }

  /**
   * This request's body is a large one of an entry: what it holds counts from now on among the isolate's and its owner's
   * large bodies too (`largeBytes`, `ownerLargeBytes`), and it grows no further than they allow. When what it holds already
   * does not fit, nothing is counted and the limit is named; null when it does.
   */
  countLargeBody(limits: LargeBodyLimits): "json_pool_full" | "workspace_json_full" | null {
    if (this.pool.ownerLargeBodyBytes(limits.owner) + this.jsonBody > limits.ownerLargeBytes) return "workspace_json_full";
    if (this.pool.largeBodyBytes + this.jsonBody > limits.largeBytes) return "json_pool_full";
    this.large = { limits, counted: 0, ownerCounted: 0 };
    this.countLargeBytes();
    return null;
  }

  private forgetLargeBody(): void {
    if (this.large === undefined) return;
    this.pool.moveLargeBytes(-this.large.counted, this.large.limits.owner, -this.large.ownerCounted);
    this.large = undefined;
  }

  /** Counts what the large body holds now; `transient` of it is not its owner's to answer for. */
  private countLargeBytes(transient = 0): void {
    const { large } = this;
    if (large === undefined) return;
    const ownerNow = Math.max(0, this.jsonBody - transient);
    this.pool.moveLargeBytes(this.jsonBody - large.counted, large.limits.owner, ownerNow - large.ownerCounted);
    large.counted = this.jsonBody;
    large.ownerCounted = ownerNow;
  }

  /** The isolate's large bodies, those waiting for a slot included. */
  get largeBodyLine(): LargeBodyLine {
    return this.pool.line;
  }

  /** The isolate's turns for heavy steps. */
  get heavyTurns(): HeavyTurns {
    return this.pool.heavyTurns;
  }

  /** Counts a large body refused because every slot was held (`largeBodyRefusals`). */
  countLargeBodyRefusal(): void {
    this.pool.largeBodyRefusals += 1;
  }

  /** This request's body is read (or its read ended): its slot, if held, no longer counts as its owner's reading. Idempotent. */
  largeBodyRead(): void {
    if (this.largeReadingOwner === undefined) return;
    this.pool.moveLargeReading(this.largeReadingOwner, -1);
    this.largeReadingOwner = undefined;
  }

  /** Releases this request's large-body admission slot if held. Idempotent. */
  releaseLargeBody(): void {
    this.largeBodyRead();
    this.forgetLargeBody();
    if (!this.largeBody) return;
    this.largeBody = false;
    this.pool.moveLargeBody(-1);
  }

  /**
   * Records `bytes` already allocated in memory (a whole answer whose upstream body has finished): counted
   * in the pool until `release()` so concurrent mid-read requests see the weight, without refusing a
   * completed answer.
   */
  record(bytes: number): void {
    if (this.released) return;
    this.pool.move(bytes - this.mine);
    this.mine = bytes;
  }

  /** The request ended: what it held leaves the pool. Idempotent. */
  release(): void {
    if (this.released) return;
    this.pool.move(-(this.mine + this.ids));
    this.pool.moveBody(-this.body, this.bodyOwner);
    this.releaseJsonBody();
    this.largeBodyRead();
    if (this.largeBody) this.pool.moveLargeBody(-1);
    this.mine = 0;
    this.ids = 0;
    this.body = 0;
    this.bodyOwner = undefined;
    this.largeBody = false;
    this.released = true;
  }
}
