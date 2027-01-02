import { z } from "zod";
import { regionSchema } from "./account.ts";
import { uintSchema } from "./ints.ts";

/**
 * `lane.alert`: an alert line of a lane VM, said again by the bridge so that it reaches the alert router. The router reads
 * the Workers' logs; a VM's own log stays in its container, where nobody is told of it.
 *
 * The VM writes its line as before and sends the same line here (workers/gateway/src/lane/remote/alerts.ts). The list of
 * events is closed and so is each one's document: opaque ids, closed words, counts and money, never a workspace, a key or
 * text of a customer's or an upstream's. An event outside the list stays in the VM's log. To carry another one, add its
 * document here, and release the bridge before the VMs that send it.
 *
 * Who may say what (the bridge's `laneAlertOp`): a key bound to a relay stack says that relay's own checks, and the bridge
 * names the relay from the key; any other lane key, an entry's, says the money and video events.
 */

/** The one target the op signs: it ends at the bridge's log. */
export const LANE_ALERTS_TARGET = "alerts";

/** What a word this contract does not know is sent as: the alert goes out without it rather than not at all. */
export const UNRECOGNIZED_WORD = "unrecognized";
const WORD = /^[a-z0-9_]{1,64}$/;

const word = z.string().regex(WORD, "a lower-case word");
/** A length of video: a float on the wire (ints.ts). */
const seconds = z.number().nonnegative();
const opaqueId = z.string().regex(/^[A-Za-z0-9_.:-]{1,128}$/, "an opaque id");
/** One TDX register of a machine image: 48 bytes in hex. */
const register = z.string().regex(/^[0-9a-f]{96}$/, "a TDX register");
/** The account shard without its workspace; a region this contract does not know is sent as null. */
const shardRegion = regionSchema.nullable();
const shardPlace = { shard_region: shardRegion, shard_index: uintSchema.nullable() };

const ENTRY_ALERTS = [
  z.object({ event: z.literal("settle_in_doubt"), request_id: opaqueId, ...shardPlace, release: word }).strict(),
  z.object({ event: z.literal("delivered_stream_settle_failed"), request_id: opaqueId, ...shardPlace, code: word, amount: uintSchema }).strict(),
  /**
   * An answer above its narrowed hold whose raise did not come, with what was not collected of it, and the money of one
   * that came in after all, under the same request id (docs/holds-raise.md section 5). Added up by the router, which pages
   * past a day's or an hour's limit; the bridge writes them as warnings.
   */
  z.object({ event: z.literal("settle_raise_failed"), request_id: opaqueId, endpoint: opaqueId, uncollected_microusd: uintSchema, reason: word }).strict(),
  z.object({ event: z.literal("settle_raise_recovered"), request_id: opaqueId, endpoint: opaqueId, charged_microusd: uintSchema }).strict(),
  z.object({ event: z.literal("video_settlement_rejected"), job: opaqueId, seconds, code: word }).strict(),
  z.object({ event: z.literal("video_hold_lapsed"), job: opaqueId }).strict(),
  z.object({ event: z.literal("video_release_refused"), job: opaqueId, code: word }).strict(),
  /** A create whose job the store did not take: the hold is released, and a video may come that nobody charges. */
  z.object({ event: z.literal("video_job_unrecorded"), request_id: opaqueId, job: opaqueId }).strict(),
  z.object({ event: z.literal("video_job_conflict"), request_id: opaqueId, job: opaqueId }).strict(),
  z.object({ event: z.literal("video_evidence_invalid"), request_id: opaqueId, endpoint: opaqueId }).strict(),
  z.object({ event: z.literal("cache_scope_echo_mismatch"), upstream_id: opaqueId, endpoint_id: opaqueId, code: word }).strict(),
  /**
   * The bridge keeps no fides evidence: no machine pins until it does (gateway fides-upstream.ts). Said again every 30
   * minutes while it lasts, and closed by being quiet (no `_resolved`: the line that would say it goes through the same
   * bridge, and a reboot forgets it).
   */
  z.object({ event: z.literal("fides_evidence_put_failed"), endpoint_id: opaqueId, error: word }).strict(),
  /**
   * A c8s operator pins a worker image that nobody at Gray has compared with a signed release (lane-verify
   * c8s/known-images.ts). It is accepted. Said once per image by each entry, with the image's published measurements.
   */
  z.object({ event: z.literal("attested_unknown_worker_image"), upstream_id: opaqueId, endpoint_id: opaqueId, mrtd: register, rtmr1: register, rtmr2: register }).strict(),
  /**
   * A c8s upstream's log or a node's policy journal has used `percent` (70, then 90) of a limit past which the verifier
   * refuses it. Said once at each step by each entry.
   */
  z.object({ event: z.literal("attested_upstream_limit_near"), upstream_id: opaqueId, endpoint_id: opaqueId, limit: word, used: uintSchema, max: uintSchema, percent: uintSchema }).strict(),
] as const;

const STACK_ALERTS = [
  z.object({ event: z.literal("lane_stack_check_failed"), alerted_ms: uintSchema }).strict(),
  /** Closes the one above (the router's `_resolved` convention). */
  z.object({ event: z.literal("lane_stack_check_failed_resolved") }).strict(),
] as const;

export const laneAlertSchema = z.discriminatedUnion("event", [...ENTRY_ALERTS, ...STACK_ALERTS]);
export type LaneAlertDto = z.infer<typeof laneAlertSchema>;
export type LaneAlertEvent = LaneAlertDto["event"];

const MEMBERS: ReadonlyMap<string, Readonly<Record<string, z.ZodType>>> = new Map([...ENTRY_ALERTS, ...STACK_ALERTS].map((s) => [s.shape.event.value, s.shape]));
const STACK_EVENTS: ReadonlySet<string> = new Set(STACK_ALERTS.map((s) => s.shape.event.value));

/** Every event the op carries. */
export const LANE_ALERT_EVENTS: readonly string[] = [...MEMBERS.keys()];

/** Whether `event` is a relay stack's own (else an entry's). */
export function isStackAlert(event: LaneAlertEvent): boolean {
  return STACK_EVENTS.has(event);
}

/** The answer: the line was written. Past the key's allowance it is the bridge's `rate_limited` instead. */
export const laneAlertAnswerSchema = z.object({ logged: z.literal(true) }).strict();
export type LaneAlertAnswerDto = z.infer<typeof laneAlertAnswerSchema>;

/**
 * The document of a VM's log line: null when the op does not carry its event, a throw when it does and the line lacks a
 * member. Members of the line outside the document (`level`, `alert_key`) are left out.
 */
export function laneAlertDtoOf(line: Readonly<Record<string, unknown>>): LaneAlertDto | null {
  const members = typeof line.event === "string" ? MEMBERS.get(line.event) : undefined;
  if (members === undefined) return null;
  const document: Record<string, unknown> = {};
  for (const [name, schema] of Object.entries(members)) {
    const said = line[name] ?? null;
    // The shard's codes of a refused settlement are capitals (LG002): as a word they are the same in small letters.
    const value = schema === word && typeof said === "string" ? said.toLowerCase() : said;
    if (schema === word && !(typeof value === "string" && WORD.test(value))) document[name] = UNRECOGNIZED_WORD;
    else if (schema === shardRegion && !shardRegion.safeParse(value).success) document[name] = null;
    else if (typeof value === "number" && schema !== seconds && Number.isSafeInteger(value)) document[name] = BigInt(value);
    else document[name] = value;
  }
  return laneAlertSchema.parse(document);
}
