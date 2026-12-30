/**
 * @gray/request-index: the request index rows on their way from the gateway to PostgreSQL
 * (docs/cloudflare-native.md 4.2: 请求日志索引行 | Queue → PostgreSQL). One narrow row per public
 * request, without content, in table `request_logs` (crates/gray-gateway/src/request_log/store.rs).
 * The gateway seals the content into R2 and the row says where (`content*`); the content never
 * travels in a message.
 *
 * The gateway builds rows with `parseRow` (or as `RequestIndexRow` directly), groups them with
 * `requestIndexMessages` and sends each group of `sendGroups` with one `sendBatch` on its
 * REQUEST_INDEX queue binding. gray-jobs inserts them (workers/jobs/src/request-index.ts): a row
 * already indexed is kept as it is, and a row that a workspace's activity deletion already covers
 * is not stored.
 *
 * Pure code, no `cloudflare:*` import.
 */

import type { TrafficEvidenceWire } from "@gray/control";
import { attemptTtftHolds, ttftMsHolds, type AttemptTtftMs, type RequestTtftMs } from "@gray/perf-metrics";
import {
  type OutputCheck,
  type ToolCallCheck,
  type UsageRefusal,
  isOutputCheck,
  isToolCallCheck,
  withUsageRefusal,
} from "@gray/protocol";

/** The answer checks' words and usage-refusal vocabulary with the row that carries them, for the packages that read a row (@gray/lane-wire). */
export {
  OUTPUT_CHECKS,
  type OutputCheck,
  TOOL_CALL_CHECKS,
  type ToolCallCheck,
  USAGE_COUNTER_NAMES,
  USAGE_REFUSAL_COUNTERS_MAX,
  USAGE_REFUSAL_KINDS,
  isUsageCounterName,
  isUsageRefusalKind,
  normalizeUsageRefusal,
  usageRefusalCountersKey,
  withUsageRefusal,
  type UsageCounterName,
  type UsageRefusal,
  type UsageRefusalKind,
} from "@gray/protocol";

/** What became of a request's content (store.rs ContentStatus). */
export const CONTENT_STATUSES = ["stored", "withheld", "truncated", "failed", "shed"] as const;
/**
 * Why the content is not all there (docs/cloudflare-native/content.md 3.7, the column `content_reason`):
 * the same list as @gray/content's CONTENT_REASONS (the gateway's tests hold the two equal), less
 * `keyless_rate`, which never reaches a row (a request past the keyless limit writes none). `confidential`, with the
 * status `withheld`: a request of the confidential entry, which keeps no request content by design. A consumer must know
 * a reason before a gateway sends it (gray-jobs and the lane bridge refuse a row whose reason they do not know), so the
 * Workers that take `confidential` deploy before the entry release that sends it.
 */
export const CONTENT_REASONS = ["no_recipient", "recipient_invalid", "store", "deadline", "cap", "capture_backpressure", "capture_budget", "isolate_budget", "confidential"] as const;
/** How a request ended (record.rs Outcome). */
export const OUTCOMES = ["completed", "rejected", "failed", "interrupted", "cancelled"] as const;
/** Where it came from (record.rs Origin). */
export const ORIGINS = ["api", "playground"] as const;
/**
 * Why a client got its answer free (record.rs Billing `free_reason`): `usage_missing`, its provider reported
 * no usage for it (GRAY_USAGE_MISSING free, the owner's rule of 2026-10-16); `image_usage_unsplit`, a Gemini
 * image answer whose usage did not count the image apart, under IMAGE_USAGE_UNSPLIT free (release 4);
 * `model_check`, an answer to a ModelTrace probe whose ticket passed every check at the gateway (the model-check
 * workspace's request without one is an ordinary request, refused for want of credit), which nothing books whatever its
 * usage (docs/model-authenticity-workflow.md, "Probes are not billed", decided 2026-11-04; Workers only). A consumer
 * must know a reason before a gateway sends it: gray-jobs and the lane bridge refuse a row whose reason they do not know
 * (docs/cloudflare-native/gateway.md, "Model checks").
 */
export const FREE_REASONS = ["usage_missing", "image_usage_unsplit", "model_check"] as const;

export type ContentStatus = (typeof CONTENT_STATUSES)[number];
export type ContentReason = (typeof CONTENT_REASONS)[number];
export type Outcome = (typeof OUTCOMES)[number];
export type Origin = (typeof ORIGINS)[number];
export type FreeReason = (typeof FREE_REASONS)[number];

/**
 * One row of `request_logs`, column for column (store.rs `insert`): the camelCase names are the
 * snake_case columns. Integers are safe JavaScript integers; null where the column is nullable.
 */
export interface RequestIndexRow {
  readonly id: string;
  readonly createdMs: number;
  readonly finishedMs: number;
  readonly durationMs: number;
  readonly ttfbMs: number | null;
  readonly ttftMs: RequestTtftMs | null;
  readonly origin: Origin;
  readonly method: string;
  readonly path: string;
  readonly protocol: string | null;
  readonly model: string | null;
  readonly stream: boolean | null;
  readonly status: number | null;
  readonly outcome: Outcome;
  readonly errorCode: string | null;
  readonly workspaceId: string | null;
  readonly userId: string | null;
  readonly keyId: string | null;
  readonly authenticated: boolean;
  readonly ledgerRequestId: string | null;
  readonly clientIp: string | null;
  readonly userAgent: string | null;
  readonly client: string | null;
  readonly clientVersion: string | null;
  readonly sessionId: string | null;
  readonly parentSessionId: string | null;
  readonly attempts: number;
  readonly upstreamEndpoint: string | null;
  readonly upstreamStatus: number | null;
  readonly inputTokens: number | null;
  readonly outputTokens: number | null;
  readonly cacheReadTokens: number | null;
  readonly cacheWriteTokens: number | null;
  readonly heldMicrousd: number | null;
  readonly chargedMicrousd: number | null;
  readonly requestBytes: number;
  readonly requestComplete: boolean;
  readonly responseBytes: number;
  readonly responseComplete: boolean;
  readonly contentWithheld: boolean;
  readonly contentStatus: ContentStatus;
  readonly contentKey: string | null;
  readonly contentOffset: number | null;
  readonly contentLength: number | null;
  readonly contentFormat: number | null;
  readonly contentScope: string | null;
  readonly contentMonth: number | null;
  readonly contentGeneration: number | null;
  readonly contentSha256: string | null;
  /** Why the content is not all there; null when it is (or was withheld). Format 2 on. */
  readonly contentReason: ContentReason | null;
  /** The UTC day (yyyymmdd) of the identity that sealed it (content.md 4.3); null without content. Format 2 on. */
  readonly contentKeyPeriod: number | null;
  readonly bodyReadMs: number | null;
  readonly toolCount: number | null;
  /** Why the client got its answer free; null when it was charged, released or refused (workers/db/migrations/0020). */
  readonly freeReason?: FreeReason | null;
  readonly turnStart: boolean | null;
  readonly toolCalls: number | null;
  readonly toolNames: readonly string[] | null;
  readonly reasoningTokens: number | null;
  /**
   * The relay account of a stack relay's request (S27; workers/db/migrations/0029_lane_stack.sql): opaque,
   * from egress's feed; null on every other row, and absent from a row of a gateway before it.
   */
  readonly relayAccountId?: string | null;
  /**
   * The input side and the output side of `chargedMicrousd` when the charge is billed by tokens (gray-ledger
   * `usage_cost`: uncached, image and audio input, cache reads and both cache writes rounded up together; output
   * rounded up on its own): both set or both null, and their sum is `chargedMicrousd`. Null on a row not charged, on a
   * charge billed by units, and absent from a row of a gateway before them (workers/db/migrations/0072;
   * docs/effective-prices.md).
   */
  readonly chargedInputMicrousd?: number | null;
  readonly chargedOutputMicrousd?: number | null;
  /**
   * The API of the route the final attempt went to when it is not `protocol`, the client's (a translated request, or
   * a client API a route of another API serves, as a Gemini client's image request on an image route); null
   * otherwise, so the route's API is `upstreamProtocol ?? protocol`, and a value does not by itself say "translated". The TEE lane's rows carry it, which they
   * do not `routes`. Absent from a row of a gateway before it (0076).
   */
  readonly upstreamProtocol?: string | null;
  /**
   * Not a column: a stack relay's vendor attempts for this request (S43,
   * docs/confidential-lane-supply-implementation.md), which gray-jobs writes to `lane_stack_traces` and adds to
   * `lane_stack_attempts` for the rows it inserts; absent from every other row. The lane bridge's schema holds it to
   * its closed words (`@gray/lane-wire` stack-trace.ts); here it is read for its shape only.
   */
  readonly stackTrace?: StackTrace;
  /**
   * Not a column: the routes the request's attempts went to, for the provider route view's activity
   * (workers/db/migrations/0026_route_activity.sql). Absent from a row of an older gateway, or of the TEE
   * lane: the consumer then takes the final route from `upstreamEndpoint`, `model` and `protocol`. A
   * consumer that predates it reads the columns only and leaves it (see `REQUEST_INDEX_FORMAT`).
   */
  readonly routes?: readonly RouteActivity[];
  /**
   * Not a column: each model the request was admitted for and when its hold was taken (the server's
   * `request` event `accepted`, one for each model admitted), counted in the route view's demand; empty
   * when nothing was admitted. Absent as `routes` is: then `model` at `createdMs` when it held.
   */
  readonly admitted?: readonly Admitted[];
  /**
   * The column `route_attempts` (snake_case keys there; not in `COLUMNS`, whose kinds have no JSON), not `attempts`,
   * which counts them: each attempt the request sent to a route, in order, with its two answer checks
   * (docs/error-rates.md, r14), which gray-jobs writes (workers/db/migrations/0079) for the error rates' route-by-hour
   * sums. Unlike `routes` the TEE lane's rows carry it (closed words only:
   * `@gray/lane-wire` holds them to `RouteAttempt` exactly). Absent from a row of a gateway before it: the row is
   * indexed and counts in no error rate. One this consumer cannot read is left out, never refusing the row.
   */
  readonly routeAttempts?: readonly RouteAttempt[];
  /**
   * The column `routing` (workers/db/migrations/0101; docs/utility-routing-reads.md "Request routing evidence"), not in
   * `COLUMNS`, whose kinds have no JSON: how the request was routed, the JSON object the gateway builds (@gray/routing
   * `RequestRoutingRecord`, its format `v` 1), which gray-jobs writes as it came. Absent from a row of a request that did
   * not reach routing, and of a gateway before it; one this consumer cannot read is left out, never refusing the row.
   */
  readonly routing?: RoutingColumn;
  /**
   * The columns `entry_node` and `entry_region` (workers/db/migrations/0110; docs/design/request-logs.md "The serving
   * entry"): the gateway that served and indexed the request, and its region, both or neither (`entryPairOf`). Null or
   * absent on a row of a gateway before them, and on one whose pair this consumer cannot read (`parseRow` drops the
   * pair, never the row). Recorded only: no routing reads them.
   */
  readonly entryNode?: EntryNode | null;
  readonly entryRegion?: EntryRegion | null;
  /**
   * Private pool id (`request_logs.private_pool_id`, migration 0169) when the request
   * routed through a private rate overlay; null/absent for public requests.
   */
  readonly privatePoolId?: string | null;
  /**
   * Closed settlement mode tag (`request_logs.settlement_mode`, migration 0171).
   * Absent on older rows (normalized by `parseRow` / `RequestIndexSettlementPolicy`).
   */
  readonly settlementMode?: string;
  /**
   * Positive monotonic tariff version (`request_logs.clearing_version`, migration 0171);
   * null/absent when not applicable.
   */
  readonly clearingVersion?: number | null;
  /**
   * Single pricing instant captured once at admission start (`request_logs.priced_at_ms`, Unix ms);
   * null/absent on pre-admission refusals and rows written by gateways before time-of-day pricing.
   */
  readonly pricedAtMs?: number | null;
}

export type RequestIndexSettlementNormalization =
  | { readonly ok: true; readonly settlementMode: string }
  | { readonly ok: false; readonly field: string; readonly message: string };

/**
 * Optional pluggable settlement-mode normalizer/validator for `parseRow`.
 * When omitted, non-public `settlementMode` values and non-null `clearingVersion` fail closed.
 */
export interface RequestIndexSettlementPolicy {
  readonly normalizeRow: (input: {
    readonly rawSettlementMode: unknown;
    readonly privatePoolId: string | null;
    readonly clearingVersion: number | null;
  }) => RequestIndexSettlementNormalization;
}

export interface ParseRowOptions {
  readonly settlementPolicy?: RequestIndexSettlementPolicy;
}

/** An entry replica's index: LANE_REPLICA is a whole number from 1 to 16 (gateway lane/entry-role.ts `laneReplicaIndex`). */
export type EntryReplica = 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 | 16;
/** The most replicas an entry has (@gray/lane-wire `ENTRY_REPLICA_MAX`, which this package cannot import). */
const REPLICAS = 16;

/**
 * A request's serving entry (docs/design/request-logs.md "The serving entry"): a TEE entry replica by its validated
 * index (`tee:1` to `tee:16`), a TEE entry without one (`tee:single`, never folded into `tee:1`), or a Workers gateway
 * by its Cloudflare data center (`cf:` and three upper-case letters, `cf:unknown` without a readable one). Never a host
 * name, an address, a VM id or a value the caller sent.
 */
export type EntryNode = `cf:${string}` | `tee:${EntryReplica}` | "tee:single";

/** The TEE's seventeen node words: the only ones a lane row may carry (@gray/lane-wire). */
export const TEE_ENTRY_NODES: readonly EntryNode[] = Object.freeze([...Array.from({ length: REPLICAS }, (_, i) => `tee:${i + 1}` as EntryNode), "tee:single"]);

/** A Workers gateway's node word: `cf:` and a data center's three upper-case letters, or `cf:unknown`. */
const WORKER_ENTRY_NODE = /^cf:(?:[A-Z]{3}|unknown)$/;

/**
 * The entry's region: a word of the location vocabulary (@gray/config `LOCATION_HINTS`, the gateway's tests hold the two
 * equal) or `unknown`, the node recorded and its region in no inventory (gateway entry-location.ts).
 */
export const ENTRY_REGIONS = Object.freeze(["wnam", "enam", "sam", "weur", "eeur", "apac", "apac-ne", "apac-se", "oc", "afr", "me", "unknown"] as const);
export type EntryRegion = (typeof ENTRY_REGIONS)[number];

/** Where a request was served: its entry's node and that node's region. */
export interface ServingEntry {
  readonly node: EntryNode;
  readonly region: EntryRegion;
}

const TEE_NODES: ReadonlySet<unknown> = new Set(TEE_ENTRY_NODES);

/** Whether `v` is a node word of a TEE entry (`TEE_ENTRY_NODES`) or of a Workers gateway (`WORKER_ENTRY_NODE`). */
const isEntryNode = (v: unknown): v is EntryNode => TEE_NODES.has(v) || (typeof v === "string" && WORKER_ENTRY_NODE.test(v));
/** Whether `v` is one of the TEE's seventeen node words, the only ones a lane row carries. */
export const isTeeEntryNode = (v: unknown): v is EntryNode => TEE_NODES.has(v);
export const isEntryRegion = (v: unknown): v is EntryRegion => (ENTRY_REGIONS as readonly unknown[]).includes(v);

/**
 * A row's raw pair as one value: the entry when both are a node word and a region word; `null` when neither is there
 * (null or absent: a gateway before them); `"invalid"` for anything else (one of the two, free text, a code off its
 * form, a replica off 1 to 16).
 */
function entryPairOf(node: unknown, region: unknown): ServingEntry | null | "invalid" {
  const absent = (v: unknown) => v === null || v === undefined;
  if (absent(node) && absent(region)) return null;
  return isEntryNode(node) && isEntryRegion(region) ? { node, region } : "invalid";
}

/** The pair's two members, handled apart from the column loop (`parseRow`). */
const ENTRY_KEYS: ReadonlySet<string> = new Set(["entryNode", "entryRegion"]);

/** A routing record as a row carries it: a JSON object of format 1 (`v`), read for its format alone. */
export type RoutingColumn = object;

/** The routing record's format this consumer writes (@gray/routing `REQUEST_ROUTING_VERSION`). */
const ROUTING_COLUMN_FORMAT = 1;

/**
 * Closed set of qualifying `$0` early-disconnect classes counted by the per-key ratio throttle
 * (`@gray/account` `FREE_DISCONNECT_CLASSES`; gateway tests hold the two equal). Persisted on
 * `request_logs.route_attempts` as `free_disconnect_class` (#1691 / Z26) so ops can audit every
 * unbilled disconnect by class.
 */
export const FREE_DISCONNECT_CLASSES = Object.freeze(["stack_peer", "model_api_stream", "buffered_delivering", "stack_peer_unanswered", "model_api_unanswered"] as const);
export type FreeDisconnectClass = (typeof FREE_DISCONNECT_CLASSES)[number];

const FREE_DISCONNECT_CLASS_SET: ReadonlySet<unknown> = new Set(FREE_DISCONNECT_CLASSES);
export const isFreeDisconnectClass = (v: unknown): v is FreeDisconnectClass => FREE_DISCONNECT_CLASS_SET.has(v);

/**
 * Closed set of attempt usage notes persisted in `request_logs.route_attempts` as `usage_note`:
 * why Gray counted or billed an attempt's usage beyond the upstream's raw counters (for example
 * `partial_estimated_input` when a client left a streamed request before usage arrived and Gray
 * counted the input itself, or `image_usage_unsplit` when a Gemini image answer omitted an IMAGE split).
 */
export const ATTEMPT_USAGE_NOTES = Object.freeze([
  "image_usage_unsplit",
  "partial_estimated_input",
  "partial_estimated_output",
  "partial_estimated_input_output",
] as const);
export type AttemptUsageNote = (typeof ATTEMPT_USAGE_NOTES)[number];

const ATTEMPT_USAGE_NOTE_SET: ReadonlySet<unknown> = new Set(ATTEMPT_USAGE_NOTES);
export const isAttemptUsageNote = (v: unknown): v is AttemptUsageNote => ATTEMPT_USAGE_NOTE_SET.has(v);

/** `{ usageNote }` when `v` is in `ATTEMPT_USAGE_NOTES`, else nothing: unknown values are left out alone. */
export function withUsageNote(v: unknown): { readonly usageNote?: AttemptUsageNote } {
  return isAttemptUsageNote(v) ? { usageNote: v } : {};
}

/**
 * The class of an attempt's failure (record.rs Attempt `retry_class`, main's retry::Class; docs/api-errors.md,
 * Retries): the gateway's AttemptRecord `retryClass` and a row's `routeAttempts` share these words.
 */
export const RETRY_CLASSES = ["connect", "transport", "timeout", "server_error", "throttled", "credential", "route_fault", "account_request", "refusal", "final_refusal", "answer_defect", "no_image"] as const;
export type RetryClass = (typeof RETRY_CLASSES)[number];

/**
 * One attempt a request sent to a route (r14): the route as `RouteActivity` keys it (endpoint, the attempt's model,
 * the protocol it was sent in), whether it served the answer, the class of its failure (null when it served, or when
 * no class applies) and its two answer checks (@gray/protocol `AnswerChecks`: null where it is not counted). An
 * attempt Gray never sent (`rejected`, `not_dispatched`) is not listed, as `routeActivity` leaves it out. No code
 * or free text: these fields and nothing else, as they leave the TEE.
 */
export interface RouteAttempt {
  readonly endpointId: string;
  readonly model: string;
  readonly protocol: string;
  readonly served: boolean;
  readonly retryClass: RetryClass | null;
  readonly toolCallCheck: ToolCallCheck | null;
  readonly outputCheck: OutputCheck | null;
  /**
   * r15 (docs/live-speed.md): the attempt's measures, each its ranking sample's (the gateway's `OutcomeMeasure`, the
   * server's `Observation`) and each absent when it has none, so an attempt of a gateway before them and one without
   * them are alike: how it counted for its route (`SUPPLIER_OUTCOMES`; absent: not counted), whether it was a streaming
   * attempt (its upstream's form, not its rank key's: a buffered request whose upstream streamed is one), its own time
   * to first token (a stream's first content since the attempt started), how long it took from its start to its end (a
   * stream's: the answer's end), and the output tokens its output speed counts: those it was charged, reasoning
   * included, on a text answer whose tokens all came after its first content or that had none (absent when it was not
   * charged, or its speed cannot be told from it: image or audio output, reasoning before its first content;
   * docs/live-speed.md "Output tokens and reasoning"). A model API's attempt (embeddings, rerank, image, audio, video;
   * apis/hold.ts) may carry the output tokens it was charged, but it has no time to first token and its category
   * (`performanceCategory`) reads no tokens: it adds no tokens and no decode time to any rollup. Within
   * `ATTEMPT_MEASURE_MAX_MS` and `ATTEMPT_MEASURE_MAX_OUTPUT_TOKENS`, the time to first token no later than the end
   * (`attemptMeasuresHold`), or none of the five.
   */
  readonly supplierOutcome?: SupplierOutcome;
  readonly streamed?: boolean;
  readonly ttftMs?: AttemptTtftMs;
  readonly durationMs?: number;
  readonly outputTokens?: number;
  /**
   * Whether the attempt was in its session (docs/utility-routing.md "The long record"): its route was the session's
   * established provider when it opened, the fifth member of the measure its release gives its endpoint shard (false for
   * a recovery probe's or trial's permit, which its root counts outside every session). What a `rate_limited` outcome
   * counts as, by @gray/perf-metrics `availabilityOutcome`: a failure in session, nothing outside. One of the measures,
   * dropped with them; absent from a gateway's attempt before it, and then outside every session.
   */
  readonly inSession?: boolean;
  /**
   * The confidential entry's (2026-11-23, docs/design/one-address.md "Provider defects at the entry"): whether the
   * attempt failed on its provider's answer, true exactly where a gateway that keeps traffic evidence notes
   * `provider_failure` for it, false on the entry's every other attempt. gray-jobs writes that evidence from it. Absent
   * from a row of the API Worker, which sends the evidence itself, and from one of an entry, or through a bridge, before it.
   */
  readonly providerFailure?: boolean;
  /**
   * r25 (docs/live-speed.md): the complete images an image attempt delivered, a whole number from 1 to
   * `ATTEMPT_DELIVERED_IMAGES_MAX`, only on the image APIs (`open_ai_image_generations`, `open_ai_image_edits`) and only
   * on the attempt that served once its answer was delivered. Its own member, like `providerFailure`, not one of the
   * five measures: a count out of range is left out alone. Absent from every other attempt and from a row of a gateway
   * before it.
   */
  readonly deliveredImages?: number;
  /**
   * r29 (docs/live-speed.md "The estimate on the record"): a buffered text attempt's route estimate as routing had it when
   * the request was ranked, the TTFT p50 in whole ms (at least 1) and the output rate in tok/s to one decimal (at least
   * 0.1), each absent where routing had none (@gray/perf-metrics `recordedEstimate`). Only on an attempt of a text API
   * whose upstream answered buffered (`streamed` false), each on its own (`attemptEstimatesOf`); gray-jobs adds them to
   * the attempt's hour. The only route numbers an entry adds to an attempt for them; absent from a gateway before them.
   */
  readonly estimatedTtftP50Ms?: number;
  readonly estimatedOutputTps?: number;
  /**
   * Optional canonical closed-list `not_dialed` / attempt code (`@gray/lane-wire` `ROUTE_ATTEMPT_CODES`),
   * never free text: coerced to `"unknown"` when outside the closed token set, omitted when absent.
   */
  readonly code?: string;
  /** The HTTP error status the relay's container answered (`400..599`) when `code === "relay_error_status"`; the same-4xx rule (performance.ts, N4) reads 4xx alone. */
  readonly relayStatus?: number;
  /**
   * The form of a pre-dial decline (`code === "relay_declined"`), as the relay's container answered it
   * (`@gray/lane-wire` `end.decline_status`): 503 for `relay_declined`, 429 for `stack_account_cooling` (accounts
   * cooling). Absent where the stack VM did not send it, on a decline egress held (`end.decline_held`, #2084), and from a
   * gateway before it. The declining-route read (@gray/snapshot declining.ts) counts no 429 form.
   */
  readonly declineStatus?: number;
  /**
   * Which layer turned a stack relay's declined token count away (`ATTEMPT_DECLINERS`): `egress`, which refused a call
   * the relay made; `container`, the relay's software, which declined without asking egress; `unknown`, where the stack
   * VM sent no trace to tell. On a count's decline alone; absent on every other attempt and from an entry before it.
   */
  readonly declinedBy?: AttemptDecliner;
  /**
   * True when the dispatcher checked and admitted this request against a non-empty `accepted_clients`
   * allowlist on this route (B2). Omitted on unrestricted routes and pre-filter entries.
   */
  readonly clientAdmitted?: boolean;
  /**
   * Qualifying `$0` early-disconnect class (`FREE_DISCONNECT_CLASSES`), persisted in
   * `request_logs.route_attempts` as `free_disconnect_class` (#1691 / Z26). Omitted on billed
   * requests and non-qualifying releases.
   */
  readonly freeDisconnectClass?: FreeDisconnectClass;
  /**
   * A stack relay's account fault (design-vendor-reset-blast-radius.md): the attempt's last vendor call went through its
   * account's proxy and was reset before any answer while the relay's stack VM reported another account of the route
   * free. How many of the route's latest `ATTEMPT_ACCOUNT_FAULTS_MAX` attempts on the entry's isolate were such, this one
   * included (1 to `ATTEMPT_ACCOUNT_FAULTS_MAX`): above @gray/routing `ACCOUNT_FAULT_GUARD_MAX` the route's breaker
   * counted it (`supplierOutcome` present), else nothing of the route did. Absent on every other attempt and from a
   * gateway before it.
   */
  readonly accountFaults?: number;
  /**
   * Whether the attempt went to a verified attested upstream with a matching pinned leaf.
   * Absent on non-attested routes and pre-upgrade entries.
   */
  readonly upstreamVerified?: boolean;
  /**
   * Content-addressed SHA-256 session ID (64 lowercase hex digits) of the verified `c8s-session/1`
   * document for this attempt. Present only when `upstreamVerified === true`.
   */
  readonly attestedSessionId?: string;
  /**
   * Closed-list usage note (`ATTEMPT_USAGE_NOTES`), persisted in `request_logs.route_attempts` as
   * `usage_note`, when Gray counted or billed usage beyond raw upstream counters. Absent otherwise
   * and from a gateway before it.
   */
  readonly usageNote?: AttemptUsageNote;
  /**
   * Closed-vocabulary `billing_usage_invalid` reason and allowlisted API counter names (`UsageRefusal`),
   * persisted in `request_logs.route_attempts` as `usage_refusal` and aggregated into `usage_refusal_hours`
   * for the supplier console. Zero customer content and zero token counts. Absent otherwise and from a
   * gateway before it.
   */
  readonly usageRefusal?: UsageRefusal;
  /**
   * Closed-list outcome of the entry's `GET /v1/peer/attempts/<rid>` follow-up (`PEER_FOLLOW_UP_OUTCOMES`),
   * persisted in `request_logs.route_attempts` as `peer_follow_up`, when a stack peer attempt ended without
   * `end` and the entry asked the stack VM whether a vendor was dialed. Absent otherwise and from a gateway before it.
   */
  readonly peerFollowUp?: PeerFollowUpOutcome;
  /**
   * The attempt tells its route's availability/uptime and declining-route runs nothing: either a ModelTrace fingerprint
   * probe (docs/model-authenticity-workflow.md "Which check it is") or a customer-pinned request (2026-12-23
   * anti-griefing). The hourly rollup (`attemptObservations`) and declining-route read (@gray/snapshot `declining.ts`)
   * skip it. Early-recheck suppression for fingerprint probes is carried separately by `noRecheck` so customer-pinned
   * 401/402/403/404 refusals still trigger early rechecks. Absent from every other attempt and from a gateway before it.
   */
  readonly healthExempt?: true;
  /**
   * Suppresses early-recheck and traffic-evidence signals (`rowDefects`, `rowDefect`, `permanentRefusals` in
   * `workers/jobs/src/traffic-evidence.ts`) for ModelTrace fingerprint probes alone. Never set on customer-pinned
   * requests (which keep early rechecks on permanent 401/402/403/404 refusals). Absent otherwise.
   */
  readonly noRecheck?: true;
}

/**
 * The window of `RouteAttempt.accountFaults`: @gray/routing `ACCOUNT_FAULT_GUARD_WINDOW`, the route's latest attempts the
 * account-fault guard reads (gateway test/stack-not-dialed-peer-failed.test.ts holds the two equal).
 */
export const ATTEMPT_ACCOUNT_FAULTS_MAX = 10;

/** An attempt's `accountFaults` as a row keeps it: a whole number from 1 to `ATTEMPT_ACCOUNT_FAULTS_MAX`, else none. */
export function accountFaultsOf(n: unknown): number | undefined {
  return typeof n === "number" && Number.isInteger(n) && n >= 1 && n <= ATTEMPT_ACCOUNT_FAULTS_MAX ? n : undefined;
}

/** `{ accountFaults }` when `n` is one (`accountFaultsOf`), else nothing: a count that does not hold is left out alone. */
export function withAccountFaults(n: unknown): { readonly accountFaults?: number } {
  const held = accountFaultsOf(n);
  return held === undefined ? {} : { accountFaults: held };
}

/** The most images an image attempt may say it delivered: the images API's largest `n` (@gray/media images.ts `MAX_N`). */
export const ATTEMPT_DELIVERED_IMAGES_MAX = 10;

/** The APIs whose served attempt says how many images it delivered (`RouteAttempt.deliveredImages`). */
export const IMAGE_PROTOCOLS: readonly string[] = Object.freeze(["open_ai_image_generations", "open_ai_image_edits"]);

/**
 * An attempt's `deliveredImages` as a row keeps it (r25): a whole number from 1 to `ATTEMPT_DELIVERED_IMAGES_MAX` on a
 * served attempt of an image API, else none. The gateway's projection, the lane's wire and gray-jobs' parse each keep
 * the count by this, so a count that does not hold is left out alone, never the attempt, its measures or the list.
 */
export function deliveredImagesOf(a: { readonly protocol?: unknown; readonly served?: unknown; readonly deliveredImages?: unknown }): number | undefined {
  const n = a.deliveredImages;
  if (typeof n !== "number" || !Number.isInteger(n) || n < 1 || n > ATTEMPT_DELIVERED_IMAGES_MAX) return undefined;
  return a.served === true && IMAGE_PROTOCOLS.includes(a.protocol as string) ? n : undefined;
}

/** The text APIs (@gray/request-index/performance `performanceCategory`): an attempt of one is streamed or buffered text by its upstream's form. */
export const TEXT_PROTOCOLS: ReadonlySet<string> = new Set(["open_ai_chat", "open_ai_responses", "anthropic_messages", "gemini", "system_one"]);

/** The highest rate a recorded estimate may say, in tok/s. */
export const ATTEMPT_ESTIMATE_MAX_TPS = 1_000_000;

/** Whether `v` is a recorded TTFT estimate: a whole number of ms from 1 to `ATTEMPT_MEASURE_MAX_MS`. */
const recordedTtft = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 1 && v <= ATTEMPT_MEASURE_MAX_MS;
/** Whether `v` is a recorded rate estimate: tok/s to one decimal, from 0.1 to `ATTEMPT_ESTIMATE_MAX_TPS`. */
const recordedTps = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v) && v >= 0.1 && v <= ATTEMPT_ESTIMATE_MAX_TPS && Math.round(v * 10) / 10 === v;

/**
 * The recorded estimates of an attempt of `protocol` whose upstream's form was `streamed` (its measures'), as a row keeps
 * them (r29): only for a text API answered buffered, each when it is a recorded figure, anything else left out alone.
 * The gateway's writers, the entry's wire and gray-jobs' parser all keep them by this.
 */
export function attemptEstimatesOf(protocol: string, streamed: boolean | undefined, o: { readonly estimatedTtftP50Ms?: unknown; readonly estimatedOutputTps?: unknown }): Pick<RouteAttempt, "estimatedTtftP50Ms" | "estimatedOutputTps"> {
  if (streamed !== false || !TEXT_PROTOCOLS.has(protocol)) return {};
  return {
    ...(recordedTtft(o.estimatedTtftP50Ms) ? { estimatedTtftP50Ms: o.estimatedTtftP50Ms } : {}),
    ...(recordedTps(o.estimatedOutputTps) ? { estimatedOutputTps: o.estimatedOutputTps } : {}),
  };
}

/**
 * How an attempt counted for its route in the end (r15, docs/live-speed.md; the server's answer_checks.rs
 * `SupplierOutcome`): the ranking sample's view of it, a refusal counted as a failure once another attempt served the
 * request included. `success` (a free delivery too); `failure`, the supplier's (timeout, upstream error, invalid
 * response); `rate_limited`, which the response success figure leaves out.
 */
export const SUPPLIER_OUTCOMES = ["success", "failure", "rate_limited"] as const;
export type SupplierOutcome = (typeof SUPPLIER_OUTCOMES)[number];
export const isSupplierOutcome = (v: unknown): v is SupplierOutcome => (SUPPLIER_OUTCOMES as readonly unknown[]).includes(v);

/** The most an attempt's `ttftMs` or `durationMs` may say (24 hours), and the most `outputTokens` (answer_checks.rs). */
export const ATTEMPT_MEASURE_MAX_MS = 86_400_000;
export const ATTEMPT_MEASURE_MAX_OUTPUT_TOKENS = 10_000_000;

/** The five measures of a `RouteAttempt`, by name: what a list keeps all of or none of. */
export const ATTEMPT_MEASURES = ["supplierOutcome", "streamed", "ttftMs", "durationMs", "outputTokens"] as const satisfies readonly (keyof RouteAttempt)[];
/** The five measures and whether the attempt was in its session (`inSession`), kept with them. */
export type AttemptMeasures = Pick<RouteAttempt, (typeof ATTEMPT_MEASURES)[number] | "inSession">;

/**
 * Whether an attempt's measures hold (the server's `RouteAttempt::measures_hold`): each a word of its kind, each time a
 * safe integer from 0 to `ATTEMPT_MEASURE_MAX_MS`, the tokens from 0 to `ATTEMPT_MEASURE_MAX_OUTPUT_TOKENS`, the time to
 * first token no later than the end. Absent members hold.
 */
export function attemptMeasuresHold(m: { readonly [K in keyof AttemptMeasures]?: unknown }): boolean {
  const count = (v: unknown, max: number) => v === undefined || (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= max);
  if (m.supplierOutcome !== undefined && !isSupplierOutcome(m.supplierOutcome)) return false;
  if (m.streamed !== undefined && typeof m.streamed !== "boolean") return false;
  if (!count(m.ttftMs, ATTEMPT_MEASURE_MAX_MS) || !count(m.durationMs, ATTEMPT_MEASURE_MAX_MS) || !count(m.outputTokens, ATTEMPT_MEASURE_MAX_OUTPUT_TOKENS)) return false;
  // The one rule of an attempt's time to first token (@gray/perf-metrics `attemptTtftHolds`), where the attempt says its duration.
  return m.ttftMs === undefined || m.durationMs === undefined || attemptTtftHolds(m.ttftMs, m.durationMs as number);
}

/**
 * What a writer hands `attemptMeasuresOf`: the five measures and `inSession`, each by name. Every member is required
 * (say `undefined` or `null` for one that is not there), so a dictionary, a value read from JSON, and an object whose
 * type leaves a member out are no argument: the time to first token comes in only as the `AttemptTtftMs` it was measured
 * as, through this one member. A reader of a row or a wire document reads unknown keys itself and checks them
 * (`parseRouteAttempts` here, @gray/lane-wire `routeAttemptOf`).
 */
export interface AttemptMeasuresGiven {
  readonly supplierOutcome: SupplierOutcome | null | undefined;
  readonly streamed: boolean | null | undefined;
  readonly ttftMs: AttemptTtftMs | null | undefined;
  readonly durationMs: number | null | undefined;
  readonly outputTokens: number | null | undefined;
  readonly inSession: boolean | null | undefined;
}

/**
 * The measures a writer gives that are there (a member null or undefined is not), all of them when they hold, else none;
 * with them `inSession` when it is a boolean (anything else leaves it out, never the measures). It reads the six named
 * members and nothing else of its argument.
 */
export function attemptMeasuresOf(given: AttemptMeasuresGiven): AttemptMeasures {
  const { supplierOutcome, streamed, ttftMs, durationMs, outputTokens, inSession } = given;
  const present: AttemptMeasures = {
    ...(supplierOutcome === undefined || supplierOutcome === null ? {} : { supplierOutcome }),
    ...(streamed === undefined || streamed === null ? {} : { streamed }),
    ...(ttftMs === undefined || ttftMs === null ? {} : { ttftMs }),
    ...(durationMs === undefined || durationMs === null ? {} : { durationMs }),
    ...(outputTokens === undefined || outputTokens === null ? {} : { outputTokens }),
  };
  if (!attemptMeasuresHold(present)) return {};
  return typeof inSession === "boolean" ? { ...present, inSession } : present;
}

/**
 * The measures an attempt read from a queue row says, as `attemptMeasuresOf` keeps a writer's: all of them when they
 * hold (`attemptMeasuresHold`), else none. The only reader of measures by unknown key in this package, and not exported:
 * what it returns was checked member by member, so its time to first token is one again.
 */
function measuresFrom(o: Record<string, unknown>): AttemptMeasures {
  const present = Object.fromEntries(ATTEMPT_MEASURES.flatMap((k) => (o[k] === undefined || o[k] === null ? [] : [[k, o[k]]])));
  if (!attemptMeasuresHold(present)) return {};
  return typeof o.inSession === "boolean" ? { ...(present as AttemptMeasures), inSession: o.inSession } : (present as AttemptMeasures);
}

/** The most attempts one row carries, the latest kept, as `MAX_ROW_ROUTES`. */
export const MAX_ROW_ATTEMPTS = 64;

/**
 * One route a request's attempts went to, as the server's `route_attempt` telemetry events key it
 * (inference.rs `emit_event`): the endpoint, the model the attempt was for and the protocol it was sent in
 * (the route's: the admission's protocol, the upstream's for a translated request). When
 * the last attempt Gray sent there ended (the server's statuses success, error, cancelled and inconclusive),
 * and when the last that served ended (success); null when none did.
 */
export interface RouteActivity {
  readonly endpointId: string;
  readonly model: string;
  readonly protocol: string;
  readonly lastMs: number;
  readonly successMs: number | null;
  /**
   * When the last attempt whose failure the words of its message decided, not a code, ended there (the attempt's
   * `legacy_text`; workers/db/migrations/0036_route_legacy_text.sql); null when none did. Absent from a row of a
   * gateway before it.
   */
  readonly legacyTextMs?: number | null;
}

/** The most routes one row carries: a request tries at most a few dozen (the routing plan's attempts). */
export const MAX_ROW_ROUTES = 64;

/** One model a request was admitted for, and when (`RequestIndexRow.admitted`). */
export interface Admitted {
  readonly model: string;
  readonly atMs: number;
}

/** The most admissions one row carries: one per model it lists, at most @gray/protocol MAX_MODELS (model_fallbacks.rs). */
export const MAX_ROW_ADMISSIONS = 4;

/**
 * One vendor call a stack relay's container made for the request through egress (S43): the account and proxy it went
 * through, how it ended (`class`, `@gray/lane-wire` STACK_ATTEMPT_CLASSES), egress's refusal code, the vendor's status
 * and error code, egress's end reason, the bytes of the answer, and times in ms from the request's start.
 */
export interface StackTraceAttempt {
  readonly n: number;
  readonly account_id: string | null;
  readonly proxy_id: string | null;
  readonly class: string;
  readonly code: string | null;
  readonly status: number | null;
  readonly vendor_code: string | null;
  readonly end: string | null;
  readonly bytes: number | null;
  readonly at_ms: number;
  readonly first_byte_ms: number | null;
  readonly ms: number | null;
  /**
   * Whether the call went out on a connection that had carried one before: what tells a `vendor_reset` of a connection
   * that died idle from one of a new connection. Absent for a call that got no connection, and from a stack VM or an
   * entry before 2026-12-13.
   */
  readonly conn_reused?: boolean;
}

/** One call of the entry to the relay's container (one InferenceRun attempt), with the vendor attempts it made. */
export interface StackTraceCall {
  readonly endpoint_id: string;
  readonly upstream_model: string;
  readonly at_ms: number;
  /** Why the call's answer was not released (`StackFault`), or null. */
  readonly fault: { readonly by: string; readonly why: string } | null;
  readonly attempts: readonly StackTraceAttempt[];
}

/** A stack relay's request trace (S43): no rid, no receipt id, no content. */
export interface StackTrace {
  readonly relay_id: string;
  readonly truncated: boolean;
  readonly calls: readonly StackTraceCall[];
}

/** S43's bounds: at most 8 calls of at most 8 attempts each. */
export const MAX_TRACE_CALLS = 8;
export const MAX_TRACE_ATTEMPTS = 8;

/**
 * One queue message. Format 2 adds `contentReason` and `contentKeyPeriod` to each row (GRC3 content,
 * docs/cloudflare-native/content.md 3.7); the consumer takes format 1 too, those two columns null.
 */
export interface RequestIndexMessage {
  readonly format: 1 | 2;
  readonly rows: readonly RequestIndexRow[];
  /**
   * What the request showed about the mappings that served it (@gray/control `TrafficEvidenceWire`, the server's
   * traffic_evidence.rs), which gray-jobs writes where the console's evidence schedule reads it; absent when it
   * showed nothing. Optional, so a consumer that does not read it still indexes the rows.
   */
  readonly evidence?: TrafficEvidenceWire;
  /**
   * r25: the video jobs the lane bridge saw complete (`VideoCompletion`), at most `MAX_MESSAGE_VIDEO_COMPLETIONS`, each
   * added once to its route's video time per second by gray-jobs; a message of the bridge's job object carries one and
   * no row (`rows: []`). Optional, so a consumer that does not read it still indexes the rows.
   */
  readonly videoCompletions?: readonly VideoCompletion[];
}

/**
 * One video job the lane bridge saw complete (r25, docs/live-speed.md), from its job record
 * (@gray/lane-wire video-jobs): its id (Gray's, `video_` and 32 hex), the record's tenant, the request's arrival where
 * the record carries it (null otherwise; the population checks read it), the route that took the create (endpoint and
 * model, the API `open_ai_videos`), when the create was sent (the record's `created_at_ms`, the entry's clock), when
 * the bridge first saw the job complete (`completed_at_ms`, the job object's clock) and the whole seconds billed for it
 * (`seconds_billed`, at least 1). No content and no customer id but the workspace's.
 */
export interface VideoCompletion {
  readonly jobId: string;
  readonly workspaceId: string;
  readonly requestAtMs: number | null;
  readonly endpointId: string;
  readonly model: string;
  readonly submittedAtMs: number;
  readonly completedAtMs: number;
  readonly videoSeconds: number;
}

/** The most video completions one message carries. */
export const MAX_MESSAGE_VIDEO_COMPLETIONS = 64;

/**
 * The format the gateway sends. A row's `routes` and `admitted` are optional fields of format 2, not a
 * format of their own: a consumer refuses a format it does not know (gray-jobs acks such a message as
 * malformed, and its rows are lost), and every consumer reads a row's columns only, so a gateway that sends
 * them and a gray-jobs that predates them (one rolled back, or deployed after the gateway) still index
 * every row.
 */
export const REQUEST_INDEX_FORMAT = 2;

export class InvalidRow extends Error {
  readonly field: string;
  constructor(field: string, why: string) {
    super(`${field}: ${why}`);
    this.name = "InvalidRow";
    this.field = field;
  }
}

/**
 * PostgreSQL text cannot hold NUL, and the jsonb the rows travel in (jsonb_to_recordset) refuses a
 * lone surrogate as well ("Unicode low surrogate must follow a high surrogate"). A client can put a
 * NUL in what it sends (a model name in a JSON body, an upstream error code), and a string cut in the
 * middle of a pair leaves a lone surrogate, so both become U+FFFD, as store.rs `text` does for NUL;
 * String.prototype.toWellFormed (ES2024) replaces the lone surrogates.
 */
export function pgText(value: string): string {
  return value.replaceAll("\u0000", "\ufffd").toWellFormed();
}

/** int4 columns (status, attempts, content format, month, generation, counts). */
const INT4_MAX = 2_147_483_647;

type Kind = "text" | "int8" | "int4" | "bool" | "texts";

/** Every column: its property, its type, whether it may be null, and the values an enum column takes. */
export const COLUMNS: readonly { readonly key: keyof RequestIndexRow; readonly column: string; readonly kind: Kind; readonly nullable: boolean; readonly values?: readonly string[] }[] = [
  { key: "id", column: "id", kind: "text", nullable: false },
  { key: "createdMs", column: "created_ms", kind: "int8", nullable: false },
  { key: "finishedMs", column: "finished_ms", kind: "int8", nullable: false },
  { key: "durationMs", column: "duration_ms", kind: "int8", nullable: false },
  { key: "ttfbMs", column: "ttfb_ms", kind: "int8", nullable: true },
  { key: "ttftMs", column: "ttft_ms", kind: "int8", nullable: true },
  { key: "origin", column: "origin", kind: "text", nullable: false, values: ORIGINS },
  { key: "method", column: "method", kind: "text", nullable: false },
  { key: "path", column: "path", kind: "text", nullable: false },
  { key: "protocol", column: "protocol", kind: "text", nullable: true },
  { key: "model", column: "model", kind: "text", nullable: true },
  { key: "stream", column: "stream", kind: "bool", nullable: true },
  { key: "status", column: "status", kind: "int4", nullable: true },
  { key: "outcome", column: "outcome", kind: "text", nullable: false, values: OUTCOMES },
  { key: "errorCode", column: "error_code", kind: "text", nullable: true },
  { key: "workspaceId", column: "workspace_id", kind: "text", nullable: true },
  { key: "userId", column: "user_id", kind: "text", nullable: true },
  { key: "keyId", column: "key_id", kind: "text", nullable: true },
  { key: "authenticated", column: "authenticated", kind: "bool", nullable: false },
  { key: "ledgerRequestId", column: "ledger_request_id", kind: "text", nullable: true },
  { key: "clientIp", column: "client_ip", kind: "text", nullable: true },
  { key: "userAgent", column: "user_agent", kind: "text", nullable: true },
  { key: "client", column: "client", kind: "text", nullable: true },
  { key: "clientVersion", column: "client_version", kind: "text", nullable: true },
  { key: "sessionId", column: "session_id", kind: "text", nullable: true },
  { key: "parentSessionId", column: "parent_session_id", kind: "text", nullable: true },
  { key: "attempts", column: "attempts", kind: "int4", nullable: false },
  { key: "upstreamEndpoint", column: "upstream_endpoint", kind: "text", nullable: true },
  { key: "upstreamStatus", column: "upstream_status", kind: "int4", nullable: true },
  { key: "inputTokens", column: "input_tokens", kind: "int8", nullable: true },
  { key: "outputTokens", column: "output_tokens", kind: "int8", nullable: true },
  { key: "cacheReadTokens", column: "cache_read_tokens", kind: "int8", nullable: true },
  { key: "cacheWriteTokens", column: "cache_write_tokens", kind: "int8", nullable: true },
  { key: "heldMicrousd", column: "held_microusd", kind: "int8", nullable: true },
  { key: "chargedMicrousd", column: "charged_microusd", kind: "int8", nullable: true },
  { key: "requestBytes", column: "request_bytes", kind: "int8", nullable: false },
  { key: "requestComplete", column: "request_complete", kind: "bool", nullable: false },
  { key: "responseBytes", column: "response_bytes", kind: "int8", nullable: false },
  { key: "responseComplete", column: "response_complete", kind: "bool", nullable: false },
  { key: "contentWithheld", column: "content_withheld", kind: "bool", nullable: false },
  { key: "contentStatus", column: "content_status", kind: "text", nullable: false, values: CONTENT_STATUSES },
  { key: "contentKey", column: "content_key", kind: "text", nullable: true },
  { key: "contentOffset", column: "content_offset", kind: "int8", nullable: true },
  { key: "contentLength", column: "content_length", kind: "int8", nullable: true },
  { key: "contentFormat", column: "content_format", kind: "int4", nullable: true },
  { key: "contentScope", column: "content_scope", kind: "text", nullable: true },
  { key: "contentMonth", column: "content_month", kind: "int4", nullable: true },
  { key: "contentGeneration", column: "content_generation", kind: "int4", nullable: true },
  { key: "contentSha256", column: "content_sha256", kind: "text", nullable: true },
  { key: "contentReason", column: "content_reason", kind: "text", nullable: true, values: CONTENT_REASONS },
  { key: "contentKeyPeriod", column: "content_key_period", kind: "int4", nullable: true },
  { key: "bodyReadMs", column: "body_read_ms", kind: "int8", nullable: true },
  { key: "toolCount", column: "tool_count", kind: "int4", nullable: true },
  { key: "freeReason", column: "free_reason", kind: "text", nullable: true, values: FREE_REASONS },
  { key: "turnStart", column: "turn_start", kind: "bool", nullable: true },
  { key: "toolCalls", column: "tool_calls", kind: "int4", nullable: true },
  { key: "toolNames", column: "tool_names", kind: "texts", nullable: true },
  { key: "reasoningTokens", column: "reasoning_tokens", kind: "int8", nullable: true },
  { key: "relayAccountId", column: "relay_account_id", kind: "text", nullable: true },
  { key: "chargedInputMicrousd", column: "charged_input_microusd", kind: "int8", nullable: true },
  { key: "chargedOutputMicrousd", column: "charged_output_microusd", kind: "int8", nullable: true },
  { key: "upstreamProtocol", column: "upstream_protocol", kind: "text", nullable: true },
  // 0110: the serving entry, read as a pair (`entryPairOf`) before the loop of `parseRow`.
  { key: "entryNode", column: "entry_node", kind: "text", nullable: true },
  { key: "entryRegion", column: "entry_region", kind: "text", nullable: true, values: ENTRY_REGIONS },
  // 0169 / 0171: private pool & settlement-mode tags; excluded from every public rollup trigger and jobs aggregate.
  { key: "privatePoolId", column: "private_pool_id", kind: "text", nullable: true },
  { key: "settlementMode", column: "settlement_mode", kind: "text", nullable: false, values: ["public"] },
  { key: "clearingVersion", column: "clearing_version", kind: "int8", nullable: true },
  // 1797619000: single pricing instant captured once at admission start for UTC time-of-day pricing.
  { key: "pricedAtMs", column: "priced_at_ms", kind: "int8", nullable: true },
];

function column(kind: Kind, field: string, v: unknown): unknown {
  switch (kind) {
    case "text":
      if (typeof v !== "string") throw new InvalidRow(field, "must be a string");
      return pgText(v);
    case "texts":
      if (!Array.isArray(v) || v.some((s) => typeof s !== "string")) throw new InvalidRow(field, "must be an array of strings");
      return (v as string[]).map(pgText);
    case "bool":
      if (typeof v !== "boolean") throw new InvalidRow(field, "must be a boolean");
      return v;
    case "int8":
      // The server writes u64 counts with `i64::try_from(n).unwrap_or(i64::MAX)`; past 2^53 a number
      // is no longer exact here, so it is refused (docs/cloudflare-native.md section 6.2).
      if (typeof v !== "number" || !Number.isSafeInteger(v)) throw new InvalidRow(field, "must be a safe integer");
      return v;
    case "int4":
      if (typeof v !== "number" || !Number.isSafeInteger(v) || v < -INT4_MAX - 1 || v > INT4_MAX) throw new InvalidRow(field, "must be a 32-bit integer");
      return v;
  }
}

/**
 * A row as the gateway sends it, checked: every column present with its type, NUL replaced in text. The serving entry
 * is read first, as a pair (`entryPairOf`): one this consumer cannot read is not the row's fault, so the row keeps both
 * null and `onEntryDropped` hears of it (once per row, without the values), where the column loop would refuse the row
 * and gray-jobs then the whole message.
 */
export function parseRow(v: unknown, onEntryDropped?: () => void, options?: ParseRowOptions): RequestIndexRow {
  if (v === null || typeof v !== "object" || Array.isArray(v)) throw new InvalidRow("row", "must be an object");
  const o = v as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  const entry = entryPairOf(o.entryNode, o.entryRegion);
  if (entry === "invalid") onEntryDropped?.();
  for (const c of COLUMNS) {
    if (ENTRY_KEYS.has(c.key)) {
      out[c.key] = entry === null || entry === "invalid" ? null : c.key === "entryNode" ? entry.node : entry.region;
      continue;
    }
    if (c.key === "settlementMode") {
      continue;
    }
    const value = o[c.key];
    if (c.key === "ttftMs") {
      // A request's time to first token is a whole number of milliseconds, 0 or more (@gray/perf-metrics `ttftMsHolds`).
      // A value that is none (-1, 1.5, NaN, a string) is not the row's fault: the row keeps everything else it says, its
      // charge too, and goes without the figure. Read before the column's own check, which would refuse the row for it,
      // and gray-jobs then the whole message with the rows beside it.
      out.ttftMs = ttftMsHolds(value) ? value : null;
      continue;
    }
    if (value === null || value === undefined) {
      if (!c.nullable) throw new InvalidRow(c.key, "is required");
      out[c.key] = null;
      continue;
    }
    const parsed = column(c.kind, c.key, value);
    if (c.values && !c.values.includes(parsed as string)) throw new InvalidRow(c.key, `must be one of ${c.values.join(", ")}`);
    out[c.key] = parsed;
  }
  const privatePoolId = out.privatePoolId as string | null;
  if (privatePoolId !== null && privatePoolId.length === 0) {
    throw new InvalidRow("privatePoolId", "must not be empty");
  }
  const clearingVersion = out.clearingVersion as number | null;
  if (clearingVersion !== null && clearingVersion <= 0) {
    throw new InvalidRow("clearingVersion", "must be a positive integer");
  }
  const pricedAtMs = out.pricedAtMs as number | null;
  if (pricedAtMs !== null && pricedAtMs < 0) {
    throw new InvalidRow("pricedAtMs", "must be a non-negative integer");
  }
  if (options?.settlementPolicy !== undefined) {
    const normalized = options.settlementPolicy.normalizeRow({
      rawSettlementMode: o.settlementMode,
      privatePoolId,
      clearingVersion,
    });
    if (!normalized.ok) {
      throw new InvalidRow(normalized.field, normalized.message);
    }
    out.settlementMode = normalized.settlementMode;
  } else {
    if (clearingVersion !== null) {
      throw new InvalidRow("clearingVersion", "requires a settlement policy");
    }
    if (o.settlementMode !== undefined && o.settlementMode !== null) {
      const parsedMode = column("text", "settlementMode", o.settlementMode) as string;
      if (parsedMode !== "public") {
        throw new InvalidRow("settlementMode", "only public is allowed without a settlement policy");
      }
      if (privatePoolId !== null) {
        throw new InvalidRow("settlementMode", "public mode cannot carry privatePoolId");
      }
      out.settlementMode = "public";
    } else if (privatePoolId === null) {
      out.settlementMode = "public";
    }
  }
  if ((out.id as string).length === 0) throw new InvalidRow("id", "must not be empty");
  if (o.routes !== undefined && o.routes !== null) out.routes = parseRoutes(o.routes);
  if (o.admitted !== undefined && o.admitted !== null) out.admitted = parseAdmitted(o.admitted);
  if (o.routeAttempts !== undefined && o.routeAttempts !== null) {
    // The error rates' input, not the row: a list this consumer cannot read is left out, never refusing the row.
    try {
      out.routeAttempts = parseRouteAttempts(o.routeAttempts);
    } catch (err) {
      if (!(err instanceof InvalidRow)) throw err;
    }
  }
  if (o.stackTrace !== undefined && o.stackTrace !== null) {
    // A trace is the panel's diagnostics, not the row: one this consumer cannot read (a newer lane's shape) is
    // left out and the row is indexed without it, never refused with its message.
    try {
      out.stackTrace = parseStackTrace(o.stackTrace);
    } catch (err) {
      if (!(err instanceof InvalidRow)) throw err;
    }
  }
  // How the request was routed, not the row: a value that is no record of the format this consumer writes, or whose
  // reading throws, is left out.
  let routing: RoutingColumn | null = null;
  try {
    routing = o.routing === undefined || o.routing === null ? null : routingOf(o.routing);
  } catch {
    routing = null;
  }
  if (routing !== null) out.routing = routing;
  return out as unknown as RequestIndexRow;
}

/** `value` with every string as PostgreSQL's jsonb takes it (`pgText`): NUL and lone surrogates replaced. */
function jsonText(value: unknown): unknown {
  if (typeof value === "string") return pgText(value);
  if (Array.isArray(value)) return value.map(jsonText);
  if (value !== null && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [pgText(k), jsonText(v)]));
  return value;
}

/**
 * A row's routing record when it is a JSON object of `ROUTING_COLUMN_FORMAT`, its text as jsonb takes it; else null. It
 * is serialized once here, where its row is read alone: one that will not serialize (a bigint) throws here, and its row
 * goes without it, rather than when gray-jobs serializes the batch it is written in, which every row of it would fail.
 */
function routingOf(value: unknown): RoutingColumn | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  if ((value as { readonly v?: unknown }).v !== ROUTING_COLUMN_FORMAT) return null;
  const routing = jsonText(value) as RoutingColumn;
  JSON.stringify(routing);
  return routing;
}

/**
 * A row's routing record as `request_logs.routing` keeps it (workers/db/migrations/0101): as the row carries it, null for
 * a row without one. gray-jobs writes it.
 */
export function routingColumn(row: Pick<RequestIndexRow, "routing">): RoutingColumn | null {
  return row.routing ?? null;
}

const object = (v: unknown, field: string): Record<string, unknown> => {
  if (v === null || typeof v !== "object" || Array.isArray(v)) throw new InvalidRow(field, "must be an object");
  return v as Record<string, unknown>;
};
const nullableText = (v: unknown, field: string): string | null => (v === null ? null : (column("text", field, v) as string));
const nullableInt = (v: unknown, field: string): number | null => (v === null ? null : (column("int8", field, v) as number));

/** A row's `stackTrace`, its members typed and within S43's bounds; members it does not know are not kept. */
export function parseStackTrace(v: unknown): StackTrace {
  const o = object(v, "stackTrace");
  if (typeof o.truncated !== "boolean") throw new InvalidRow("stackTrace.truncated", "must be a boolean");
  if (!Array.isArray(o.calls) || o.calls.length > MAX_TRACE_CALLS) throw new InvalidRow("stackTrace.calls", `must be an array of at most ${MAX_TRACE_CALLS}`);
  return {
    relay_id: column("text", "stackTrace.relay_id", o.relay_id) as string,
    truncated: o.truncated,
    calls: o.calls.map((c, i) => {
      const f = `stackTrace.calls[${i}]`;
      const call = object(c, f);
      if (!Array.isArray(call.attempts) || call.attempts.length > MAX_TRACE_ATTEMPTS) throw new InvalidRow(`${f}.attempts`, `must be an array of at most ${MAX_TRACE_ATTEMPTS}`);
      let fault: StackTraceCall["fault"] = null;
      if (call.fault !== null) {
        const x = object(call.fault, `${f}.fault`);
        fault = { by: column("text", `${f}.fault.by`, x.by) as string, why: column("text", `${f}.fault.why`, x.why) as string };
      }
      return {
        endpoint_id: column("text", `${f}.endpoint_id`, call.endpoint_id) as string,
        upstream_model: column("text", `${f}.upstream_model`, call.upstream_model) as string,
        at_ms: column("int8", `${f}.at_ms`, call.at_ms) as number,
        fault,
        attempts: call.attempts.map((a, j) => {
          const g = `${f}.attempts[${j}]`;
          const t = object(a, g);
          if (t.conn_reused !== undefined && typeof t.conn_reused !== "boolean") throw new InvalidRow(`${g}.conn_reused`, "must be a boolean");
          return {
            n: column("int4", `${g}.n`, t.n) as number,
            account_id: nullableText(t.account_id, `${g}.account_id`),
            proxy_id: nullableText(t.proxy_id, `${g}.proxy_id`),
            class: column("text", `${g}.class`, t.class) as string,
            code: nullableText(t.code, `${g}.code`),
            status: t.status === null ? null : (column("int4", `${g}.status`, t.status) as number),
            vendor_code: nullableText(t.vendor_code, `${g}.vendor_code`),
            end: nullableText(t.end, `${g}.end`),
            bytes: nullableInt(t.bytes, `${g}.bytes`),
            at_ms: column("int8", `${g}.at_ms`, t.at_ms) as number,
            first_byte_ms: nullableInt(t.first_byte_ms, `${g}.first_byte_ms`),
            ms: nullableInt(t.ms, `${g}.ms`),
            ...(t.conn_reused === undefined ? {} : { conn_reused: t.conn_reused }),
          };
        }),
      };
    }),
  };
}

function parseAdmitted(v: unknown): Admitted[] {
  if (!Array.isArray(v)) throw new InvalidRow("admitted", "must be an array");
  if (v.length > MAX_ROW_ADMISSIONS) throw new InvalidRow("admitted", `must hold at most ${MAX_ROW_ADMISSIONS}`);
  return v.map((a, i) => {
    if (a === null || typeof a !== "object" || Array.isArray(a)) throw new InvalidRow(`admitted[${i}]`, "must be an object");
    const o = a as Record<string, unknown>;
    return { model: column("text", `admitted[${i}].model`, o.model) as string, atMs: column("int8", `admitted[${i}].atMs`, o.atMs) as number };
  });
}

function parseRoutes(v: unknown): RouteActivity[] {
  if (!Array.isArray(v)) throw new InvalidRow("routes", "must be an array");
  if (v.length > MAX_ROW_ROUTES) throw new InvalidRow("routes", `must hold at most ${MAX_ROW_ROUTES}`);
  return v.map((r, i) => {
    if (r === null || typeof r !== "object" || Array.isArray(r)) throw new InvalidRow(`routes[${i}]`, "must be an object");
    const o = r as Record<string, unknown>;
    const lastMs = column("int8", `routes[${i}].lastMs`, o.lastMs) as number;
    const successMs = o.successMs === null || o.successMs === undefined ? null : (column("int8", `routes[${i}].successMs`, o.successMs) as number);
    const legacyTextMs = o.legacyTextMs === null || o.legacyTextMs === undefined ? null : (column("int8", `routes[${i}].legacyTextMs`, o.legacyTextMs) as number);
    return {
      endpointId: column("text", `routes[${i}].endpointId`, o.endpointId) as string,
      model: column("text", `routes[${i}].model`, o.model) as string,
      protocol: column("text", `routes[${i}].protocol`, o.protocol) as string,
      lastMs,
      successMs,
      // Only where the gateway wrote it, as `routeActivity` writes it.
      ...(legacyTextMs === null ? {} : { legacyTextMs }),
    };
  });
}

/** Strict closed snake_case token pattern for `RouteAttempt.code`: never allows free text, spaces, or punctuation. */
const ROUTE_ATTEMPT_CODE_TOKEN = /^[a-z][a-z0-9_]{0,63}$/;

/** Normalizes an optional `RouteAttempt.code` on parse: keeps closed snake_case tokens, coerces free text to `"unknown"`, omits empty/absent. */
function routeAttemptCodeOf(v: unknown): { readonly code?: string } {
  if (typeof v !== "string" || v.length === 0) return {};
  return { code: ROUTE_ATTEMPT_CODE_TOKEN.test(v) ? v : "unknown" };
}

/** Normalizes the optional HTTP error status of the relay's container (`400..599`), kept only when `code === "relay_error_status"`. */
function routeAttemptRelayStatusOf(code: string | undefined, v: unknown): { readonly relayStatus?: number } {
  if (code !== "relay_error_status") return {};
  if (typeof v !== "number" || !Number.isInteger(v) || v < 400 || v > 599) return {};
  return { relayStatus: v };
}

/** The decline forms' statuses (`@gray/lane-wire` `PEER_DECLINE_STATUSES`), kept only on a `relay_declined` attempt. */
export const ROUTE_ATTEMPT_DECLINE_STATUSES: readonly number[] = Object.freeze([429, 503]);

/** Closed-list outcome of an entry's `GET /v1/peer/attempts/<rid>` follow-up (`RouteAttempt.peerFollowUp`). */
export const PEER_FOLLOW_UP_OUTCOMES = ["unknown", "registered", "dialed", "done", "no_answer"] as const;
export type PeerFollowUpOutcome = (typeof PEER_FOLLOW_UP_OUTCOMES)[number];

/** Whether `v` is a valid closed-list `PeerFollowUpOutcome`. */
export function isPeerFollowUpOutcome(v: unknown): v is PeerFollowUpOutcome {
  return (PEER_FOLLOW_UP_OUTCOMES as readonly unknown[]).includes(v);
}

/** `{ peerFollowUp }` when `v` is a valid `PeerFollowUpOutcome`, else nothing. */
export function withPeerFollowUp(v: unknown): { readonly peerFollowUp?: PeerFollowUpOutcome } {
  return isPeerFollowUpOutcome(v) ? { peerFollowUp: v } : {};
}

/** Who turned a declined token count away (`RouteAttempt.declinedBy`). */
export const ATTEMPT_DECLINERS = Object.freeze(["egress", "container", "unknown"] as const);
export type AttemptDecliner = (typeof ATTEMPT_DECLINERS)[number];
/** The codes of a decline, with and without egress's wait: the attempts `declinedBy` stands on. */
const DECLINED_CODES: readonly unknown[] = ["relay_declined", "relay_pacing_declined"];

/** `{ declinedBy }` when `v` is one of the words and `code` a decline's, else nothing. */
export function withDeclinedBy(code: unknown, v: unknown): { readonly declinedBy?: AttemptDecliner } {
  return DECLINED_CODES.includes(code) && (ATTEMPT_DECLINERS as readonly unknown[]).includes(v) ? { declinedBy: v as AttemptDecliner } : {};
}

function routeAttemptDeclineStatusOf(code: string | undefined, v: unknown): { readonly declineStatus?: number } {
  if (code !== "relay_declined" || typeof v !== "number" || !ROUTE_ATTEMPT_DECLINE_STATUSES.includes(v)) return {};
  return { declineStatus: v };
}

const ATTESTED_SESSION_ID_PATTERN = /^[0-9a-f]{64}$/;

/**
 * Normalizes optional `upstreamVerified` and `attestedSessionId`: keeps boolean `upstreamVerified`,
 * and keeps a 64-lowercase-hex `attestedSessionId` only when `upstreamVerified === true`.
 */
export function attestedAttemptOf(o: {
  readonly upstreamVerified?: unknown;
  readonly attestedSessionId?: unknown;
}): { readonly upstreamVerified?: boolean; readonly attestedSessionId?: string } {
  if (typeof o.upstreamVerified !== "boolean") return {};
  if (o.upstreamVerified === true && typeof o.attestedSessionId === "string" && ATTESTED_SESSION_ID_PATTERN.test(o.attestedSessionId)) {
    return { upstreamVerified: true, attestedSessionId: o.attestedSessionId };
  }
  return { upstreamVerified: o.upstreamVerified };
}

/** A row's `routeAttempts`, each exactly a `RouteAttempt` with its closed words; members it does not know are not kept. */
export function parseRouteAttempts(v: unknown): RouteAttempt[] {
  if (!Array.isArray(v)) throw new InvalidRow("routeAttempts", "must be an array");
  if (v.length > MAX_ROW_ATTEMPTS) throw new InvalidRow("routeAttempts", `must hold at most ${MAX_ROW_ATTEMPTS}`);
  return v.map((a, i) => {
    const o = object(a, `routeAttempts[${i}]`);
    if (typeof o.served !== "boolean") throw new InvalidRow(`routeAttempts[${i}].served`, "must be a boolean");
    const retryClass = o.retryClass ?? null;
    if (retryClass !== null && !(RETRY_CLASSES as readonly unknown[]).includes(retryClass)) throw new InvalidRow(`routeAttempts[${i}].retryClass`, `must be one of ${RETRY_CLASSES.join(", ")}`);
    const toolCallCheck = o.toolCallCheck ?? null;
    if (toolCallCheck !== null && !isToolCallCheck(toolCallCheck)) throw new InvalidRow(`routeAttempts[${i}].toolCallCheck`, "must be a tool call check");
    const outputCheck = o.outputCheck ?? null;
    if (outputCheck !== null && !isOutputCheck(outputCheck)) throw new InvalidRow(`routeAttempts[${i}].outputCheck`, "must be an output check");
    const protocol = column("text", `routeAttempts[${i}].protocol`, o.protocol) as string;
    const measures = measuresFrom(o);
    return {
      endpointId: column("text", `routeAttempts[${i}].endpointId`, o.endpointId) as string,
      model: column("text", `routeAttempts[${i}].model`, o.model) as string,
      protocol,
      served: o.served,
      retryClass: retryClass as RetryClass | null,
      toolCallCheck,
      outputCheck,
      // r15: the five measures, all or none, and whether the attempt was in its session; ones past their bounds are left
      // out, never refusing the list.
      ...measures,
      // The entry's provider failure (2026-11-23): a boolean, or left out, never refusing the list.
      ...(typeof o.providerFailure === "boolean" ? { providerFailure: o.providerFailure } : {}),
      // r25: the images a served image attempt delivered, or left out alone.
      ...withDeliveredImages(o),
      // r29: a buffered text attempt's recorded estimates, each or neither, never refusing the list.
      ...attemptEstimatesOf(protocol, measures.streamed, o),
      // Optional closed-list attempt code (never free text; coerces free text to `"unknown"`).
      ...(() => {
        const coded = routeAttemptCodeOf(o.code);
        return { ...coded, ...routeAttemptRelayStatusOf(coded.code, o.relayStatus), ...routeAttemptDeclineStatusOf(coded.code, o.declineStatus), ...withDeclinedBy(coded.code, o.declinedBy) };
      })(),
      ...(o.clientAdmitted === true ? { clientAdmitted: true } : {}),
      ...(isFreeDisconnectClass(o.freeDisconnectClass) ? { freeDisconnectClass: o.freeDisconnectClass } : {}),
      // An account fault's window count, or left out alone.
      ...withAccountFaults(o.accountFaults),
      ...attestedAttemptOf(o),
      ...withUsageNote(o.usageNote),
      ...withUsageRefusal(o.usageRefusal),
      ...withPeerFollowUp(o.peerFollowUp),
      ...(o.healthExempt === true ? { healthExempt: true as const } : {}),
      ...(o.noRecheck === true ? { noRecheck: true as const } : {}),
    };
  });
}

/** `{ deliveredImages }` when `a` has a count that holds (`deliveredImagesOf`), else nothing. */
export function withDeliveredImages(a: Parameters<typeof deliveredImagesOf>[0]): { readonly deliveredImages?: number } {
  const n = deliveredImagesOf(a);
  return n === undefined ? {} : { deliveredImages: n };
}

/**
 * Each `RouteAttempt` field's key in `request_logs.route_attempts` (workers/db/migrations/0079: snake_case, the shape
 * of the server's crates/gray-gateway/src/answer_checks.rs `RouteAttempt`). Typed over every field, so a field added
 * to `RouteAttempt` without its key here fails the type check.
 */
export const ROUTE_ATTEMPT_COLUMN_KEYS: { readonly [K in keyof RouteAttempt]-?: string } = Object.freeze({
  endpointId: "endpoint_id",
  model: "model",
  protocol: "protocol",
  served: "served",
  retryClass: "retry_class",
  toolCallCheck: "tool_call_check",
  outputCheck: "output_check",
  supplierOutcome: "supplier_outcome",
  streamed: "streamed",
  ttftMs: "ttft_ms",
  durationMs: "duration_ms",
  outputTokens: "output_tokens",
  inSession: "in_session",
  providerFailure: "provider_failure",
  deliveredImages: "delivered_images",
  estimatedTtftP50Ms: "estimated_ttft_p50_ms",
  estimatedOutputTps: "estimated_output_tps",
  code: "code",
  relayStatus: "relay_status",
  declineStatus: "decline_status",
  declinedBy: "declined_by",
  clientAdmitted: "client_admitted",
  freeDisconnectClass: "free_disconnect_class",
  accountFaults: "account_faults",
  upstreamVerified: "upstream_verified",
  attestedSessionId: "attested_session_id",
  usageNote: "usage_note",
  usageRefusal: "usage_refusal",
  peerFollowUp: "peer_follow_up",
  healthExempt: "health_exempt",
  noRecheck: "no_recheck",
});

/**
 * A row's route attempts as `request_logs.route_attempts` keeps them: one object per attempt with the keys of
 * `ROUTE_ATTEMPT_COLUMN_KEYS`; `[]` for a row of a gateway that sent none; null for a row without them (a gateway
 * before them, or a list this consumer could not read: `parseRow` left it out). gray-jobs writes it; the conformance
 * replay of the server's `request-log/route-attempts` holds it to the server's.
 */
export function routeAttemptsColumn(row: Pick<RequestIndexRow, "routeAttempts">): Record<string, unknown>[] | null {
  if (row.routeAttempts === undefined) return null;
  const keys = Object.entries(ROUTE_ATTEMPT_COLUMN_KEYS) as [keyof RouteAttempt, string][];
  // An absent measure has no key (the server's `skip_serializing_if`); r14's seven are always there.
  return row.routeAttempts.map((a) => Object.fromEntries(keys.flatMap(([field, key]) => (a[field] === undefined ? [] : [[key, a[field]]]))));
}

/** The row with the column names as keys, for jsonb_to_recordset. */
export function rowColumns(row: RequestIndexRow): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const c of COLUMNS) {
    if (c.key === "settlementMode") {
      out[c.column] = row.settlementMode ?? "public";
    } else if (c.key === "clearingVersion") {
      out[c.column] = row.clearingVersion ?? null;
    } else if (c.key === "pricedAtMs") {
      out[c.column] = row.pricedAtMs ?? null;
    } else {
      out[c.column] = row[c.key];
    }
  }
  return out;
}

/**
 * Queue limits (C33, developers.cloudflare.com/queues/platform/limits/, read 2026-10-17): a message is
 * at most 128 KB (about 100 bytes of it Cloudflare's own metadata); `sendBatch` takes at most 100
 * messages and 256 KB. The same numbers as @gray/account's projection messages.
 */
export const QUEUE_MESSAGE_MAX_BYTES = 128_000;
export const QUEUE_METADATA_BYTES = 100;
export const QUEUE_SEND_MAX_MESSAGES = 100;
export const QUEUE_SEND_MAX_BYTES = 256_000;

const ENCODER = new TextEncoder();
const size = (v: unknown) => ENCODER.encode(JSON.stringify(v)).byteLength;

/** The messages for `rows`, in order, each within the message limit. A single row too large for a message throws. */
export function requestIndexMessages(rows: readonly RequestIndexRow[]): RequestIndexMessage[] {
  const limit = QUEUE_MESSAGE_MAX_BYTES - QUEUE_METADATA_BYTES;
  const base = size({ format: REQUEST_INDEX_FORMAT, rows: [] });
  const out: RequestIndexMessage[] = [];
  let current: RequestIndexRow[] = [];
  let bytes = base;
  for (const row of rows) {
    const n = size(row);
    if (base + n > limit) throw new InvalidRow("row", `${row.id} is ${n} bytes, above what one queue message holds`);
    const added = current.length === 0 ? n : n + 1;
    if (bytes + added > limit) {
      out.push({ format: REQUEST_INDEX_FORMAT, rows: current });
      current = [];
      bytes = base;
    }
    bytes += current.length === 0 ? n : n + 1;
    current.push(row);
  }
  if (current.length > 0) out.push({ format: REQUEST_INDEX_FORMAT, rows: current });
  return out;
}

/** Messages grouped for `sendBatch`: at most 100 and 256 KB per call. */
export function sendGroups(messages: readonly RequestIndexMessage[]): RequestIndexMessage[][] {
  const groups: RequestIndexMessage[][] = [];
  let group: RequestIndexMessage[] = [];
  let bytes = 0;
  for (const m of messages) {
    // Each message's metadata is counted too, so a full group stays under the limit however it is counted.
    const n = size(m) + QUEUE_METADATA_BYTES;
    if (group.length > 0 && (group.length === QUEUE_SEND_MAX_MESSAGES || bytes + n > QUEUE_SEND_MAX_BYTES)) {
      groups.push(group);
      group = [];
      bytes = 0;
    }
    group.push(m);
    bytes += n;
  }
  if (group.length > 0) groups.push(group);
  return groups;
}

export {
  MalformedOutboxEvents,
  OUTBOX_EVENTS_FORMAT,
  OUTBOX_KINDS,
  OUTBOX_LIFECYCLE_DAYS,
  OUTBOX_PREFIX,
  outboxEvents,
  outboxKey,
  outboxKindOf,
  outboxPrefix,
  parseOutboxEvents,
  type OutboxEvents,
  type OutboxKind,
} from "./outbox.ts";
