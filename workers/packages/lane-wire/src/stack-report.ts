import { z } from "zod";
import { CLIENT_REFUSAL_BUCKETS, CLIENT_REFUSAL_HOURS_MAX, CLIENT_HOUR_BUCKETS, stackCapabilitiesSchema, type ClientRefusalBucket, type ClientHourBucket } from "./client-class.ts";
import { BridgeWireError } from "./error.ts";
import { integersOfJson, numbersOfJson, uintSchema } from "./ints.ts";
import {
  KMS_LEASE_ERROR_MAX,
  KMS_LEASE_OUTCOMES,
  KMS_LEASE_REASON_MAX,
  STACK_ATTEMPT_CLASSES,
  STACK_CONFIG_ABSENT,
  STACK_COOLING_KINDS,
  STACK_COOLING_MODES,
  STACK_CREDENTIAL_TYPES,
  STACK_LOGIN_BY,
  STACK_LOGIN_CODES,
  STACK_AUTH_REFUSALS,
  STACK_VENDOR_ERRORS,
  STACK_RENEWAL_RESULTS,
  STACK_CONFIRM_RESULTS,
  type StackAuthRefusal,
  type StackVendorError,
  type StackRenewalResult,
  type StackConfirmResult,
  STACK_LOGIN_STATES,
  STACK_RULE_CLEARS,
  STACK_SERVED,
  STACK_VENDOR_CODES,
  STACK_WINDOW_CLAIMS,
  STACK_WINDOW_KEYS,
  STACK_WINDOW_STATUSES,
  type KmsLeaseOutcome,
  type StackAttemptClass,
  type StackCoolingKind,
  type StackCoolingMode,
  type StackExclusionReasonWord,
  type StackLoginCode,
  type StackLoginState,
  type StackVendorCode,
  type StackWindowClaim,
  type StackWindowKey,
  type StackWindowStatus,
} from "./stack-health.ts";
import { STACK_ACCOUNTS_MAX, STACK_RULE_ID_PATTERN, STACK_WIRE_ID_PATTERN } from "./stack-rules.ts";
import {
  DISPATCH_NO_ATTEMPT_BUCKETS_MAX,
  DISPATCH_NO_ATTEMPT_SHARD_PATTERN,
  DISPATCH_NO_ATTEMPT_TOKEN_PATTERN,
  ENTRY_REFUSAL_BUCKETS_MAX,
  ENTRY_REFUSAL_REASONS,
  ENTRY_ROUTE_CLASSES,
  type DispatchNoAttemptBucket,
  type DispatchNoAttemptCounters,
  type EntryRefusalBucket,
  type EntryRefusalCounters,
  type EntryRefusalReason,
  type EntryRouteClass,
} from "./entry-refusals.ts";
export { VIDEO_READ_WORKSPACES_MAX, type VideoReadRefusalCounters } from "./entry-refusals.ts";
export {
  DISPATCH_NO_ATTEMPT_BUCKETS_MAX,
  DISPATCH_NO_ATTEMPT_SHARD_PATTERN,
  DISPATCH_NO_ATTEMPT_TOKEN_PATTERN,
  type DispatchNoAttemptBucket,
  type DispatchNoAttemptCounters,
  ENTRY_REFUSAL_BUCKETS_MAX,
  ENTRY_REFUSAL_REASONS,
  ENTRY_ROUTE_CLASSES,
  type EntryRefusalBucket,
  type EntryRefusalCounters,
  type EntryRefusalReason,
  type EntryRouteClass,
};

/**
 * `stack.report` (docs/confidential-lane-supply-implementation.md S42): the relay VM's live state, as the entry reads it
 * from its own document build (`buildStackDocument`), its store and egress's health (S37), sent to the console on a
 * change at most every LANE_STACK_REPORT_MIN_MS and as a heartbeat every LANE_STACK_REPORT_HEARTBEAT_MS. State, not
 * events: the console keeps the latest report per relay and account (`lane_stack_vm_state`, `lane_stack_account_state`).
 *
 * No member carries customer content (S33): closed words (stack-health.ts), ids the relay chose and Gray stores, counts,
 * and times that are all minutes (`*_minute_ms`: start times floored, end times ceiled; the schema refuses any other).
 * `lease_expires_at_s` and a sealed credential's `expires_at_s` are the relay's own values in seconds.
 *
 * Unknowns are null: an egress the entry could not read leaves `boot.egress_started_minute_ms`, `cooling.mode`,
 * `cooling.digest` and `counters` null, and its accounts without cooling entries or windows. A cooling entry is egress's
 * health entry (S37) with its times as minutes: its class and vendor code (a window rule's are `window_exhausted`),
 * whether it was made in observe mode, and what clears it, which the console hands back to restore (S41).
 *
 * `kms_lease` (docs/design/relay-no-always-on-host.md H9, P2c-2) is the KMS lease of a VM on an on-chain KMS: whether the
 * relay's accounts are served, the lease's end and the last re-check in seconds, the last re-check's outcome (closed
 * words), the KMS's refusal reason cut to KMS_LEASE_REASON_MAX printable characters (`Authorization denied: paused` or
 * `Boot denied: paused`; never key material), and when `last_outcome` is `unreachable`, a bounded printable `last_error`
 * cut to KMS_LEASE_ERROR_MAX characters (never key material). Absent from a VM without a lease (a phase-1 app, Phala's
 * own KMS) and from an entry older than it; `boot.lease_expires_at_s` keeps its meaning, the accepted bundle's end.
 *
 * `vault` (docs/design/relay-no-always-on-host.md §3.1 and 13.4, P2e) is the relay's vault in a VM that keeps one (an app
 * on an on-chain KMS): the version it holds (null before it opened), when that version was written to the VM's disk
 * (null when it was not: RAM-only, or a version an earlier boot wrote), Gray's copy's version as last known and
 * whether Gray holds this VM's version. Versions only grow, so the panel alerts on one that went down (a new instance
 * that opened an older copy). Absent from a VM without a vault and from an entry older than it.
 *
 * `relay_image` (S55) is the image the relay chose for this boot, as pre-launch measured it in RTMR3
 * (`gray-relay-image`, S52): the entrypoint reads it from the guest agent and the entry repeats it. Null when the boot
 * has none (a default-layout entry never sends a report); absent from an entry older than S55.
 *
 * The answer is `{"recorded": <bool>}`: false for a `seq` that is not newer than the console's latest of the same boot
 * (`boot.started_minute_ms`). A failed send is not retried (no queue); the next refresh builds a fresh report.
 */

/**
 * S52/S55: a relay image reference, `<registry host[:port]>/<repository>@sha256:<64 hex>` (@gray/lane-verify
 * `STACK_RELAY_IMAGE_PATTERN`, @gray/control `STACK_RELAY_IMAGE_PATTERN`).
 */
export const STACK_REPORT_RELAY_IMAGE_PATTERN = /^((?:[a-z0-9][a-z0-9-]*\.)+[a-z0-9-]*[a-z0-9](?::[0-9]{1,5})?|[a-z0-9][a-z0-9.-]*:[0-9]{1,5}|localhost)\/([a-z0-9][a-z0-9._/-]*)@sha256:([0-9a-f]{64})$/;

/** S42's body cap, added to `bridgeRequestMaxBytes`: 1000 accounts do not fit the small ops' 64 KiB. */
export const STACK_REPORT_MAX_BYTES = 1024 * 1024;
/** S42's bounds per account and per relay. */
export const STACK_REPORT_COOLING_MAX = 64;
export const STACK_REPORT_WINDOWS_MAX = 6;
export const STACK_REPORT_ROUTES_MAX = 256;
export const STACK_REPORT_APPENDS_MAX = 64;
const U32_MAX = 4_294_967_295;

const MINUTE_MS = 60_000n;
const id = z.string().regex(STACK_WIRE_ID_PATTERN);
const hex64 = z.string().regex(/^[0-9a-f]{64}$/);
/** A model name the relay's routes and accounts name (an upstream or requested model): Gray stores it already. */
const model = z.string().min(1).max(256);
/** A time in the report: a whole minute (S33 rule 3). */
const minute = uintSchema.refine((v) => v % MINUTE_MS === 0n, { message: "a time in stack.report is a whole minute" });
const u32 = uintSchema.max(BigInt(U32_MAX));

/**
 * A non-compliant change the lane found (docs/design/relay-ejection.md section 1): egress refused the relay's change to a
 * kept request field (`stack_rewrite_refused` at a kept member, `stack_header_refused` for a P6 header) on a rid that
 * allowed relay changes, or the relay's answer was not the vendor's (`event_mismatch`, `event_unrecorded`,
 * `event_hold_bound`, `body_mismatch`, each confirmed against egress's whole record). The console takes the relay out of
 * routing on the first one it has not taken.
 */
export const STACK_VIOLATION_KINDS = ["request", "answer"] as const;
export type StackViolationKind = (typeof STACK_VIOLATION_KINDS)[number];
export const STACK_VIOLATION_REQUEST_CODES = ["stack_rewrite_refused", "stack_header_refused"] as const;
export const STACK_VIOLATION_ANSWER_CODES = ["event_mismatch", "event_unrecorded", "event_hold_bound", "body_mismatch"] as const;
export const STACK_VIOLATION_CODES = [...STACK_VIOLATION_REQUEST_CODES, ...STACK_VIOLATION_ANSWER_CODES] as const;
export type StackViolationCode = (typeof STACK_VIOLATION_CODES)[number];
/** A kept body member as the refusal path's first token (`/model`, `/stream_options`, `/tools`): names from egress's lists. */
export const STACK_VIOLATION_BODY_FIELD_PATTERN = /^\/[A-Za-z0-9_]{1,64}$/;
/**
 * Closed set of URL-bearing kept-tool sub-fields under `/tools` (P1 destination: Responses `mcp` `server_url` and
 * Messages `web_fetch_*` domains). Accepted alongside top-level body fields so the lane image can keep URL-bearing
 * `/tools` refusals in the immediate 1-strike ejection tier while non-URL `/tools` refusals use the threshold tier
 * (docs/design/relay-ejection.md); arbitrary sub-paths such as `/tools/0` remain rejected.
 */
export const STACK_VIOLATION_TOOL_URL_FIELDS = ["/tools/mcp", "/tools/web_fetch"] as const;
export type StackViolationToolUrlField = (typeof STACK_VIOLATION_TOOL_URL_FIELDS)[number];
/** A refused header's name (egress writes it lower-case): `openai-organization`, `cookie`, `x-api-key`. */
export const STACK_VIOLATION_HEADER_FIELD_PATTERN = /^[a-z0-9-]{1,64}$/;
/** Gray's public request id (`x-request-id`, @gray/ledger-keys `newRequestId`): a UUIDv7's 32 lower-case hex digits. */
export const STACK_VIOLATION_REQUEST_ID_PATTERN = /^[0-9a-f]{32}$/;

/** Whether `field` is a valid request-body violation field (top-level kept member or a closed URL-bearing tool tag). */
export function isValidStackViolationBodyField(field: string): boolean {
  return STACK_VIOLATION_BODY_FIELD_PATTERN.test(field) || (STACK_VIOLATION_TOOL_URL_FIELDS as readonly string[]).includes(field);
}

export const stackViolationSchema = z
  .object({
    /** A random id of the lane's: the console takes a violation once. */
    id: z.string().regex(/^[0-9a-f]{32}$/),
    kind: z.enum(STACK_VIOLATION_KINDS),
    code: z.enum(STACK_VIOLATION_CODES),
    /** The kept member (`/model`), closed URL-bearing tool tag (`/tools/mcp`, `/tools/web_fetch`), or header name a request violation names; null for an answer. */
    field: z.string().max(65).nullable(),
    /** Gray's request id the entry named, or null (a direct client's lane always knows it). */
    request_id: z.string().regex(STACK_VIOLATION_REQUEST_ID_PATTERN).nullable(),
    at_minute_ms: minute,
    /**
     * True when egress classified URL-bearing kept tools under `/tools` (`/tools/mcp`, `/tools/web_fetch`) for this
     * violation. Absent or false from un-upgraded stack images so the console fails closed (1-strike immediate ejection)
     * on `/tools` refusals.
     */
    tools_url_subfields: z.boolean().optional(),
  })
  .strict()
  .superRefine((v, ctx) => {
    const request = (STACK_VIOLATION_REQUEST_CODES as readonly string[]).includes(v.code);
    if (request !== (v.kind === "request")) ctx.addIssue({ code: "custom", path: ["code"], message: "a request violation has a request code, an answer one an answer code" });
    if (v.kind === "answer" && v.field !== null) ctx.addIssue({ code: "custom", path: ["field"], message: "an answer violation names no field" });
    if (v.kind === "request") {
      const valid =
        v.code === "stack_header_refused"
          ? v.field !== null && STACK_VIOLATION_HEADER_FIELD_PATTERN.test(v.field)
          : v.field !== null && isValidStackViolationBodyField(v.field);
      if (!valid) ctx.addIssue({ code: "custom", path: ["field"], message: "a request violation names the kept member or the header" });
    }
  });

/** One violation as the report carries it, with JS numbers. */
export interface StackViolation {
  readonly id: string;
  readonly kind: StackViolationKind;
  readonly code: StackViolationCode;
  readonly field: string | null;
  readonly request_id: string | null;
  readonly at_minute_ms: number;
  readonly tools_url_subfields?: boolean;
}

/** The exclusions of an account (`StackExclusionReason`'s account words). */
export const STACK_ACCOUNT_EXCLUSIONS = [
  "not_sealed",
  "vendor_mismatch",
  "credential_waiting",
  "invalid_credential",
  "proxy_unknown",
  "proxy_mismatch",
  "proxy_waiting",
  "duplicate_credential",
  "login_waiting",
] as const satisfies readonly StackExclusionReasonWord[];

const coolingSchema = z
  .object({
    model: model.nullable(),
    kind: z.enum(STACK_COOLING_KINDS),
    until_minute_ms: minute.nullable(),
    rule_id: z.string().regex(STACK_RULE_ID_PATTERN),
    class: z.enum(STACK_ATTEMPT_CLASSES),
    vendor_code: z.enum(STACK_VENDOR_CODES),
    set_minute_ms: minute,
    gen: uintSchema,
    observed: z.boolean(),
    clears: z.array(z.enum(STACK_RULE_CLEARS)).max(STACK_RULE_CLEARS.length),
    cred_gen: uintSchema.min(1n).optional(),
  })
  .strict()
  .refine((e) => (e.kind === "hold") === (e.until_minute_ms === null), { message: "a hold has no end, a cool has one", path: ["until_minute_ms"] })
  .refine((e) => e.cred_gen === undefined || e.clears.includes("credential"), { message: "cred_gen is only allowed when clears includes credential", path: ["cred_gen"] });

const windowSchema = z
  .object({
    key: z.enum(STACK_WINDOW_KEYS),
    window_minutes: uintSchema.min(1n).max(20_160n).nullable(),
    used_percent: uintSchema.max(1000n).nullable(),
    status: z.enum(STACK_WINDOW_STATUSES).nullable(),
    claim: z.enum(STACK_WINDOW_CLAIMS).nullable(),
    resets_at_minute_ms: minute.nullable(),
    observed_minute_ms: minute,
  })
  .strict();

/** The windows of one account, each key once (egress keeps the latest per key, S36). */
export const stackWindowsSchema = z
  .array(windowSchema)
  .max(STACK_REPORT_WINDOWS_MAX)
  .refine((ws) => new Set(ws.map((w) => w.key)).size === ws.length, { message: "a window key is listed twice" });

const HOUR_MS = 3_600_000n;
/** A sign-in's time in the report: a whole hour (the container chooses when it signs in: relay-changes-v2 V8). */
const httpStatus = uintSchema.min(100n).max(599n);
const hour = uintSchema.refine((v) => v % HOUR_MS === 0n, { message: "a sign-in time in stack.report is a whole hour" });

/**
 * A password account's sign-in inside the VM (egress stack_login.go `loginHealth`): who signs in, the state, the failed
 * token exchanges in a row, the last one's outcome and hour, and the hour of the last one that gave a token. Absent for
 * every other account, and from an entry older than it.
 */
export const stackReportLoginSchema = z
  .object({
    by: z.enum(STACK_LOGIN_BY),
    state: z.enum(STACK_LOGIN_STATES),
    failures: u32,
    last: z
      .object({ outcome: z.enum(["ok", "failed"]), code: z.enum(STACK_LOGIN_CODES).nullable(), hour_ms: hour })
      .strict()
      .refine((l) => (l.outcome === "ok") === (l.code === null), { message: "an ok sign-in has no code, a failed one names one", path: ["code"] })
      .nullable(),
    last_ok_hour_ms: hour.nullable(),
    /**
     * The account was sealed to be signed in inside the VM (`sign_in`, or a `password` account): the panel asks for
     * `gray-assistant login` only for these, or for an account whose last token exchange was a sign-in in the VM.
     */
    vm_sign_in: z.literal(true).optional(),
    /** Whether egress holds a non-empty refresh_token for this account (boolean only; never the secret). Absent from older VMs. */
    has_refresh_token: z.boolean().optional(),
    /** The vendor's word for its first refusal of a renewal, until a new token came. Absent when none, and from older VMs. */
    vendor_error: z.enum(STACK_VENDOR_ERRORS).optional(),
    /** The renewals since egress started that came back without a usable answer: the vendor may have renewed. Absent when none, and from older VMs. */
    lost_answers: u32.optional(),
    /** How the last two renewals since egress started ended, the newest last, with the status of a whole answer. Absent when none, and from older VMs. */
    renewals: z.array(z.object({ result: z.enum(STACK_RENEWAL_RESULTS), status: httpStatus.nullable(), hour_ms: hour }).strict()).min(1).max(2).optional(),
    /** How egress's last test of the access token after a 401 ended. Absent when none, and from older VMs. */
    confirm_test: z.object({ result: z.enum(STACK_CONFIRM_RESULTS), status: httpStatus.nullable(), hour_ms: hour }).strict().optional(),
    /** What the vendor's last 401 of the access token in use said of it, or a 403 that calls it revoked, until a new one came. Absent when none, and from older VMs. */
    auth_refusal: z.enum(STACK_AUTH_REFUSALS).optional(),
  })
  .strict();

const accountSchema = z
  .object({
    account_id: id,
    served: z.enum(STACK_SERVED),
    reason: z.enum(STACK_ACCOUNT_EXCLUSIONS).nullable(),
    sealed: z.object({ version: uintSchema, type: z.enum(STACK_CREDENTIAL_TYPES), expires_at_s: uintSchema.nullable() }).strict().nullable(),
    proxy_id: id.nullable(),
    in_flight_peak: z.object({ minute_ms: minute, value: u32 }).strict().nullable(),
    cooling: z.array(coolingSchema).max(STACK_REPORT_COOLING_MAX),
    windows: stackWindowsSchema,
    login: stackReportLoginSchema.nullable().optional(),
    /** Egress's refusals of a client the account does not take, by closed hour (client-class.ts); absent when none. */
    client_refusals: z
      .array(z.object({ hour_ms: hour, bucket: z.enum(CLIENT_REFUSAL_BUCKETS) }).strict())
      .min(1)
      .max(CLIENT_REFUSAL_HOURS_MAX)
      .refine((rows) => new Set(rows.map((r) => r.hour_ms)).size === rows.length, { message: "an hour is listed twice" })
      .optional(),
    /**
     * Requests the relay's software declined with no call that egress recorded, although this account takes their client,
     * was free and had not been used since it refused another client: by closed hour in CLIENT_HOUR_BUCKETS; an hour with fewer is left out. Of accounts with a client limit alone; no
     * client, request or time is named.
     * Absent when none and from a VM before it.
     */
    passed_over: z
      .array(z.object({ hour_ms: hour, bucket: z.enum(CLIENT_HOUR_BUCKETS) }).strict())
      .min(1)
      .max(CLIENT_REFUSAL_HOURS_MAX)
      .refine((rows) => new Set(rows.map((r) => r.hour_ms)).size === rows.length, { message: "an hour is listed twice" })
      .optional(),
  })
  .strict()
  .refine((a) => (a.served === "excluded") === (a.reason !== null), { message: "an excluded account names why, a served or paused one does not", path: ["reason"] });

/** A refusal reason: printable ASCII on one line. */
export const KMS_LEASE_REASON_PATTERN = /^[\x20-\x7e]+$/;

/**
 * An unreachable KMS lease error from a 4xx answer whose text still mentions `denied` (for example after a dstack
 * wording change that `kms-lease.mjs` does not classify yet), excluding known non-policy 4xx messages such as
 * `KMS self authorization failed` and `authorization backend unavailable`.
 */
export const KMS_LEASE_UNCLASSIFIED_DENIAL_PATTERN = /\b(?:answered|status=)\s*4\d\d\b[^\r\n]*\bdenied\b/i;
const KMS_LEASE_KNOWN_NON_POLICY_4XX =
  /KMS self authorization failed|authorization backend unavailable|auth api\b[^\r\n]*\breturned\b|Quote verification failed|the RPC root CA changed|Request failed with status=5\d\d/i;

/** Whether a KMS lease state looks like an unclassified 4xx denial from the KMS or guest agent. */
export function isUnclassifiedKmsLeaseDenial(
  lease: { readonly last_outcome: KmsLeaseOutcome | null; readonly last_error?: string | null } | null | undefined,
): boolean {
  if (lease === null || lease === undefined || lease.last_outcome !== "unreachable") return false;
  if (typeof lease.last_error !== "string" || lease.last_error === "") return false;
  return KMS_LEASE_UNCLASSIFIED_DENIAL_PATTERN.test(lease.last_error) && !KMS_LEASE_KNOWN_NON_POLICY_4XX.test(lease.last_error);
}

export const stackReportKmsLeaseSchema = z
  .object({
    /** Whether the relay's accounts are served now: the last answer allowed and the lease has not ended. */
    serving: z.boolean(),
    /** When the lease ends (Unix seconds); null before the VM's supervisor told the entry its lease. */
    lease_until_s: uintSchema.nullable(),
    /** When the last re-check started (Unix seconds); null before the first. */
    last_check_s: uintSchema.nullable(),
    last_outcome: z.enum(KMS_LEASE_OUTCOMES).nullable(),
    /** The KMS's refusal, while one holds; null otherwise. */
    refused_reason: z.string().max(KMS_LEASE_REASON_MAX).regex(KMS_LEASE_REASON_PATTERN).nullable(),
    /** Bounded printable error of the last unreachable check (step and error text, never key material); absent otherwise. */
    last_error: z.string().min(1).max(KMS_LEASE_ERROR_MAX).regex(KMS_LEASE_REASON_PATTERN).nullable().optional(),
  })
  .strict()
  .refine((l) => l.refused_reason === null || !l.serving, { message: "a refused lease does not serve", path: ["refused_reason"] })
  .refine((l) => (l.last_check_s === null) === (l.last_outcome === null), { message: "a re-check has an outcome, and only a re-check", path: ["last_outcome"] })
  .refine((l) => l.last_error === undefined || l.last_error === null || l.last_outcome === "unreachable", {
    message: "last_error applies only when last_outcome is unreachable",
    path: ["last_error"],
  });

/** The KMS lease as the report carries it, with JS numbers. */
export interface StackReportKmsLease {
  readonly serving: boolean;
  readonly lease_until_s: number | null;
  readonly last_check_s: number | null;
  readonly last_outcome: KmsLeaseOutcome | null;
  readonly refused_reason: string | null;
  readonly last_error?: string | null;
}

export const stackReportVaultSchema = z
  .object({
    /** The version the VM holds; null before its vault opened. */
    version: uintSchema.nullable(),
    /** When the VM wrote that version to its disk (ms); null when it did not. */
    persisted_ms: uintSchema.nullable(),
    /** Gray's copy's version as the VM last learned it; null before it read it. */
    copy_version: uintSchema.nullable(),
    /** Whether Gray holds the VM's version; null before the VM read Gray's copy. */
    copy_ok: z.boolean().nullable(),
  })
  .strict()
  .refine((v) => v.version !== null || v.persisted_ms === null, { message: "a write needs a version", path: ["persisted_ms"] });

/** The vault as the report carries it, with JS numbers. */
export interface StackReportVault {
  readonly version: number | null;
  readonly persisted_ms: number | null;
  readonly copy_version: number | null;
  readonly copy_ok: boolean | null;
}

/**
 * Aggregate pre-admission and in-entry refusal counters reported by a confidential lane entry (both on `/healthz` and
 * as an optional field of `stack.report`). Bounded closed enums and integer totals only; never carries workspace IDs,
 * API keys, user IDs, request IDs, relay IDs, model names, or body content.
 */
export const entryRefusalBucketSchema = z
  .object({
    reason: z.enum(ENTRY_REFUSAL_REASONS),
    route_class: z.enum(ENTRY_ROUTE_CLASSES),
    count: uintSchema.min(1n),
  })
  .strict();

export const entryRefusalsSchema = z
  .object({
    total: uintSchema,
    by: z
      .array(entryRefusalBucketSchema)
      .max(ENTRY_REFUSAL_BUCKETS_MAX)
      .refine((buckets) => new Set(buckets.map((b) => `${b.reason}\0${b.route_class}`)).size === buckets.length, {
        message: "an entry refusal (reason, route_class) bucket is listed twice",
      }),
  })
  .strict()
  .refine((v) => v.by.reduce((sum, b) => sum + b.count, 0n) === v.total, {
    message: "entry_refusals.total must equal the sum of bucket counts",
    path: ["total"],
  });

export const stackReportSchema = z
  .object({
    relay_id: id,
    seq: uintSchema,
    boot: z.object({ started_minute_ms: minute, egress_started_minute_ms: minute.nullable(), lease_expires_at_s: uintSchema.nullable() }).strict(),
    config: z
      .object({
        console_version: uintSchema.nullable(),
        fetched_current: z.boolean(),
        fetched_minute_ms: minute.nullable(),
        absent: z.enum(STACK_CONFIG_ABSENT).nullable(),
        /**
         * The version whose account table egress itself last took (its 204), null when it holds none, as after its
         * restart. `console_version` is what the lane last fetched, which egress may not have. Absent: not enforcing.
         */
        egress_console_version: uintSchema.nullable().optional(),
      })
      .strict(),
    cooling: z.object({ mode: z.enum(STACK_COOLING_MODES).nullable(), digest: hex64.nullable() }).strict(),
    counters: z
      .object({
        request_unknown: uintSchema,
        attempts_exceeded: uintSchema,
        attempts_accepted: uintSchema.optional(),
        body_changed: uintSchema.optional(),
        headers_changed: uintSchema.optional(),
        body_added_bytes: uintSchema.optional(),
        body_removed_bytes: uintSchema.optional(),
        high_risk_beta_observed: uintSchema.optional(),
        exclude_beta_observed: uintSchema.optional(),
        login_placeholder_observed: uintSchema.optional(),
        ticket_redials: uintSchema.optional(),
      })
      .strict()
      .nullable(),
    accounts: z
      .array(accountSchema)
      .max(STACK_ACCOUNTS_MAX)
      .refine((as) => new Set(as.map((a) => a.account_id)).size === as.length, { message: "an account is listed twice" }),
    sealed_unnamed: u32,
    routes_excluded: z
      .array(z.object({ protocol: z.string().regex(/^[a-z0-9_]{1,64}$/), requested_model: model, reason: z.enum(["route_unserved", "route_conflict"]) }).strict())
      .max(STACK_REPORT_ROUTES_MAX),
    appends_excluded: z.array(z.object({ append_id: id, reason: z.enum(["append_digest_mismatch", "appends_over_limit"]) }).strict()).max(STACK_REPORT_APPENDS_MAX),
    relay_image: z.string().max(512).regex(STACK_REPORT_RELAY_IMAGE_PATTERN).nullable().optional(),
    /** The boot's first violation the console has not taken (docs/design/relay-ejection.md); absent when none. */
    violation: stackViolationSchema.optional(),
    /** P2c-2: the VM's KMS lease (H9); absent without one. */
    kms_lease: stackReportKmsLeaseSchema.optional(),
    /** P2e: the VM's vault (§3.1, 13.4); absent without one. */
    vault: stackReportVaultSchema.optional(),
    /** Aggregate pre-admission and in-entry refusal counters since boot; absent from older entries. */
    entry_refusals: entryRefusalsSchema.optional(),
    /** What the VM understands (client-class.ts); absent from a VM before it. */
    capabilities: stackCapabilitiesSchema.optional(),
  })
  .strict();
export type StackReportDto = z.infer<typeof stackReportSchema>;

export const stackReportAnswerSchema = z.object({ recorded: z.boolean() }).strict();
export type StackReportAnswerDto = z.infer<typeof stackReportAnswerSchema>;

/** One cooling entry of an account, with JS numbers. */
export interface StackReportCooling {
  readonly model: string | null;
  readonly kind: StackCoolingKind;
  readonly until_minute_ms: number | null;
  readonly rule_id: string;
  readonly class: StackAttemptClass;
  readonly vendor_code: StackVendorCode;
  readonly set_minute_ms: number;
  readonly gen: number;
  readonly observed: boolean;
  readonly clears: readonly (typeof STACK_RULE_CLEARS)[number][];
  /** AF-06.3: TEE-owned credential generation when `clears` includes `"credential"`. */
  readonly cred_gen?: number;
}
/** One vendor window of an account, with JS numbers. */
export interface StackReportWindow {
  readonly key: StackWindowKey;
  readonly window_minutes: number | null;
  readonly used_percent: number | null;
  readonly status: StackWindowStatus | null;
  readonly claim: StackWindowClaim | null;
  readonly resets_at_minute_ms: number | null;
  readonly observed_minute_ms: number;
}
/** One account of the report, with JS numbers. */
export interface StackReportAccount {
  readonly account_id: string;
  readonly served: (typeof STACK_SERVED)[number];
  readonly reason: (typeof STACK_ACCOUNT_EXCLUSIONS)[number] | null;
  readonly sealed: { readonly version: number; readonly type: (typeof STACK_CREDENTIAL_TYPES)[number]; readonly expires_at_s: number | null } | null;
  readonly proxy_id: string | null;
  readonly in_flight_peak: { readonly minute_ms: number; readonly value: number } | null;
  readonly cooling: readonly StackReportCooling[];
  readonly windows: readonly StackReportWindow[];
  /** A password account's sign-in inside the VM; absent for every other account and from an entry older than it. */
  readonly login?: StackReportLogin | null;
  /** Egress's refusals of a client the account does not take, by closed hour; absent when none. */
  readonly client_refusals?: readonly { readonly hour_ms: number; readonly bucket: ClientRefusalBucket }[];
  /** Requests declined without asking egress though the account takes their client and was free, by closed hour. */
  readonly passed_over?: readonly { readonly hour_ms: number; readonly bucket: ClientHourBucket }[];
}
/** A password account's sign-in as the report carries it, with JS numbers. */
export interface StackReportLogin {
  readonly by: (typeof STACK_LOGIN_BY)[number];
  readonly state: StackLoginState;
  readonly failures: number;
  readonly last: { readonly outcome: "ok" | "failed"; readonly code: StackLoginCode | null; readonly hour_ms: number } | null;
  readonly last_ok_hour_ms: number | null;
  readonly vm_sign_in?: true;
  readonly has_refresh_token?: boolean;
  readonly vendor_error?: StackVendorError;
  readonly lost_answers?: number;
  readonly renewals?: readonly StackVendorCall<StackRenewalResult>[];
  readonly confirm_test?: StackVendorCall<StackConfirmResult>;
  readonly auth_refusal?: StackAuthRefusal;
}
/** How one call of egress's to the vendor's token endpoint, or its test of a token, ended. */
export interface StackVendorCall<R> {
  readonly result: R;
  readonly status: number | null;
  readonly hour_ms: number;
}
/** The report with JS numbers. */
/**
 * The relay's own request changes since egress started (docs/relay-request-changes.md), from an egress that counts
 * them: the calls egress accepted, those whose body or headers the relay changed, and the body bytes the relay's
 * changes added and removed (the receipts' totals). A relay padding requests to inflate token bills shows here.
 */
export interface StackRelayChangeCounters {
  readonly attempts_accepted: number;
  readonly body_changed: number;
  readonly headers_changed: number;
  readonly body_added_bytes: number;
  readonly body_removed_bytes: number;
}

/**
 * Egress's observe counters since it started (docs/relay-request-changes.md): relay-added `anthropic-beta` values
 * on the closed high-risk list under `relay_changes: "allow"`, relay-added or client-absent beta headers under
 * `"exclude"`, login placeholders not placed as a whole value, and vendor connections made again without a TLS session
 * ticket after a handshake with one failed. Each is absent from an egress that does not count
 * it and from an entry older than it: absent means not counted, never zero.
 */
export interface StackObserveCounters {
  readonly high_risk_beta_observed: number;
  readonly exclude_beta_observed: number;
  readonly login_placeholder_observed: number;
  readonly ticket_redials: number;
}
/** The observe counters' names, the ones `stack.report` may drop for an older bridge (`counters` keys). */
export const STACK_OBSERVE_COUNTERS = ["high_risk_beta_observed", "exclude_beta_observed", "login_placeholder_observed", "ticket_redials"] as const satisfies readonly (keyof StackObserveCounters)[];

export interface StackReport {
  readonly relay_id: string;
  readonly seq: number;
  readonly boot: { readonly started_minute_ms: number; readonly egress_started_minute_ms: number | null; readonly lease_expires_at_s: number | null };
  readonly config: { readonly console_version: number | null; readonly fetched_current: boolean; readonly fetched_minute_ms: number | null; readonly absent: (typeof STACK_CONFIG_ABSENT)[number] | null; readonly egress_console_version?: number | null };
  readonly cooling: { readonly mode: StackCoolingMode | null; readonly digest: string | null };
  readonly counters: ({ readonly request_unknown: number; readonly attempts_exceeded: number } & Partial<StackRelayChangeCounters> & Partial<StackObserveCounters>) | null;
  readonly accounts: readonly StackReportAccount[];
  readonly sealed_unnamed: number;
  readonly routes_excluded: readonly { readonly protocol: string; readonly requested_model: string; readonly reason: "route_unserved" | "route_conflict" }[];
  readonly appends_excluded: readonly { readonly append_id: string; readonly reason: "append_digest_mismatch" | "appends_over_limit" }[];
  /** S55: the boot's relay image; absent from an entry older than S55. */
  readonly relay_image?: string | null;
  /** The boot's first violation the console has not taken; absent when none (docs/design/relay-ejection.md). */
  readonly violation?: StackViolation;
  /** P2c-2: the VM's KMS lease (H9); absent from a VM without one and from an entry older than it. */
  readonly kms_lease?: StackReportKmsLease;
  /** P2e: the VM's vault (§3.1, 13.4); absent from a VM without one and from an entry older than it. */
  readonly vault?: StackReportVault;
  /** Aggregate pre-admission and in-entry refusal counters since boot; absent from older entries. */
  readonly entry_refusals?: EntryRefusalCounters;
  /** What the VM understands (client-class.ts); absent from a VM before it. */
  readonly capabilities?: readonly string[];
}

/** The report the console stores: the wire report with JS numbers. */
export function stackReportOf(dto: StackReportDto): StackReport {
  return numbersOfJson(dto, "") as StackReport;
}

/** The wire report of `report` (the entry's side): integers to bigints, then the strict schema (a malformed one throws). */
export function stackReportDtoOf(report: StackReport): StackReportDto {
  const parsed = stackReportSchema.safeParse(integersOfJson(report, ""));
  if (!parsed.success) throw new BridgeWireError("invalid_document", parsed.error.issues[0]?.path.map(String).join(".") ?? null, "the report is not its wire shape");
  return parsed.data;
}

/** `report` (JS numbers, as the bridge hands it on) checked again by the wire's schema: the console's own guard. */
export function checkedStackReport(report: unknown): StackReport {
  return stackReportOf(stackReportDtoOf(report as StackReport));
}

// The storage projection can outlive the entry that wrote it. Ignore additional stored metadata and accept
// records predating optional diagnostics. The signed wire decoder above remains strict.
const storedAccountSchema = accountSchema.strip();

export function storedReportAccount(value: unknown): StackReportAccount | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  try {
    const account = { proxy_id: null, in_flight_peak: null, reason: null, ...value };
    const parsed = storedAccountSchema.safeParse(integersOfJson(account, ""));
    if (!parsed.success) return null;
    // A VM before CLIENT_HOUR_BUCKETS also sent the range of fewer than ten.
    const { client_refusals, ...rest } = numbersOfJson(parsed.data, "") as StackReportAccount;
    const told = client_refusals?.filter((row) => row.bucket !== "1-9") ?? [];
    return told.length === 0 ? rest : { ...rest, client_refusals: told };
  } catch {
    return null;
  }
}

/**
 * The stored account as the publication decision reads it (stack-supply.ts `covered` and `standing`): any object with
 * the members the coverage states read (`cooling`, `windows`, `served`), whatever else it holds or lacks and whichever
 * account_id it names, as gray-jobs and the console's coverage read it before `storedReportAccount`. A row that
 * projection rejects must not take a reported relay's route away. Answering, observations and the panel read
 * `storedReportAccount`.
 */
export function coverageReportAccount(value: unknown): StackReportAccount | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const { cooling, windows, served } = value as Record<string, unknown>;
  return Array.isArray(cooling) && Array.isArray(windows) && typeof served === "string" ? (value as StackReportAccount) : null;
}

/** A minute of `ms`, floored: how the entry writes a start time (S33 rule 3). */
export function floorMinute(ms: number): number {
  return ms - (ms % 60_000);
}

/** A minute of `ms`, ceiled: how the entry writes an end time (S33 rule 3). */
export function ceilMinute(ms: number): number {
  const rest = ms % 60_000;
  return rest === 0 ? ms : ms - rest + 60_000;
}

export { THRESHOLD_TIER_FIELDS, violationEjectionTier, type EjectionTier } from "./ejection-tier.ts";
