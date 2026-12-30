import { z } from "zod";

/**
 * Accepted clients per account of a relay stack: what the lane's wire says of a client application, and of which side
 * understands it (docs/confidential-lane-stack-routing.md, route `accepted_clients`).
 *
 * An id is one of `@gray/client-apps` CONFIRMED_CLIENT_APP_IDS. The wire holds it to the ids' form and not to that list:
 * the entry, the VM and the console are released apart, and an application one of them knows first must not make another
 * refuse a whole configuration or a request. The writers hold it to the list (the console on a save, the entry as it
 * classifies); a VM compares ids and needs no list.
 */

/** A request whose client the entry does not know as a confirmed application. Never a member of a list. */
export const UNKNOWN_CLIENT_CLASS = "unknown";
/** The most applications one list names (`@gray/client-apps` ACCEPTED_CLIENTS_MAX). */
export const ACCEPTED_CLIENTS_LIST_MAX = 64;

const CLIENT_ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,63}$/;

/** The class of a request's client: a confirmed application's id, or `unknown`. No version, name or `User-Agent` text. */
export const clientClassSchema = z.string().regex(CLIENT_ID_PATTERN);

/** The applications an account takes: sorted, each once; empty, it takes none. */
export const acceptedClientsListSchema = z
  .array(clientClassSchema.refine((id) => id !== UNKNOWN_CLIENT_CLASS, { message: "an account that takes unknown clients takes every client: null" }))
  .max(ACCEPTED_CLIENTS_LIST_MAX)
  .refine((ids) => ids.every((id, i) => i === 0 || ids[i - 1]! < id), { message: "accepted clients are sorted, each once" });

/**
 * What a VM says it understands, in its `stack.config` request and its `stack.report`. `account_accepted_clients`: the
 * lane reads the accounts' lists and its egress enforces them. The console sends such a member only for a request that
 * names it, since a VM before it refuses a configuration with a member it does not know.
 */
export const STACK_CAPABILITY_ACCEPTED_CLIENTS = "account_accepted_clients";
/** The most capabilities one message names. */
export const STACK_CAPABILITIES_MAX = 16;
/** A word the reader does not know is passed over, not refused: a VM may be newer than its console. */
export const stackCapabilitiesSchema = z
  .array(z.string().regex(/^[a-z][a-z0-9_]{0,63}$/))
  .max(STACK_CAPABILITIES_MAX)
  .refine((words) => new Set(words).size === words.length, { message: "a capability is named twice" });

/**
 * How often egress refused a relay's call because the account does not take the request's client: per account and closed
 * UTC hour, in ranges, so no count or time of a single request leaves the VM. `1-9` comes only from a VM before CLIENT_HOUR_BUCKETS:
 * the wire still takes it, and the console leaves it out (`storedReportAccount`).
 */
export const CLIENT_REFUSAL_BUCKETS = ["1-9", "10-99", "100+"] as const;
export type ClientRefusalBucket = (typeof CLIENT_REFUSAL_BUCKETS)[number];
/**
 * The ranges a VM reports of `client_refusals` and `passed_over`. An hour with fewer than ten stays in the VM: with one
 * client on a list and one request in the hour, it would name that request's client.
 */
export const CLIENT_HOUR_BUCKETS = ["10-99", "100+"] as const satisfies readonly ClientRefusalBucket[];
export type ClientHourBucket = (typeof CLIENT_HOUR_BUCKETS)[number];
/** The most closed hours one account's report names. */
export const CLIENT_REFUSAL_HOURS_MAX = 24;

/** The range `count` falls in; null for fewer than ten, which are not reported. */
export function clientHourBucketOf(count: number): ClientHourBucket | null {
  return count < 10 ? null : count < 100 ? "10-99" : "100+";
}
