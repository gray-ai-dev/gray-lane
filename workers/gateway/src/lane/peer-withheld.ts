import { EVENT_RELAY_STACK_CHANGED, EVENT_RELAY_STACK_CHANGES_OVERFLOW } from "@gray/attest";
import { get, isObject, parseSerdeBytes, type Json } from "@gray/json";
import { readUnverifiedBootClaims } from "@gray/lane-verify/peer";
import { RELEASES_WITHHELD } from "./withheld-releases.ts";

/**
 * Which inner receipts the entry withholds (`GET /v1/aci/receipts/{id}/peers/{n}`, receipt-route.ts): those that do not
 * keep egress's rule for private values (docs/relay-request-changes.md section 3), which are
 *
 * - by what they list: a private value, or a change below a private member (`/metadata/user_id`), which the rule records
 *   at the member;
 * - by their release: digests of changes (`relay_stack.changes_overflow`) from a stack release that is not known to keep
 *   the rule. A digest does not show what it covers, so the release the stack VM's report measured decides.
 *
 * The receipt is signed and the outer one names its digest, so the record is answered `410 peer_receipt_withheld` as a
 * whole, which gray-lane-verify 1.22.0 reports as PARTIAL.
 *
 * The lists are egress's `stackPrivateMembers` and `stackPublicHeaders` (deploy/tee/egress/stack_changes.go), written here
 * a second time; peer_withheld_lists_test.go there holds them equal.
 */
export const PEER_RECEIPT_WITHHELD = "peer_receipt_withheld";

export const PRIVATE_CHANGE_MEMBERS: readonly string[] = ["client_metadata", "container", "conversation", "metadata", "prompt", "prompt_cache_key", "safety_identifier", "user"];

export const PUBLIC_CHANGE_HEADERS: readonly string[] = [
  "accept",
  "accept-encoding",
  "anthropic-beta",
  "anthropic-dangerous-direct-browser-access",
  "anthropic-version",
  "openai-beta",
  "x-app",
];

const BILLING_BLOCK = /x-anthropic-billing-header/i;

/** `by_release`: the receipt lists nothing private, and its digests are served or withheld by its release (`keepsRule`). */
export type PeerReceiptVerdict = "served" | "withheld" | "by_release";

/** What an inner receipt's bytes decide. Bytes that do not read as JSON are withheld: nobody can say what they hold. */
export function peerReceiptVerdict(receipt: Uint8Array): PeerReceiptVerdict {
  let value: Json;
  try {
    value = parseSerdeBytes(receipt);
  } catch {
    return "withheld";
  }
  const events = get(value, "event_log");
  if (!Array.isArray(events)) return "served";
  if (events.some((event) => get(event, "type") === EVENT_RELAY_STACK_CHANGED && (entries(event, "body").some(privateBody) || entries(event, "headers").some(privateHeader)))) return "withheld";
  return events.some((event) => get(event, "type") === EVENT_RELAY_STACK_CHANGES_OVERFLOW) ? "by_release" : "served";
}

/**
 * Whether the stack release `report` measured keeps the rule: on the environment's signed stack list (`named`) and not in
 * RELEASES_WITHHELD. A report without a readable release keeps nothing. Null when the list cannot be read now. The entry
 * verified the report when it took the attempt, so it is read here and not verified again.
 */
export async function keepsRule(report: Json, named: (composeHash: string) => Promise<boolean | null>): Promise<boolean | null> {
  const claims = await readUnverifiedBootClaims(report);
  return claims === null || RELEASES_WITHHELD.has(claims.composeHash) ? false : named(claims.composeHash);
}

function entries(event: Json, member: string): readonly Json[] {
  const list = get(event, member);
  return Array.isArray(list) ? list.filter(isObject) : [];
}

function privateBody(entry: Json): boolean {
  const value = get(entry, "value_jcs");
  const [, member = "", ...below] = String(get(entry, "path")).split("/");
  if (PRIVATE_CHANGE_MEMBERS.includes(member)) return typeof value === "string" || below.length > 0;
  return typeof value === "string" && BILLING_BLOCK.test(value);
}

function privateHeader(entry: Json): boolean {
  return typeof get(entry, "value") === "string" && !PUBLIC_CHANGE_HEADERS.includes(String(get(entry, "name")));
}
