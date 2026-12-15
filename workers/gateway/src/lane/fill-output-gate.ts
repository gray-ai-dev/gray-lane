/**
 * Whether an entry asks a stack VM to fill a streamed Codex answer's empty terminal output (`fill_output` in
 * `x-gray-peer-reads`, @gray/lane-wire peer.ts): the stack VM's inner receipt then declares
 * gray-lane-response-rewrites-v2 `fill_output`, which a verifier before gray-lane-verify 1.13.0 reports as FAIL. So the
 * entry asks only when the client can verify it (ruled 2026-12-14 05:03Z):
 *
 * - never for a client that sent `x-gray-receipt-rewrites: v1` (an opt-out for any verifier that reads v1 only);
 * - at once for a client whose `x-gray-client` marker names gray-lane-verify 1.13.0 or later (@gray/lane
 *   client-marker.ts), and never for one whose marker names an older verifier;
 * - for unmarked traffic (SDK users, gray-clients that send no marker) only once the rollout has started:
 *   `FILL_OUTPUT_UNMARKED`, off until 72 hours after the v2-aware gray-lane-verify and gray-client releases are both
 *   published and announced, then switched on by its own change.
 *
 * An entry's own Codex lane route fills with no such gate (relay.ts `fillOutput`): its receipt hashes the bytes sent.
 * Pure: the caller passes the request's headers.
 */
import { GRAY_CLIENT_HEADER, markerKnowsResponseRewritesV2, markerLaneVerifyVersion } from "@gray/lane";

/** A client's opt-out from response rewrite policies after v1 (its only value read: `v1`). */
export const RECEIPT_REWRITES_HEADER = "x-gray-receipt-rewrites";

/** The rollout for clients that name no verifier. Off: switched on by its own change, on the release conductor's word. */
export const FILL_OUTPUT_UNMARKED = false;

/** Whether the entry names `fill_output` for a stack attempt of a request with these headers. */
export function stackFillOutputWanted(headers: Headers, unmarked: boolean = FILL_OUTPUT_UNMARKED): boolean {
  if (headers.get(RECEIPT_REWRITES_HEADER)?.trim().toLowerCase() === "v1") return false;
  const marker = headers.get(GRAY_CLIENT_HEADER);
  if (markerLaneVerifyVersion(marker) !== null) return markerKnowsResponseRewritesV2(marker);
  return unmarked;
}
