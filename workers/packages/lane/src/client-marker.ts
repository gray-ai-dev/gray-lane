/**
 * gray-client's marker (2026-12-14). A request gray-client sends to Gray and verifies the answer of carries
 * `x-gray-client: lane-verify/<version>`, the version of the gray-lane-verify it bundles, so Gray can tell which
 * response rewrite policies that verifier undoes. A stack route writes a
 * gray-lane-response-rewrites-v2 rewrite into its receipt at once for a client whose verifier knows v2 (1.13.0 and
 * later), and for unmarked traffic only from the published rollout date on.
 *
 * The header is not signed and grants nothing. A client that claims a verifier it does not have only gets receipts
 * its own verifier cannot tie; every receipt still verifies against the vendor's events as before.
 *
 * Several product tokens may stand in the value, separated by spaces (`gray-client/0.1.0 lane-verify/1.13.0`); the
 * `lane-verify/` token is read, and a value without exactly one well-formed one names no verifier.
 *
 * No imports: gray-client bundles this file into its small startup bundle.
 */

/** The request header gray-client names its bundled verifier in. */
export const GRAY_CLIENT_HEADER = "x-gray-client";

/** The first gray-lane-verify that undoes gray-lane-response-rewrites-v2 (`fill_output`). */
export const RESPONSE_REWRITES_V2_LANE_VERIFY: readonly [number, number, number] = Object.freeze([1, 13, 0]) as readonly [number, number, number];

/** The header's value for a client that bundles gray-lane-verify `laneVerifyVersion`. */
export function grayClientMarker(laneVerifyVersion: string): string {
  return `lane-verify/${laneVerifyVersion}`;
}

const TOKEN = /^lane-verify\/(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$/;

/** The gray-lane-verify version a header value names, or null when it names none (absent, malformed, or two). */
export function markerLaneVerifyVersion(value: string | null | undefined): readonly [number, number, number] | null {
  if (typeof value !== "string" || value.length > 256) return null;
  const tokens = value.split(/[ \t]+/).filter((token) => token.startsWith("lane-verify/"));
  if (tokens.length !== 1) return null;
  const match = TOKEN.exec(tokens[0]!);
  return match === null ? null : [Number(match[1]), Number(match[2]), Number(match[3])];
}

/** Whether a header value names a gray-lane-verify that undoes gray-lane-response-rewrites-v2. */
export function markerKnowsResponseRewritesV2(value: string | null | undefined): boolean {
  const version = markerLaneVerifyVersion(value);
  if (version === null) return false;
  for (let at = 0; at < 3; at += 1) {
    if (version[at]! !== RESPONSE_REWRITES_V2_LANE_VERIFY[at]!) return version[at]! > RESPONSE_REWRITES_V2_LANE_VERIFY[at]!;
  }
  return true;
}
