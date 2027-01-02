/**
 * The token-count limit per workspace (`POST /v1/messages/count_tokens`, `:countTokens`). A count takes no balance and
 * holds nothing, so without a limit of its own a workspace with nothing in it could send as many as its keys' rate
 * limits add up to, each reaching the account shard and a provider. The limit is a token bucket per workspace on this
 * isolate: on an entry, the long-lived process that serves the confidential lane, it holds for the replica.
 *
 * Sized from production's token counts, 2026-12-07 to 12-14 (read-only aggregate): 916 counts from 9 workspaces, at most
 * 43 from one workspace in any 10 s or any minute. Claude Code's `/context` sends about 26 counts at once in a bare home
 * and one more per skill, agent or MCP item (first-pass probe, 2026-12-14), so the bucket lets 300 through at once,
 * several such calls of a team in one workspace, and refills one a second, which holds a flood to about one count a
 * second per replica. Entries that share a machine divide both (lane/machine-share.ts), with room for one `/context` call
 * in each at the least.
 */
import { ApiError } from "@gray/errors";
import { machineRate, machineShare } from "../lane/machine-share.ts";
import { KeyStatusBurstLimiter } from "../listings.ts";

/** Counts one workspace may send at once before the refill paces it. */
export const COUNT_WORKSPACE_BURST = 300;
/** Counts per second the bucket refills: 60 a minute. */
export const COUNT_WORKSPACE_REFILL_PER_SECOND = 1;
/** What one of a machine's entries lets through at once at the least. */
const COUNT_WORKSPACE_BURST_LEAST = 40;
/** Workspaces the bucket map keeps; a full one forgets refilled buckets first, then the oldest. */
const COUNT_WORKSPACE_MAX_TRACKED = 4096;

const burst = (): number => machineShare(COUNT_WORKSPACE_BURST, COUNT_WORKSPACE_BURST_LEAST);
const refill = (): number => machineRate(COUNT_WORKSPACE_REFILL_PER_SECOND);

/** Made with the first count: the entry's share is known by then. */
let limiter: KeyStatusBurstLimiter | null = null;

/**
 * Takes one count for `workspaceId` at `nowMs`: null when it may go on, else the 429 the caller is answered with
 * (`key_rate_limit`, `limit_source` `workspace_rate_limit`, `retry-after` until the next count is free).
 */
export function takeWorkspaceCount(workspaceId: string, nowMs: number): ApiError | null {
  limiter ??= new KeyStatusBurstLimiter(burst(), refill(), COUNT_WORKSPACE_MAX_TRACKED);
  const taken = limiter.take(workspaceId, nowMs);
  if (taken.allowed) return null;
  return workspaceCountRefusal(taken.retryAfterSeconds);
}

/** The 429 for a workspace past its token-count limit: the bucket's numbers in the message and `x-ratelimit-limit`. */
export function workspaceCountRefusal(retryAfter: bigint): ApiError {
  return new ApiError(429, "key_rate_limit")
    .withMessage(`This workspace reached its token count limit of ${burst()} at once, then ${refill() >= 1 ? `${refill()} per second` : `${Math.round(refill() * 60)} per minute`}. Retry in ${retryAfter} ${retryAfter === 1n ? "second" : "seconds"}.`)
    // Not the key's catalog help: no key setting changes a workspace's limit.
    .withHelp(null)
    .withMeta("limit_source", "workspace_rate_limit")
    .withMeta("remedy_hint", "Wait for retry-after, then count tokens again.")
    .withRetryAfter(retryAfter)
    .withHeader("x-ratelimit-limit", String(burst()))
    .withHeader("x-ratelimit-remaining", "0");
}

/** Forgets every workspace's bucket (tests only). */
export function resetWorkspaceCountLimiter(): void {
  limiter = null;
}
