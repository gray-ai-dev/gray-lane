/**
 * What a generation request offers to tell its conversation from others (`conversation_source` of the routing record,
 * docs/utility-routing-reads.md "The record"): one closed word, for reading how prompt caching does with and without a
 * conversation id. It says what is there, not what a relay was sent.
 */
import type { CanonicalRequest } from "@gray/protocol";
import type { ConversationSource } from "@gray/routing";

/** The least estimated input whose prefix an API without breakpoints caches (OpenAI's prompt caching minimum). */
const CACHED_PROMPT_TOKENS = 1024n;

export interface ConversationFacts {
  readonly sessionId: string | null;
  /**
   * An earlier turn left state this request continues from. A first turn's own affinity id (`laneZdrAffinityId`) does not
   * count: it is random, so it ties no two requests together.
   */
  readonly continues: boolean;
  readonly request: Pick<CanonicalRequest, "protocol" | "cache_hints">;
  /** The body was read whole; else it has no prefix to go by, as for the affinity key (serve-model.ts). */
  readonly whole: boolean;
  readonly estimatedInput: bigint;
}

/** The first that applies of a session header, continued state, a stated cache key and a prompt that caches; else `none`. */
export function conversationSource(facts: ConversationFacts): ConversationSource {
  if (facts.sessionId !== null) return "client";
  if (facts.continues) return "continuation";
  const hints = facts.request.cache_hints;
  if (hints !== null && hints.key !== null) return "cache_key";
  if (!facts.whole) return "none";
  const caches = facts.request.protocol === "anthropic_messages" ? hints !== null && (hints.read || hints.write) : facts.estimatedInput >= CACHED_PROMPT_TOKENS;
  return caches ? "prefix" : "none";
}
