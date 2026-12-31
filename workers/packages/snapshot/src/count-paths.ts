/**
 * Leaves token counts out of a read of `request_logs r`'s route attempts that judges how a route serves generation: a
 * provider limits counting apart from it, and a relay may decline a count and serve every message, or the reverse. The
 * paths are the gateway's (paths.ts `countTokensProtocol`): Anthropic's `/v1/messages/count_tokens` and Gemini's
 * `{model}:countTokens`.
 */
export const NOT_A_TOKEN_COUNT_SQL = "(r.path LIKE '%/count_tokens' OR r.path LIKE '%:countTokens') IS NOT TRUE";
