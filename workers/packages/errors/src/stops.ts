/** Why no further attempt was made (the request log's `retry_stop`), in the server's order (`Stop::ALL`). */
export const STOPS = [
  "served",
  "class",
  "attempts",
  "operator_cap",
  "deadline",
  "time_left",
  "client_left",
  "client_retrying",
  "budget",
  "retry_concurrency",
  "circuit",
  "capacity",
  "quota",
  "price",
  "should_retry_false",
  "retry_after_too_long",
  "possible_work",
  "side_effect",
  "gate",
  "held_refusal",
  "unvouched_tool_ids",
  "request_body_limit",
  // The only routes left were of suppliers whose upstream account a vendor's block holds the request's client
  // and tool shape off: their gate paused, or its one re-test lease out on another attempt.
  "account_block",
  "no_route",
  "committed",
  "invariant",
] as const;

export type Stop = (typeof STOPS)[number];
