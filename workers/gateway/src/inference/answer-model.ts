/**
 * The model name an upstream's answer gives, for the record (`response_model`, docs/design/wide-events.md) and for nothing
 * else.
 */
import { get, type Json } from "@gray/json";
import type { Protocol } from "@gray/protocol";

/**
 * A model id's form (docs/api-contract.md, `requested_model`). The upstream writes this field, so a sentence or a piece of
 * the answer in it is not kept: Gray stores no text of an answer with a request's record.
 */
const MODEL_NAME = /^[A-Za-z0-9][A-Za-z0-9._:@+/-]{0,255}$/;

/** The name in a whole answer or in one event of a stream, as given; null when it gives none of a model id's form. */
export function answerModel(protocol: Protocol, payload: Json): string | null {
  const name = named(protocol, payload);
  return typeof name === "string" && MODEL_NAME.test(name) ? name : null;
}

function named(protocol: Protocol, payload: Json): Json | undefined {
  switch (protocol) {
    case "open_ai_chat":
      return get(payload, "model");
    case "open_ai_responses":
      // `response.created` and the events that carry the response; a whole answer is that response.
      return get(get(payload, "response"), "model") ?? get(payload, "model");
    case "anthropic_messages":
      return get(get(payload, "message"), "model") ?? get(payload, "model");
    case "gemini":
      return get(payload, "modelVersion");
    default:
      return undefined;
  }
}
