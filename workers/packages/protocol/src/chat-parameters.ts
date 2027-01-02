/**
 * The Chat Completions parameters `GET /v1/models` lists (`supported_parameters`), by OpenRouter's names: the one list
 * the model listing is made from and the Chat parser reads its fields by (request.ts `chatParameter`).
 *
 * - `needs`: what lists it for a model: nothing (`null`), the reference catalog's sampling controls (`sampling`), or a
 *   capability a live route proved; `reasoning_levels` is proved reasoning on a model whose effort levels are known.
 * - `use`: `read` when the Chat parser reads the field and a request's value changes what it makes of the request;
 *   `sent` when the parser does not read it. A native route gets either as sent; a translated one gets what its
 *   translator makes of it. `structured_outputs` is a name for `response_format`'s JSON schema: the field itself asks
 *   for nothing.
 */
export const CHAT_PARAMETERS = [
  { name: "max_tokens", needs: null, use: "read" },
  { name: "temperature", needs: "sampling", use: "sent" },
  { name: "top_p", needs: "sampling", use: "sent" },
  { name: "stop", needs: "sampling", use: "sent" },
  { name: "tools", needs: "tools", use: "read" },
  { name: "tool_choice", needs: "tools", use: "read" },
  { name: "response_format", needs: "structured_output", use: "read" },
  { name: "structured_outputs", needs: "structured_output", use: "sent" },
  { name: "reasoning", needs: "reasoning", use: "read" },
  { name: "include_reasoning", needs: "reasoning", use: "read" },
  { name: "reasoning_effort", needs: "reasoning_levels", use: "read" },
] as const;

export type ChatParameter = (typeof CHAT_PARAMETERS)[number];
/** The parameters the parser reads. */
export type ReadChatParameter = Extract<ChatParameter, { readonly use: "read" }>["name"];
