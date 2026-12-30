/**
 * Who runs a tool a request declares: the client, on its own machine, or the vendor. One definition for the retry rules
 * (@gray/errors dispatch.ts: a tool the vendor runs must not run twice) and the hold (pricing-features.ts: what it adds
 * is input the body does not show).
 */
import { type Json, asArray, asStr, get, isObject } from "@gray/json";
import type { Protocol } from "./types.ts";

/**
 * Typed Anthropic tools that run on the client (computer use, bash, text editor, memory): their results come back in the
 * next request's body.
 */
const ANTHROPIC_CLIENT_TOOL_PREFIXES = ["bash_", "text_editor_", "computer_", "memory_"] as const;

/** OpenAI tool types that run on the client: a function, a custom tool, computer use, a local shell, apply_patch. */
const OPENAI_CLIENT_TOOL_TYPES: ReadonlySet<string> = new Set(["function", "custom", "computer", "computer_use_preview", "computer_use", "local_shell", "apply_patch"]);

/** The Gemini `tools` members that are client functions. */
const GEMINI_CLIENT_MEMBERS: readonly string[] = ["functionDeclarations", "function_declarations"];

/** A declared tool's `type`, lower-cased. */
export function toolType(tool: Json): string | undefined {
  return asStr(get(tool, "type"))?.toLowerCase();
}

/**
 * Who runs a declared tool. `vendor` for every tool not known to run on the client. `unstated`: an OpenAI entry with no
 * `type`, which a vendor refuses, or a `shell` with no `environment`, whose default OpenAI does not say. The retry rules
 * take it for the vendor's, the hold passes it over.
 *
 * A Responses `namespace` is what it holds: Codex groups its own functions in them (seen from codex-cli 0.178.0,
 * 2026-12-30), so one of client tools alone is the client's. OpenAI's `shell` is the client's in the `local`
 * `environment`; a container is OpenAI's.
 */
export function toolRunner(protocol: Protocol, tool: Json): "client" | "vendor" | "unstated" {
  if (protocol === "gemini") return !isObject(tool) || Object.keys(tool).every((k) => GEMINI_CLIENT_MEMBERS.includes(k)) ? "client" : "vendor";
  const type = toolType(tool);
  if (protocol === "anthropic_messages") {
    return type === undefined || type === "custom" || ANTHROPIC_CLIENT_TOOL_PREFIXES.some((prefix) => type.startsWith(prefix)) ? "client" : "vendor";
  }
  if (type === undefined) return "unstated";
  if (type === "shell") {
    const environment = get(tool, "environment") ?? null;
    if (environment === null) return "unstated";
    return toolType(environment) === "local" ? "client" : "vendor";
  }
  if (type === "namespace" && protocol === "open_ai_responses") {
    return asArray(get(tool, "tools"))?.every((member) => toolRunner(protocol, member) === "client") === true ? "client" : "vendor";
  }
  return OPENAI_CLIENT_TOOL_TYPES.has(type) ? "client" : "vendor";
}

/**
 * Every tool the body states: `tools`, and those of each `additional_tools` input item of a Responses request, where Codex
 * puts its own for the models its catalog knows. `complete` is false when some may be missing: an item without a list, or
 * a stored `prompt`, which may bring tools of its own.
 */
export function statedTools(protocol: Protocol, body: Json): { readonly tools: readonly Json[]; readonly complete: boolean } {
  const tools = [...(asArray(get(body, "tools")) ?? [])];
  if (protocol !== "open_ai_responses") return { tools, complete: true };
  let complete = (get(body, "prompt") ?? null) === null;
  for (const item of asArray(get(body, "input")) ?? []) {
    if (asStr(get(item, "type")) !== "additional_tools") continue;
    const more = asArray(get(item, "tools"));
    if (more === undefined) complete = false;
    else tools.push(...more);
  }
  return { tools, complete };
}
