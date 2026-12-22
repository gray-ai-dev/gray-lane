/**
 * Request-side and response-side extraction for multi-tier pricing (`service_tier` / `speed`) and
 * per-call billable hosted tools (`web_search`, `google_search`, `code_execution`, `file_search`).
 *
 * Pure code: reads `@gray/json` values, never re-serializes client bodies,
 * and keeps counters exact as `bigint`.
 */
import { type Json, type JsonObject, asArray, asStr, asU64, get, isObject } from "@gray/json";
import type { CanonicalEvent, Protocol } from "./types.ts";

/** Accelerated service tiers that carry an explicit price table on an offer. */
export const SERVICE_TIER_NAMES = ["fast", "priority"] as const;
export type ServiceTierName = (typeof SERVICE_TIER_NAMES)[number];

/** Vendor-hosted tools billed per invocation/session beside token usage. */
export const HOSTED_TOOL_NAMES = ["web_search", "google_search", "code_execution", "file_search"] as const;
export type HostedToolName = (typeof HOSTED_TOOL_NAMES)[number];

export function isServiceTierName(v: unknown): v is ServiceTierName {
  return typeof v === "string" && (SERVICE_TIER_NAMES as readonly string[]).includes(v);
}

export function isHostedToolName(v: unknown): v is HostedToolName {
  return typeof v === "string" && (HOSTED_TOOL_NAMES as readonly string[]).includes(v);
}

export interface RequestedHostedTool {
  readonly tool: HostedToolName;
  /** Explicit per-request invocation cap (e.g. Anthropic `max_uses`); null when unbounded in request. */
  readonly maxUses: number | null;
}

export interface RequestedPricingFeatures {
  /** Requested accelerated tier (`"fast"` on Anthropic, `"priority"` on OpenAI), or null for standard. */
  readonly serviceTier: ServiceTierName | null;
  /** Distinct billable hosted tools declared by the request, in canonical `HOSTED_TOOL_NAMES` order. */
  readonly hostedTools: readonly RequestedHostedTool[];
  /**
   * How many times tools the vendor runs itself (search, fetch, code execution, file search, remote MCP servers, and any
   * typed tool not known to run on the client) may run in the request, each adding its results to the billed input
   * (`serverToolUsesOf`); 0 when it declares none. The hold adds an allowance per use to the body's bound.
   */
  readonly serverToolUses: number;
  /**
   * What web fetches that state a `max_content_tokens` above SERVER_TOOL_INPUT_TOKENS_PER_USE add to that allowance, over
   * all their uses; absent when none does. The statement raises the allowance and never lowers it: Anthropic documents it
   * as approximate and as a limit on text alone, so a PDF is not bounded by it (its page puts a 500 kB one at about
   * 125,000 tokens).
   */
  readonly serverToolStatedExtra?: number;
}

export const NO_PRICING_FEATURES: RequestedPricingFeatures = {
  serviceTier: null,
  hostedTools: [],
  serverToolUses: 0,
};

/**
 * Typed Anthropic tools that run on the client (computer use, bash, text editor, memory): their results come back in
 * the next request's body, so the body still bounds the input. Every other typed tool is counted as run by the vendor.
 */
const ANTHROPIC_CLIENT_TOOL_PREFIXES = ["bash_", "text_editor_", "computer_", "memory_"] as const;

/** OpenAI tool types that run on the client: a function, a custom tool, computer use, a local shell, apply_patch. */
const OPENAI_CLIENT_TOOL_TYPES = new Set(["function", "custom", "computer_use_preview", "computer_use", "local_shell", "shell", "apply_patch"]);

/** Most uses counted for one request: as `positiveCap` bounds a declared `max_uses`. */
const SERVER_TOOL_USES_MAX = 10_000;
/**
 * Input tokens the hold allows for one use of a vendor-run tool: Anthropic's own figure for an average fetched web page
 * (10 kB, about 2,500 tokens; platform.claude.com/docs/en/agents-and-tools/tool-use/web-fetch-tool, "Usage and
 * pricing"). An answer whose tools added more is charged the hold (gateway settle.ts `clampsToHold`); a week of
 * `usage_clamped_to_hold` lines resizes it. A workspace whose answers left too much uncharged today holds the window
 * instead (gateway tool-gaps.ts).
 */
export const SERVER_TOOL_INPUT_TOKENS_PER_USE = 2_500n;
/** The most a stated `max_content_tokens` counts for: past every model's window, which bounds the hold anyway. */
const SERVER_TOOL_STATED_TOKENS_MAX = 10_000_000n;

/**
 * How many times the request lets the vendor run tools that add input of their own
 * (`RequestedPricingFeatures.serverToolUses`): each vendor-run tool counts its `max_uses` when it states one (Anthropic),
 * else `DEFAULT_UNBOUNDED_TOOL_USES`, Gray's own bound for a tool with none (Anthropic documents no default limit for
 * web fetch: platform.claude.com/docs/en/agents-and-tools/tool-use/web-fetch-tool, "Max uses"); each remote MCP server
 * (Anthropic `mcp_servers`, an OpenAI `mcp` tool) counts the same default; Chat `web_search_options` counts one search,
 * as `extractPricingFeatures` holds it. An OpenAI Responses `max_tool_calls` caps the total. Conservative: a typed tool
 * Gray does not know is counted as the vendor's. 0 when the request has none.
 */
export function serverToolUsesOf(protocol: Protocol, body: Json): number {
  return serverToolsOf(protocol, body).uses;
}

/** `serverToolUsesOf`, with what stated web fetches add (`RequestedPricingFeatures.serverToolStatedExtra`). */
function serverToolsOf(protocol: Protocol, body: Json): { readonly uses: number; readonly statedExtra: number } {
  if (!isObject(body)) return { uses: 0, statedExtra: 0 };
  const list = asArray(get(body, "tools")) ?? [];
  const unbounded = Number(DEFAULT_UNBOUNDED_TOOL_USES);
  let uses = 0;
  let statedUses = 0;
  let statedExtra = 0;
  if (protocol === "anthropic_messages") {
    const servers = get(body, "mcp_servers");
    if (Array.isArray(servers)) uses += servers.length * unbounded;
    else if (servers !== undefined && servers !== null) uses += unbounded;
    for (const entry of list) {
      if (!isObject(entry)) continue;
      const typ = asStr(get(entry, "type"))?.toLowerCase();
      if (typ === undefined || typ === "custom" || ANTHROPIC_CLIENT_TOOL_PREFIXES.some((prefix) => typ.startsWith(prefix))) continue;
      const allowed = positiveCap(get(entry, "max_uses")) ?? unbounded;
      uses += allowed;
      const each = typ.startsWith("web_fetch") ? asU64(get(entry, "max_content_tokens")) : undefined;
      if (each !== undefined && each > SERVER_TOOL_INPUT_TOKENS_PER_USE) {
        const counted = Math.min(allowed, SERVER_TOOL_USES_MAX - statedUses);
        statedUses += counted;
        statedExtra += counted * Number((each < SERVER_TOOL_STATED_TOKENS_MAX ? each : SERVER_TOOL_STATED_TOKENS_MAX) - SERVER_TOOL_INPUT_TOKENS_PER_USE);
      }
    }
  } else if (protocol === "open_ai_responses" || protocol === "open_ai_chat") {
    if (protocol === "open_ai_chat") {
      const wsOpt = get(body, "web_search_options");
      if (wsOpt !== undefined && wsOpt !== null) uses += 1;
    }
    for (const entry of list) {
      if (!isObject(entry)) continue;
      const typ = asStr(get(entry, "type"))?.toLowerCase();
      if (typ !== undefined && !OPENAI_CLIENT_TOOL_TYPES.has(typ)) uses += unbounded;
    }
    const cap = protocol === "open_ai_responses" ? positiveCap(get(body, "max_tool_calls")) : null;
    if (cap !== null && uses > cap) uses = cap;
  } else if (protocol === "gemini") {
    for (const entry of list) {
      if (isObject(entry) && Object.keys(entry).some((k) => k !== "functionDeclarations" && k !== "function_declarations")) uses += unbounded;
    }
  }
  return { uses: Math.min(uses, SERVER_TOOL_USES_MAX), statedExtra };
}

/** Actual per-call billable hosted tool counts observed in an upstream answer. */
export type HostedToolCalls = Readonly<Partial<Record<HostedToolName, bigint>>>;

/** Billing metadata observed on an upstream answer (tier confirmation/downgrade + hosted tool counts). */
export interface ResponseBillingMeta {
  /**
   * Explicit service tier reported by upstream (`"fast"`, `"priority"`, `"standard"`, `"default"`, `"flex"`, etc.),
   * or null if the upstream did not report a tier field.
   */
  readonly reportedTier: string | null;
  /** Actual hosted tool call counts observed in the answer (positive counts only). */
  readonly toolCalls: HostedToolCalls;
  /**
   * The answer shows a tool the vendor ran, priced per call or not (`StreamBillingObserver.finish`): a counted hosted
   * tool call; an Anthropic server tool block or `server_tool_use` count; a Responses `*_call` item of a vendor-run tool;
   * Chat web search annotations; Gemini grounding, executed code or `toolUsePromptTokenCount`. Present only when true.
   */
  readonly vendorToolRan?: true;
}

/** Responses `*_call` item types the client runs, not the vendor. */
const RESPONSES_CLIENT_CALL_TYPES = new Set(["function_call", "custom_tool_call", "computer_call", "local_shell_call", "shell_call", "apply_patch_call"]);

/** Whether a Responses output item is a call of a tool the vendor ran. */
function responsesVendorCall(item: Json | undefined): boolean {
  const typ = asStr(get(item, "type"));
  return typ !== undefined && typ.endsWith("_call") && !RESPONSES_CLIENT_CALL_TYPES.has(typ);
}

/** Whether an Anthropic content block is a server tool's use or result (web search, fetch, code execution, MCP). */
function anthropicServerBlock(block: Json | undefined): boolean {
  const typ = asStr(get(block, "type"));
  return typ !== undefined && (typ === "server_tool_use" || typ === "mcp_tool_use" || typ.endsWith("_tool_result"));
}

/** Whether an Anthropic usage reports any server tool request (`server_tool_use`, every counter). */
function anthropicServerToolUsed(rawUsage: Json | null): boolean {
  const stu = get(rawUsage, "server_tool_use");
  if (!isObject(stu)) return false;
  return Object.values(stu).some((v) => (asU64(v) ?? 0n) > 0n);
}

/** Default conservative invocation bound reserved in holds when a requested hosted tool specifies no `max_uses`. */
export const DEFAULT_UNBOUNDED_TOOL_USES = 20n;

function positiveCap(value: Json | undefined): number | null {
  const n = asU64(value);
  if (n === undefined || n === 0n) return null;
  return n > 10_000n ? 10_000 : Number(n);
}

function recordRequestedTool(map: Map<HostedToolName, number | null>, tool: HostedToolName, cap: number | null): void {
  if (!map.has(tool)) {
    map.set(tool, cap);
    return;
  }
  const prev = map.get(tool) ?? null;
  if (prev === null || cap === null) {
    map.set(tool, null);
    return;
  }
  map.set(tool, Math.min(10_000, prev + cap));
}

/**
 * Extracts requested accelerated service tiers and per-call billable hosted tools from the client
 * request body.
 */
export function extractPricingFeatures(protocol: Protocol, body: Json): RequestedPricingFeatures {
  let serviceTier: ServiceTierName | null = null;
  const tools = new Map<HostedToolName, number | null>();

  if (protocol === "anthropic_messages") {
    if (isObject(body)) {
      const speed = asStr(get(body, "speed"))?.toLowerCase();
      if (speed === "fast") serviceTier = "fast";
      const list = asArray(get(body, "tools"));
      if (list) {
        for (const entry of list) {
          if (!isObject(entry)) continue;
          const typ = asStr(get(entry, "type"))?.toLowerCase();
          if (!typ) continue;
          if (typ === "web_search" || typ.startsWith("web_search_")) {
            recordRequestedTool(tools, "web_search", positiveCap(get(entry, "max_uses")));
          } else if (typ === "code_execution" || typ.startsWith("code_execution_")) {
            recordRequestedTool(tools, "code_execution", positiveCap(get(entry, "max_uses")));
          }
        }
      }
    }
  } else if (protocol === "open_ai_responses" || protocol === "open_ai_chat") {
    if (isObject(body)) {
      const tier = asStr(get(body, "service_tier"))?.toLowerCase();
      if (tier === "priority") serviceTier = "priority";
      if (protocol === "open_ai_chat") {
        const wsOpt = get(body, "web_search_options");
        if (wsOpt !== undefined && wsOpt !== null) {
          recordRequestedTool(tools, "web_search", 1);
        }
      }
      const list = asArray(get(body, "tools"));
      if (list) {
        for (const entry of list) {
          if (!isObject(entry)) continue;
          const typ = asStr(get(entry, "type"))?.toLowerCase();
          if (!typ) continue;
          if (typ === "web_search" || typ.startsWith("web_search_")) {
            recordRequestedTool(tools, "web_search", null);
          } else if (typ === "code_interpreter") {
            recordRequestedTool(tools, "code_execution", null);
          } else if (typ === "file_search") {
            recordRequestedTool(tools, "file_search", null);
          }
        }
      }
    }
  } else if (protocol === "gemini") {
    if (isObject(body)) {
      const list = asArray(get(body, "tools"));
      if (list) {
        for (const entry of list) {
          if (!isObject(entry)) continue;
          const has = (k: string) => {
            const v = get(entry, k);
            return v !== undefined && v !== null;
          };
          if (has("googleSearch") || has("google_search") || has("googleSearchRetrieval") || has("google_search_retrieval")) {
            recordRequestedTool(tools, "google_search", null);
          }
          if (has("codeExecution") || has("code_execution")) {
            recordRequestedTool(tools, "code_execution", null);
          }
        }
      }
    }
  }

  const hostedTools: RequestedHostedTool[] = [];
  for (const name of HOSTED_TOOL_NAMES) {
    if (tools.has(name)) hostedTools.push({ tool: name, maxUses: tools.get(name) ?? null });
  }
  const serverTools = serverToolsOf(protocol, body);
  return { serviceTier, hostedTools, serverToolUses: serverTools.uses, ...(serverTools.statedExtra > 0 ? { serverToolStatedExtra: serverTools.statedExtra } : {}) };
}

/**
 * Resolves the billed service tier given what the client requested and what the upstream response reported.
 * The accelerated tier is billed only when the answer confirms it (`usage.speed: "fast"` on Anthropic,
 * `service_tier: "priority"` on OpenAI). An answer that reports another tier (`"standard"`, `"default"`, `"flex"`
 * or a word Gray does not know) or none at all, as when a relay strips the field, bills standard (`null`), so a
 * customer is never charged for a tier nobody confirmed.
 */
export function resolveAppliedServiceTier(requested: ServiceTierName | null, reportedTier: string | null): ServiceTierName | null {
  if (requested === null || reportedTier === null) return null;
  return reportedTier.trim().toLowerCase() === requested ? requested : null;
}

/**
 * The `service_tier` a request names that Gray refuses: OpenAI's `flex` processing, which no Gray route offers
 * or prices. `"auto"`, `"default"`, `"priority"` and an absent field are served as before.
 */
export function unsupportedServiceTier(protocol: Protocol, body: Json): "flex" | null {
  if (protocol !== "open_ai_chat" && protocol !== "open_ai_responses") return null;
  if (!isObject(body)) return null;
  return asStr(get(body, "service_tier"))?.trim().toLowerCase() === "flex" ? "flex" : null;
}

const U64_MAX = 0xffff_ffff_ffff_ffffn;

function addCount(counts: Map<HostedToolName, bigint>, tool: HostedToolName, delta: bigint): void {
  if (delta <= 0n) return;
  const prev = counts.get(tool) ?? 0n;
  const next = prev + delta;
  counts.set(tool, next > U64_MAX ? U64_MAX : next);
}

function mapToHostedToolCalls(counts: Map<HostedToolName, bigint>): HostedToolCalls {
  const out: Partial<Record<HostedToolName, bigint>> = {};
  for (const name of HOSTED_TOOL_NAMES) {
    const n = counts.get(name);
    if (n !== undefined && n > 0n) out[name] = n;
  }
  return out;
}

function anthropicServerToolCounts(rawUsage: Json | null, counts: Map<HostedToolName, bigint>): void {
  if (!isObject(rawUsage)) return;
  const stu = get(rawUsage, "server_tool_use");
  if (!isObject(stu)) return;
  const ws = asU64(get(stu, "web_search_requests"));
  if (ws !== undefined && ws > 0n) addCount(counts, "web_search", ws);
  const ce = asU64(get(stu, "code_execution_requests"));
  if (ce !== undefined && ce > 0n) addCount(counts, "code_execution", ce);
}

/** The hosted tool an OpenAI Responses output item type bills, if any. */
function responsesItemTool(itemType: string | undefined): HostedToolName | null {
  if (itemType === "web_search_call") return "web_search";
  if (itemType === "code_interpreter_call") return "code_execution";
  if (itemType === "file_search_call") return "file_search";
  return null;
}

/**
 * Records one OpenAI Responses output item with the hosted tool it bills, or null when it bills none
 * (not a hosted tool call, or `status: "failed"`). The item is keyed by its id, or, without one, by its
 * type and position; the two kinds of key never meet (`id:` and `at:`), so an id that reads like a
 * position can never stand for another item (P4-4). A later record of the same item replaces the
 * earlier one, so each item counts at most once and its latest status decides.
 */
function recordResponsesItem(items: Map<string, HostedToolName | null>, item: Json | undefined, position: string): void {
  if (!isObject(item)) return;
  const itemType = asStr(get(item, "type"))?.toLowerCase();
  const failed = asStr(get(item, "status"))?.toLowerCase() === "failed";
  const id = asStr(get(item, "id"));
  const key = id !== undefined ? `id:${id}` : `at:${itemType ?? ""}:${position}`;
  items.set(key, failed ? null : responsesItemTool(itemType));
}

function countResponsesItems(items: Map<string, HostedToolName | null>, counts: Map<HostedToolName, bigint>): void {
  for (const tool of items.values()) if (tool !== null) addCount(counts, tool, 1n);
}

/**
 * Extracts reported service tier and actual hosted tool invocations from a buffered upstream answer:
 * the answer read as the final state of a stream that reported nothing before it
 * (`StreamBillingObserver.observeFinal`), so a buffered answer and a stream are counted by one rule.
 */
export function extractBufferedBillingMeta(protocol: Protocol, body: Json, rawUsage: Json | null, requested?: RequestedPricingFeatures): ResponseBillingMeta {
  const observer = new StreamBillingObserver(protocol, requested);
  observer.observeFinal(body);
  return observer.finish(rawUsage);
}

/**
 * Observes decoded streaming events to capture the reported service tier and actual hosted tool
 * invocations across Anthropic, OpenAI Responses, OpenAI Chat, and Gemini streams. A buffered answer
 * is its stream's final state (`observeFinal`), and an answer read from a stream into one object (a
 * Codex request's, D129) is both: its events, then the object.
 */
export class StreamBillingObserver {
  private readonly protocol: Protocol;
  private readonly requested: RequestedPricingFeatures;
  private reportedTier: string | null = null;
  /**
   * Responses output items seen so far, from `response.output_item.done` and the terminal
   * `response.completed` / `response.incomplete` output, merged by item (recordResponsesItem). The
   * terminal output may be empty or partial, so it updates the items already seen and never replaces them.
   */
  private readonly responsesItems = new Map<string, HostedToolName | null>();
  private responsesUnindexedDone = 0;
  private chatSawCitation = false;
  private readonly geminiSearchCandidates = new Set<bigint>();
  private geminiCodeExecCount = 0n;
  /** A vendor-run tool's block, item or grounding seen in the answer (`ResponseBillingMeta.vendorToolRan`). */
  private vendorToolSeen = false;

  constructor(protocol: Protocol, requested: RequestedPricingFeatures = NO_PRICING_FEATURES) {
    this.protocol = protocol;
    this.requested = requested;
  }

  observe(events: readonly CanonicalEvent[]): void {
    for (const ev of events) {
      if (ev.type !== "native") continue;
      this.observePayload(ev.payload);
    }
  }

  /**
   * The answer's whole object, as a buffered request gets it or a stream's terminal event carries it
   * (a Responses `response`): a Messages message, a Responses response, a Chat completion or a Gemini
   * response. A Responses object updates the items its stream reported before it and never erases
   * them (an empty or partial terminal output keeps them). A Chat completion or a Gemini response is
   * read as one chunk of its stream, so an observer is given that stream or that object, not both.
   */
  observeFinal(body: Json): void {
    if (!isObject(body)) return;
    if (this.protocol === "anthropic_messages") {
      this.anthropicTier(body);
      if (asArray(get(body, "content"))?.some(anthropicServerBlock)) this.vendorToolSeen = true;
    } else if (this.protocol === "open_ai_responses") {
      this.responsesFinal(body);
    } else {
      // A Chat completion and a Gemini response read as one chunk of their stream would.
      this.observePayload(body);
    }
  }

  /** A Messages message's tier (`message_start`'s `message`, or a buffered answer): its usage's `speed`, else its own. */
  private anthropicTier(msg: Json | undefined): void {
    const speed = asStr(get(get(msg, "usage"), "speed")) ?? asStr(get(msg, "speed"));
    if (speed) this.reportedTier = speed;
  }

  /** A Responses response object: its tier, and each output item merged into those seen (`recordResponsesItem`). */
  private responsesFinal(resp: Json | undefined): void {
    const tier = asStr(get(resp, "service_tier"));
    if (tier) this.reportedTier = tier;
    asArray(get(resp, "output"))?.forEach((item, i) => {
      recordResponsesItem(this.responsesItems, item, String(i));
      if (responsesVendorCall(item)) this.vendorToolSeen = true;
    });
  }

  observePayload(payload: Json): void {
    if (!isObject(payload)) return;
    if (this.protocol === "anthropic_messages") {
      const typ = asStr(get(payload, "type"));
      if (typ === "message_start") this.anthropicTier(get(payload, "message"));
      else if (typ === "message_delta") this.anthropicTier(payload);
      else if (typ === "content_block_start" && anthropicServerBlock(get(payload, "content_block"))) this.vendorToolSeen = true;
    } else if (this.protocol === "open_ai_responses") {
      const typ = asStr(get(payload, "type"));
      if (typ === "response.completed" || typ === "response.incomplete") {
        this.responsesFinal(get(payload, "response"));
      } else if (typ === "response.created") {
        const tier = asStr(get(get(payload, "response"), "service_tier"));
        if (tier) this.reportedTier = tier;
      } else if (typ === "response.output_item.added" && responsesVendorCall(get(payload, "item"))) {
        this.vendorToolSeen = true;
      } else if (typ === "response.output_item.done") {
        if (responsesVendorCall(get(payload, "item"))) this.vendorToolSeen = true;
        const index = asU64(get(payload, "output_index"));
        recordResponsesItem(this.responsesItems, get(payload, "item"), index !== undefined ? String(index) : `done-${this.responsesUnindexedDone++}`);
      }
    } else if (this.protocol === "open_ai_chat") {
      const tier = asStr(get(payload, "service_tier"));
      if (tier) this.reportedTier = tier;
      if (!this.chatSawCitation && this.requested.hostedTools.some((t) => t.tool === "web_search")) {
        const choices = asArray(get(payload, "choices"));
        if (choices) {
          for (const c of choices) {
            const anns = asArray(get(get(c, "delta"), "annotations")) ?? asArray(get(get(c, "message"), "annotations"));
            if (anns && anns.length > 0) {
              this.chatSawCitation = true;
              break;
            }
          }
        }
      }
    } else if (this.protocol === "gemini") {
      const candidates = asArray(get(payload, "candidates"));
      if (candidates) {
        for (let i = 0; i < candidates.length; i++) {
          const cand = candidates[i];
          if (!isObject(cand)) continue;
          const candIdx = asU64(get(cand, "index")) ?? BigInt(i);
          const gm = get(cand, "groundingMetadata");
          if (isObject(gm)) {
            const queries = asArray(get(gm, "webSearchQueries"));
            if (queries && queries.length > 0) this.geminiSearchCandidates.add(candIdx);
          }
          const parts = asArray(get(get(cand, "content"), "parts"));
          if (parts) {
            for (const part of parts) {
              if (isObject(part) && get(part, "executableCode") !== undefined && get(part, "executableCode") !== null) {
                if (this.geminiCodeExecCount < U64_MAX) this.geminiCodeExecCount += 1n;
              }
            }
          }
        }
      }
    }
  }

  finish(rawUsage: Json | null = null): ResponseBillingMeta {
    const counts = new Map<HostedToolName, bigint>();
    if (this.protocol === "anthropic_messages") {
      const speed = asStr(get(rawUsage, "speed"));
      if (speed) this.reportedTier = speed;
      anthropicServerToolCounts(rawUsage, counts);
    } else if (this.protocol === "open_ai_responses") {
      countResponsesItems(this.responsesItems, counts);
    } else if (this.protocol === "open_ai_chat") {
      if (this.chatSawCitation) addCount(counts, "web_search", 1n);
    } else if (this.protocol === "gemini") {
      if (this.geminiSearchCandidates.size > 0) addCount(counts, "google_search", BigInt(this.geminiSearchCandidates.size));
      if (this.geminiCodeExecCount > 0n) addCount(counts, "code_execution", this.geminiCodeExecCount);
    }
    const ran =
      this.vendorToolSeen ||
      counts.size > 0 ||
      (this.protocol === "anthropic_messages" && anthropicServerToolUsed(rawUsage)) ||
      (this.protocol === "gemini" && (asU64(get(rawUsage, "toolUsePromptTokenCount")) ?? 0n) > 0n);
    return { reportedTier: this.reportedTier, toolCalls: mapToHostedToolCalls(counts), ...(ran ? { vendorToolRan: true as const } : {}) };
  }
}

/**
 * Attaches sanitized `hosted_tool_calls` onto a shallow copy of `rawUsage` when non-Anthropic
 * protocols (OpenAI Responses/Chat, Gemini) incurred per-call hosted tool charges that are not
 * natively present inside the vendor's `usage` / `usageMetadata` object, so `@gray/ledger-keys`
 * can independently verify `usage.tool_calls` from `raw_usage`.
 */
export function attachHostedToolCallsToRawUsage(protocol: Protocol, rawUsage: Json, toolCalls: HostedToolCalls): Json {
  const entries = HOSTED_TOOL_NAMES.filter((k) => (toolCalls[k] ?? 0n) > 0n);
  if (entries.length === 0 || protocol === "anthropic_messages" || !isObject(rawUsage)) return rawUsage;
  const hosted: JsonObject = {};
  for (const k of entries) hosted[k] = toolCalls[k]!;
  return { ...rawUsage, hosted_tool_calls: hosted };
}
