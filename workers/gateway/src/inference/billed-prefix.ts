/**
 * The input bound of a conversation's next request, from what its endpoint billed for an earlier prefix of it
 * (docs/holds-billed-prefix.md).
 *
 * A body bounds its own input at a token per byte, several times its real count. Agent clients resend the whole
 * conversation each turn and append to it, so the endpoint's own count of the longest prefix it served, plus a token per
 * byte of what was appended since, bounds the same input much closer (@gray/holds `inputBound`). It stays a bound only for
 * the same endpoint, model, protocol headers and settings, and a prefix equal byte for byte; anything else is bounded by
 * its body. It decides what is held first and nothing else: the most a request may be charged stays its body's bound, and a
 * hold below that is raised to the cost as any narrowed hold is (hold-cover.ts), so a record that was wrong frees nothing.
 *
 * Records live in this process's memory and nowhere else. One holds hashes, counts and an endpoint id, never content.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import { emitStructuredLog } from "@gray/config/wide-log";
import { inputBound } from "@gray/holds/prompt";
import { get, isObject, type Json } from "@gray/json";
import type { BilledPrefixMode } from "@gray/lane-wire";
import { nativeHeaders, type PromptUnits, type Protocol } from "@gray/protocol";
import { laneSafeLog } from "../lane/hooks.ts";
import type { RunCore } from "./state.ts";

export const BILLED_PREFIXES_PER_WORKSPACE = 512;
export const BILLED_PREFIX_WORKSPACES = 1024;
/** A record this old is gone: a conversation idle that long is bounded by its body once. */
export const BILLED_PREFIX_TTL_MS = 60 * 60 * 1000;

export interface BilledPrefix {
  /** Units in the prefix. */
  readonly units: number;
  /** The hash of those units (`PromptUnits.prefixes`), in hex. */
  readonly prefix: string;
  /** The input tokens the endpoint reported for it: all of them, cache reads and writes included. */
  readonly billedInput: bigint;
  readonly recordedAt: number;
}

/** What was billed for the prompts one process served, by workspace, then by shape and endpoint. The oldest record goes first. */
export class BilledPrefixStore {
  /** Workspaces in the order they last recorded; within one, records in the order they were made. */
  private readonly workspaces = new Map<string, Map<string, { readonly group: string; readonly record: BilledPrefix }>>();
  private readonly perWorkspace: number;
  private readonly maxWorkspaces: number;

  constructor(perWorkspace = BILLED_PREFIXES_PER_WORKSPACE, maxWorkspaces = BILLED_PREFIX_WORKSPACES) {
    this.perWorkspace = perWorkspace;
    this.maxWorkspaces = maxWorkspaces;
  }

  /** The longest of `prefixes` (entry `k`: the first `k + 1` units) that `endpoint` billed under `shape` within the last BILLED_PREFIX_TTL_MS. */
  longest(workspace: string, shape: string, endpoint: string, prefixes: readonly Uint8Array[], nowMs: number): BilledPrefix | undefined {
    const group = groupOf(shape, endpoint);
    let best: BilledPrefix | undefined;
    for (const held of this.workspaces.get(workspace)?.values() ?? []) {
      const { record } = held;
      if (held.group !== group || nowMs - record.recordedAt >= BILLED_PREFIX_TTL_MS) continue;
      if (best !== undefined && record.units <= best.units) continue;
      const own = prefixes[record.units - 1];
      if (own !== undefined && bytesToHex(own) === record.prefix) best = record;
    }
    return best;
  }

  record(workspace: string, shape: string, endpoint: string, record: BilledPrefix): void {
    this.expire(record.recordedAt);
    if (record.units < 1) return;
    const records = this.workspaces.get(workspace) ?? new Map();
    this.workspaces.delete(workspace);
    this.workspaces.set(workspace, records);
    if (this.workspaces.size > this.maxWorkspaces) this.workspaces.delete(this.workspaces.keys().next().value!);
    const group = groupOf(shape, endpoint);
    const key = `${group}/${record.prefix}`;
    records.delete(key);
    records.set(key, { group, record });
    if (records.size > this.perWorkspace) records.delete(records.keys().next().value!);
  }

  /** Drops every workspace's records of BILLED_PREFIX_TTL_MS and older: they are kept in the order they were made. */
  private expire(nowMs: number): void {
    for (const [workspace, records] of this.workspaces) {
      for (const [key, held] of records) {
        if (nowMs - held.record.recordedAt < BILLED_PREFIX_TTL_MS) break;
        records.delete(key);
      }
      if (records.size === 0) this.workspaces.delete(workspace);
    }
  }

  clear(): void {
    this.workspaces.clear();
  }

  /** The endpoint billed past a bound taken from one of these: none of them bounds a request again. */
  forget(workspace: string, shape: string, endpoint: string): void {
    const records = this.workspaces.get(workspace);
    if (records === undefined) return;
    const group = groupOf(shape, endpoint);
    for (const [key, held] of records) if (held.group === group) records.delete(key);
    if (records.size === 0) this.workspaces.delete(workspace);
  }

  get size(): number {
    let records = 0;
    for (const held of this.workspaces.values()) records += held.size;
    return records;
  }
}

const groupOf = (shape: string, endpoint: string): string => `${shape}/${endpoint}`;

/** The process's records and its switch (the confidential lane's, lane/deps.ts). Absent elsewhere: every input is bounded by its body. */
export interface BilledPrefixes {
  readonly mode: () => BilledPrefixMode;
  readonly store: BilledPrefixStore;
}

/** One request's prompt as its records are kept, and each route's bound from them. */
export interface PrefixPlan {
  /** Read once, so that the switch turning mid-request changes nothing about it. */
  readonly mode: "shadow" | "on";
  readonly workspace: string;
  readonly shape: string;
  /** The whole prompt. */
  readonly prefix: string;
  readonly units: number;
  /** The body's own bound. */
  readonly bodyTokens: bigint;
  /** By endpoint: the bound its record gives. An endpoint without one is bounded by the body. */
  readonly chained: ReadonlyMap<string, bigint>;
  /** In shadow, what was held at admission and what the prefix would have held, in micro-USD. */
  shadow: { readonly held: bigint; readonly would: bigint } | null;
}

/** Settings under which an endpoint may bill a longer prompt for less than its prefix, or cut what it is sent: such a request has no plan. */
function cutsItsInput(body: Json): boolean {
  if (!isObject(body)) return true;
  const stated = (key: string) => (get(body, key) ?? null) !== null;
  const truncation = get(body, "truncation") ?? null;
  return stated("context_management") || stated("compaction") || (truncation !== null && truncation !== "disabled");
}

/** Two requests of one shape bill an equal prompt equally: the model, the protocol, the headers sent on, and every setting but the output limit and the stream's. */
export function shapeOf(model: string, protocol: Protocol, headers: Headers, unitsShape: Uint8Array): string {
  const hash = sha256.create();
  hash.update(utf8ToBytes(JSON.stringify([model, protocol, nativeHeaders(protocol, headers)])));
  hash.update(unitsShape);
  return bytesToHex(hash.digest());
}

/** Whether a request may have a plan at all, so whether its units are worth hashing (`PromptUnits.ofModel`) and not only measuring. */
export function readsPrefixes(run: Pick<RunCore, "deps" | "caller" | "facts" | "admitting">): boolean {
  const mode = run.deps.billedPrefixes?.mode() ?? "off";
  return mode !== "off" && run.caller.key?.workspaceId !== undefined && !run.caller.modelCheck && run.facts.translation === null && run.facts.mixedPool === null && run.admitting.continuationSizing === null;
}

/**
 * The request's plan, or null when only its body may bound its input: the switch is off, the body refers to input it does
 * not carry, holds a unit without a bound or names an image by its URL (which may serve a larger one later), the upstream is sent another body (a translation, a pool of several APIs, a
 * continuation), its input may be cut or compacted, or a tool the vendor runs adds to it.
 */
export function prefixPlan(run: RunCore & { readonly request: Request; readonly protocol: Protocol }, body: Json, model: string, units: PromptUnits | null, endpoints: readonly string[]): PrefixPlan | null {
  const deps = run.deps.billedPrefixes;
  const mode = deps?.mode() ?? "off";
  const workspace = run.caller.key?.workspaceId;
  if (mode === "off") deps?.store.clear();
  if (deps === undefined || mode === "off" || workspace === undefined || !readsPrefixes(run) || units === null || units.length === 0) return null;
  if (run.settlement.pricingFeatures.serverToolUses > 0 || units.compacts() || units.hasLinkedImages() || cutsItsInput(body)) return null;
  const bodyTokens = units.bodyBound();
  if (bodyTokens === undefined) return null;
  const prefixes = units.prefixes();
  const unitsShape = units.shape();
  if (prefixes === null || unitsShape === null) return null;
  const shape = shapeOf(model, run.protocol, run.request.headers, unitsShape);
  const nowMs = run.deps.clock();
  const facts = {
    bodyBound: bodyTokens,
    expectedBodyBound: undefined,
    boundAfter: (n: number) => units.boundAfter(n),
    expectedBoundAfter: () => undefined,
    readsPrefix: () => false,
  };
  const chained = new Map<string, bigint>();
  for (const endpoint of new Set(endpoints)) {
    const held = deps.store.longest(workspace, shape, endpoint, prefixes, nowMs);
    if (held === undefined) continue;
    const bound = inputBound(() => ({ units: held.units, billedInput: held.billedInput, cached: 0n, expiresMs: 0n }), true, facts, [endpoint]);
    if (bound.chained && bound.tokens !== undefined) chained.set(endpoint, bound.tokens);
  }
  return { mode, workspace, shape, prefix: bytesToHex(prefixes[prefixes.length - 1]!), units: prefixes.length, bodyTokens, chained, shadow: null };
}

/**
 * What `endpoint` reported billing for the request's input, read before anything of it is cut to the hold. `allowance`:
 * what its hold covers beside the request's own body (the hidden prompt, a relay's appends, restored tool ids). An input
 * above the record's bound and that allowance makes the endpoint's records of the shape wrong: they go, and one line says so.
 */
export function checkBilledPrefix(run: RunCore, endpoint: string, billedInput: bigint, allowance: bigint): void {
  const plan = run.settlement.prefix;
  const bound = plan?.chained.get(endpoint);
  if (plan === null || bound === undefined || billedInput <= bound + allowance) return;
  run.deps.billedPrefixes?.store.forget(plan.workspace, plan.shape, endpoint);
  const line = { level: "warn", event: "billed_prefix_overrun", request_id: run.requestId, endpoint, prefix_tokens: count(bound), billed_input_tokens: count(billedInput) };
  emitStructuredLog(run.lane === null ? line : laneSafeLog(line), { stream: "warn" });
}

/** Records a charged request's input for the next of its conversation, and in shadow says how the prefix's bound compares. */
export function recordBilledPrefix(run: RunCore, endpoint: string, billedInput: bigint): void {
  const plan = run.settlement.prefix;
  if (plan === null || billedInput < 1n) return;
  run.deps.billedPrefixes?.store.record(plan.workspace, plan.shape, endpoint, { units: plan.units, prefix: plan.prefix, billedInput, recordedAt: run.deps.clock() });
  if (plan.shadow === null) return;
  const bound = plan.chained.get(endpoint);
  const line = {
    level: "info",
    event: "billed_prefix_shadow",
    request_id: run.requestId,
    endpoint,
    prefix_found: bound !== undefined,
    prefix_hold_percent: percent(plan.shadow.would, plan.shadow.held),
    billed_of_bound_percent: percent(billedInput, bound ?? plan.bodyTokens),
    body_tokens_log2: plan.bodyTokens.toString(2).length - 1,
  };
  emitStructuredLog(run.lane === null ? line : laneSafeLog(line));
}

const count = (n: bigint): number => (n > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(n));
/** Rounded up to a whole percent. */
const percent = (part: bigint, whole: bigint): number => (whole < 1n ? 0 : count((part * 100n + whole - 1n) / whole));
