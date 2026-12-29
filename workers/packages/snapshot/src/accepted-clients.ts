import { partitionAcceptedClients } from "@gray/client-apps";
import { parsePlain } from "@gray/json";
import { isProtocol, offerKey } from "./offers.ts";

/**
 * The relay software setting by which a relay serves Claude Code only (S30 `settings`, the object the relay's own
 * software reads): `claude_code_only: true` at the object's top level or in one of its top-level sections (production
 * 2026-12-15: `{"<software>": {"claude_code_only": true, ...}}`). Partner relay software uses it to keep subscription
 * accounts to Claude Code's requests, and declines every other client (`relay_declined`). Gray reads it as the relay's own
 * declaration of the clients it accepts (the owner's option B, 2026-12-12: a relay that refuses a class of clients
 * declares it in its own software, and Gray then never sends it that class), and writes nothing for it.
 */
export const RELAY_CLAUDE_CODE_ONLY_SETTING = "claude_code_only";

/** The clients a relay declaring `RELAY_CLAUDE_CODE_ONLY_SETTING` accepts: confirmed Claude Code (`@gray/client-apps`). */
export const RELAY_CLAUDE_CODE_ONLY_CLIENTS: readonly string[] = Object.freeze(["claude-code"]);

/**
 * Canonical POSIX / JS regular expression pattern matching Anthropic's official API origin
 * (`https://api.anthropic.com` with optional `:443`, followed by `/` or end of string).
 * Interpolated directly into {@link STACK_ROUTE_ACCEPTED_CLIENTS_SQL} and compiled into
 * {@link ANTHROPIC_CLAUDE_CODE_ONLY_ORIGIN_RE} so SQL and JS cannot drift.
 */
export const ANTHROPIC_CLAUDE_CODE_ONLY_ORIGIN_SQL = "^https://api\\.anthropic\\.com(:443)?(/|$)";

/** Case-insensitive JS RegExp compiled from {@link ANTHROPIC_CLAUDE_CODE_ONLY_ORIGIN_SQL}. */
const ANTHROPIC_CLAUDE_CODE_ONLY_ORIGIN_RE = new RegExp(ANTHROPIC_CLAUDE_CODE_ONLY_ORIGIN_SQL, "i");

/** Canonical protocol for Anthropic routes that inherit relay-level `claude_code_only`. */
export const ANTHROPIC_CLAUDE_CODE_ONLY_PROTOCOL = "anthropic_messages";

/**
 * Single canonical SQL query reading per-route `accepted_clients` allowlists and their effective timestamp, for the
 * relays $1 names (used by both `gray-jobs` snapshot rebuild and `gray-console` coverage, which drive routing, listing,
 * model checks and the panel):
 * - a route's own allowlist (`lane_stack_routes.accepted_clients`, set on the panel's route or by an operator) and its
 *   `accepted_clients_updated_ms` (falling back to `updated_ms` only if unbackfilled), for ALL vendors and protocols;
 * - otherwise, for every Anthropic route (`base_url` on Anthropic's official origin `https://api.anthropic.com` / `:443`
 *   AND mapping `protocol = 'anthropic_messages'`) of a stack endpoint of a relay whose settings declare
 *   `RELAY_CLAUDE_CODE_ONLY_SETTING`, `RELAY_CLAUDE_CODE_ONLY_CLIENTS`, effective at the relay record's `updated_ms`.
 *   A route's own allowlist wins.
 *
 * Why upstream origin (`api.anthropic.com` / `:443`) + protocol (`anthropic_messages`) is the canonical key for
 * "Anthropic route" rather than a vendor string or account type:
 * - `control_endpoints` stores no separate vendor column; a stack endpoint's vendor is derived from `config.base_url`
 *   via `checkOfficialUpstream` (`@gray/lane`).
 * - Claude accounts behind a non-Anthropic `base_url` cannot exist on confidential-lane stack endpoints because
 *   `checkOfficialUpstream` pins Anthropic strictly to `https://api.anthropic.com/v1/` and `LANE_VENDOR_PATHS.anthropic`
 *   maps only `anthropic_messages`.
 * - One deployment (`relay_id`) shares `lane_stack_relays.settings` across all vendors' endpoints and accounts (for
 *   example Anthropic alongside ChatGPT Codex or OpenAI), so account vendor cannot scope a route; matching the endpoint
 *   origin AND protocol directly scopes `claude_code_only` to Anthropic routes without duplicating vendor tables in SQL.
 * - Requiring both origin and protocol is defense in depth: spoofed hosts (such as `api.anthropic.com.evil.example`)
 *   fail the origin regex, and if any non-Anthropic vendor ever adds `anthropic_messages` on another origin (or
 *   Anthropic adds another protocol), `claude_code_only` never bleeds onto non-Anthropic routes.
 *
 * Settings that are not a JSON object declare nothing; the console stores only objects (`checkStackRelay`). The settings
 * are cast only when `jsonb` reads them (`pg_input_is_valid`): they are TEXT the console wrote from the relay's own input
 * with JSON.stringify, which writes U+0000 as `\u0000`, a text `jsonb` refuses. Such settings declare nothing; they never
 * fail the read, which every snapshot rebuild makes for every stack relay at once. An endpoint's config needs no guard:
 * control_endpoints' own trigger (`lane_stack_endpoint_version_fn`) casts it on every write, so no row holds one.
 */
export const STACK_ROUTE_ACCEPTED_CLIENTS_SQL =
  "WITH d AS (SELECT s.relay_id,s.workspace_id,s.updated_ms FROM lane_stack_relays s " +
  "CROSS JOIN LATERAL (SELECT CASE WHEN pg_input_is_valid(s.settings,'jsonb') THEN s.settings::jsonb ELSE '{}'::jsonb END AS v) j " +
  "WHERE s.relay_id=ANY($1::TEXT[]) AND EXISTS (SELECT 1 FROM jsonb_each(CASE WHEN jsonb_typeof(j.v)='object' THEN j.v ELSE '{}'::jsonb END) w " +
  `WHERE (w.key='${RELAY_CLAUDE_CODE_ONLY_SETTING}' AND w.value='true'::jsonb) OR (jsonb_typeof(w.value)='object' AND w.value->'${RELAY_CLAUDE_CODE_ONLY_SETTING}'='true'::jsonb))), ` +
  "m AS (SELECT d.relay_id,e.id AS endpoint_id,x->>'requested_model' AS requested_model,x->>'protocol' AS protocol,d.updated_ms FROM d " +
  "JOIN control_endpoints e ON e.workspace_id=d.workspace_id AND (e.config::jsonb #>> '{lane,relay_id}')=d.relay_id AND (e.config::jsonb #>> '{lane,mode}')='stack' " +
  `AND lower(COALESCE(e.config::jsonb->>'base_url','')) ~ '${ANTHROPIC_CLAUDE_CODE_ONLY_ORIGIN_SQL}' ` +
  "CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(e.config::jsonb->'mappings')='array' THEN e.config::jsonb->'mappings' ELSE '[]'::jsonb END) x " +
  `WHERE (x->>'protocol')='${ANTHROPIC_CLAUDE_CODE_ONLY_PROTOCOL}') ` +
  "SELECT relay_id,endpoint_id,requested_model,protocol,array_to_json(accepted_clients)::TEXT AS accepted_clients," +
  "COALESCE(accepted_clients_updated_ms,updated_ms) AS accepted_clients_updated_ms " +
  "FROM lane_stack_routes WHERE relay_id=ANY($1::TEXT[]) AND accepted_clients IS NOT NULL " +
  `UNION ALL SELECT m.relay_id,m.endpoint_id,m.requested_model,m.protocol,'${JSON.stringify(RELAY_CLAUDE_CODE_ONLY_CLIENTS)}',m.updated_ms FROM m ` +
  "WHERE m.requested_model IS NOT NULL AND m.protocol IS NOT NULL AND NOT EXISTS (SELECT 1 FROM lane_stack_routes r WHERE r.relay_id=m.relay_id " +
  "AND r.endpoint_id=m.endpoint_id AND r.requested_model=m.requested_model AND r.protocol=m.protocol AND r.accepted_clients IS NOT NULL) " +
  "ORDER BY 1,2,3,4";

/**
 * Whether a stack route with the given endpoint `baseUrl` and mapping `protocol` inherits relay-level
 * `claude_code_only: true`, using the exact same origin regex and protocol constant as
 * {@link STACK_ROUTE_ACCEPTED_CLIENTS_SQL}.
 */
export function routeInheritsClaudeCodeOnly(
  baseUrl: string | null | undefined,
  protocol: string | null | undefined,
): boolean {
  return (
    protocol === ANTHROPIC_CLAUDE_CODE_ONLY_PROTOCOL &&
    ANTHROPIC_CLAUDE_CODE_ONLY_ORIGIN_RE.test((baseUrl ?? "").toLowerCase())
  );
}

/**
 * Where a stack route's effective `accepted_clients` policy originates (`"route"` override, `"settings"` inheritance, or
 * `null` unrestricted). `"accounts"`: the relay limits its accounts one by one, and none of the active ones takes more.
 */
export type AcceptedClientsSource = "route" | "settings" | "accounts" | null;

/** Canonical effective accepted-client policy breakdown for a single relay stack route. */
export interface EffectiveStackRouteAcceptedClients {
  readonly effective_accepted_clients: readonly string[] | null;
  readonly accepted_clients_source: AcceptedClientsSource;
  readonly settings_accepted_clients: readonly string[] | null;
}

/**
 * Computes the canonical effective `accepted_clients` policy for a single relay stack route,
 * matching {@link STACK_ROUTE_ACCEPTED_CLIENTS_SQL}:
 * - `settings_accepted_clients` is {@link RELAY_CLAUDE_CODE_ONLY_CLIENTS} when `relaySettings`
 *   declares `claude_code_only: true` AND {@link routeInheritsClaudeCodeOnly} holds for `(baseUrl, protocol)`.
 * - An explicit per-route `acceptedClients` allowlist (`!= null`) takes precedence (`source: "route"`).
 * - Otherwise, if `settings_accepted_clients` is non-null, it applies (`source: "settings"`).
 * - Otherwise all clients are allowed (`effective_accepted_clients: null`, `accepted_clients_source: null`).
 */
export function effectiveStackRouteAcceptedClients(input: {
  readonly acceptedClients: readonly string[] | null | undefined;
  readonly relaySettings: unknown;
  readonly baseUrl: string | null | undefined;
  readonly protocol: string | null | undefined;
}): EffectiveStackRouteAcceptedClients {
  const settings_accepted_clients =
    relayDeclaresClaudeCodeOnly(input.relaySettings) &&
    routeInheritsClaudeCodeOnly(input.baseUrl, input.protocol)
      ? RELAY_CLAUDE_CODE_ONLY_CLIENTS
      : null;
  if (input.acceptedClients != null) {
    return {
      effective_accepted_clients: input.acceptedClients,
      accepted_clients_source: "route",
      settings_accepted_clients,
    };
  }
  if (settings_accepted_clients !== null) {
    return {
      effective_accepted_clients: settings_accepted_clients,
      accepted_clients_source: "settings",
      settings_accepted_clients,
    };
  }
  return {
    effective_accepted_clients: null,
    accepted_clients_source: null,
    settings_accepted_clients: null,
  };
}

function containsNul(value: unknown, seen?: Set<object>): boolean {
  if (typeof value === "string") return value.includes("\0");
  if (value === null || typeof value !== "object") return false;
  const visited = seen ?? new Set<object>();
  if (visited.has(value)) return false;
  visited.add(value);
  if (Array.isArray(value)) {
    for (const item of value) if (containsNul(item, visited)) return true;
    return false;
  }
  for (const [key, item] of Object.entries(value)) {
    if (key.includes("\0") || containsNul(item, visited)) return true;
  }
  return false;
}

/**
 * Pure helper matching {@link STACK_ROUTE_ACCEPTED_CLIENTS_SQL}'s `claude_code_only` predicate.
 *
 * Accepts either a parsed object or JSON text. Fails closed on invalid JSON, non-objects, or any
 * U+0000 character (matching PostgreSQL's `pg_input_is_valid(s.settings, 'jsonb')`). Returns `true`
 * iff own top-level `claude_code_only === true` or any own top-level plain section object has
 * `claude_code_only === true` (strict boolean `true`, never `"true"`, never nested deeper than one section).
 */
export function relayDeclaresClaudeCodeOnly(settings: unknown): boolean {
  let obj: unknown = settings;
  if (typeof obj === "string") {
    if (obj.includes("\0")) return false;
    try {
      obj = parsePlain(obj);
    } catch {
      return false;
    }
  }
  if (obj === null || typeof obj !== "object" || Array.isArray(obj)) return false;
  if (containsNul(obj)) return false;
  const record = obj as Record<string, unknown>;
  if (Object.hasOwn(record, RELAY_CLAUDE_CODE_ONLY_SETTING) && record[RELAY_CLAUDE_CODE_ONLY_SETTING] === true) {
    return true;
  }
  for (const val of Object.values(record)) {
    if (val !== null && typeof val === "object" && !Array.isArray(val)) {
      const section = val as Record<string, unknown>;
      if (Object.hasOwn(section, RELAY_CLAUDE_CODE_ONLY_SETTING) && section[RELAY_CLAUDE_CODE_ONLY_SETTING] === true) {
        return true;
      }
    }
  }
  return false;
}

/** One row returned by {@link STACK_ROUTE_ACCEPTED_CLIENTS_SQL}. */
export interface StackRouteAcceptedClientsRow {
  readonly relay_id: string;
  readonly endpoint_id: string;
  readonly requested_model: string;
  readonly protocol: string;
  readonly accepted_clients: string | readonly string[] | null;
  /** Effective timestamp (Unix ms) when `accepted_clients` was set/changed (unaffected by Hide/Show visibility toggles). */
  readonly accepted_clients_updated_ms?: number | string | null;
  /** Legacy fallback timestamp when older callers/fixtures omit `accepted_clients_updated_ms`. */
  readonly updated_ms?: number | string | null;
}

/** Parsed, catalog-validated per-route `accepted_clients` entry. */
export interface StackRouteAcceptedClientsEntry {
  /** Deduplicated, ASCII-sorted confirmed `@gray/client-apps` ids (non-catalog ids dropped). */
  readonly acceptedClients: readonly string[];
  /** Deduplicated, ASCII-sorted ids present in storage that are not in the confirmed catalog. */
  readonly unknownClients: readonly string[];
  /** Policy effective timestamp (Unix ms, `accepted_clients_updated_ms`), or null when absent/unreadable. */
  readonly effectiveAtMs: number | null;
}

function parseOptionalMs(raw: number | string | null | undefined): number | null {
  if (raw === null || raw === undefined) return null;
  const n = typeof raw === "number" ? raw : Number(raw);
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
}

/**
 * Single canonical parser for {@link STACK_ROUTE_ACCEPTED_CLIENTS_SQL} rows, delegating catalog
 * validation and sorting to `@gray/client-apps` `partitionAcceptedClients`.
 *
 * Keyed by `offerKey(endpoint_id, requested_model, protocol)`. Entries with at least one confirmed
 * id or at least one dropped unknown id are retained so snapshot builds can emit operator alerts
 * for dropped ids while publishing only confirmed ids.
 */
export function parseStackRouteAcceptedClients(
  rows: readonly StackRouteAcceptedClientsRow[],
): Map<string, StackRouteAcceptedClientsEntry> {
  const out = new Map<string, StackRouteAcceptedClientsEntry>();
  for (const row of rows) {
    if (!isProtocol(row.protocol)) continue;
    let parsed: unknown = row.accepted_clients;
    if (typeof parsed === "string") {
      try {
        parsed = parsePlain(parsed);
      } catch {
        continue;
      }
    }
    if (!Array.isArray(parsed)) continue;
    const { valid, unknown } = partitionAcceptedClients(parsed);
    if (valid.length === 0 && unknown.length === 0) continue;
    out.set(offerKey(row.endpoint_id, row.requested_model, row.protocol), {
      acceptedClients: valid,
      unknownClients: unknown,
      effectiveAtMs: parseOptionalMs(row.accepted_clients_updated_ms ?? row.updated_ms),
    });
  }
  return out;
}
