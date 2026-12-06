import { partitionAcceptedClients } from "@gray/client-apps";
import { parsePlain } from "@gray/json";
import { isProtocol, offerKey } from "./offers.ts";

/**
 * Single canonical SQL query reading per-route `accepted_clients` allowlists and their effective
 * timestamp (`accepted_clients_updated_ms`, falling back to `updated_ms` only if unbackfilled)
 * from `lane_stack_routes` (used by both `gray-jobs` snapshot rebuild / request-index and `gray-console` coverage).
 */
export const STACK_ROUTE_ACCEPTED_CLIENTS_SQL =
  "SELECT relay_id,endpoint_id,requested_model,protocol,array_to_json(accepted_clients)::TEXT AS accepted_clients," +
  "COALESCE(accepted_clients_updated_ms,updated_ms) AS accepted_clients_updated_ms " +
  "FROM lane_stack_routes WHERE relay_id=ANY($1::TEXT[]) AND accepted_clients IS NOT NULL " +
  "ORDER BY relay_id,endpoint_id,requested_model,protocol";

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
