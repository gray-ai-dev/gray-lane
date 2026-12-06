import catalogDocument from "./client_apps.json" with { type: "json" };

/**
 * Pure route-level accepted-client policy helpers derived directly from `client_apps.json` (single source of truth).
 *
 * A route's `accepted_clients` is either:
 * - `null` / `undefined` (all clients admitted), or
 * - a non-empty allowlist of confirmed `@gray/client-apps` application ids (every `kind === "app"` entry except
 *   `other-agent` and `confirm.otherwise` unconfirmed stand-ins such as `claude-code-compatible`; SDKs and libraries
 *   are excluded).
 */

/** Maximum number of client ids allowed in a route's `accepted_clients` allowlist (matches DB check 0159). */
export const ACCEPTED_CLIENTS_MAX = 64;

const OTHER_AGENT_ID = "other-agent";

interface CatalogAppEntry {
  readonly id: string;
  readonly kind: "app" | "library";
  readonly confirm?: { readonly header: string; readonly otherwise: string };
}

const APPS = (catalogDocument as unknown as { readonly apps: readonly CatalogAppEntry[] }).apps;
const STAND_IN_IDS = new Set<string>(APPS.flatMap((a) => (a.confirm === undefined ? [] : [a.confirm.otherwise])));

function asciiCompare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Closed sorted allowlist of confirmed client application ids that a route may declare in `accepted_clients`. */
export const CONFIRMED_CLIENT_APP_IDS: readonly string[] = Object.freeze(
  APPS.filter((a) => a.kind === "app" && a.id !== OTHER_AGENT_ID && !STAND_IN_IDS.has(a.id))
    .map((a) => a.id)
    .sort(asciiCompare),
);

const CONFIRMED_CLIENT_APP_SET = new Set<string>(CONFIRMED_CLIENT_APP_IDS);

/** True iff `id` is a confirmed `@gray/client-apps` application id valid in `accepted_clients`. */
export function isConfirmedClientAppId(id: string): boolean {
  return CONFIRMED_CLIENT_APP_SET.has(id);
}

/**
 * Pure admission predicate shared by snapshot/gateway/entry routing:
 * - When `acceptedClients` is absent or empty (`null`, `undefined`, `[]`), every client (including unknown/empty) is admitted.
 * - When `acceptedClients` is non-empty, only a request whose identified client id is an exact member is admitted.
 */
export function clientAdmitted(
  clientId: string | null | undefined,
  acceptedClients: readonly string[] | null | undefined,
): boolean {
  if (acceptedClients === null || acceptedClients === undefined || acceptedClients.length === 0) return true;
  if (typeof clientId !== "string" || clientId.length === 0) return false;
  return acceptedClients.includes(clientId);
}

export type AcceptedClientsValidation =
  | { readonly ok: true; readonly value: readonly string[] | null }
  | { readonly ok: false; readonly message: string };

/**
 * Validates and canonicalizes (ASCII-sorted) a route's `accepted_clients` input.
 * Accepts `null` / `undefined` (all clients) or a non-empty, duplicate-free list of 1..64 confirmed client app ids.
 */
export function validateAcceptedClients(values: unknown): AcceptedClientsValidation {
  if (values === null || values === undefined) return { ok: true, value: null };
  if (!Array.isArray(values)) {
    return { ok: false, message: "accepted_clients must be null or a non-empty array of confirmed client app ids" };
  }
  if (values.length === 0) {
    return { ok: false, message: "accepted_clients must not be empty; pass null to allow all clients" };
  }
  if (values.length > ACCEPTED_CLIENTS_MAX) {
    return { ok: false, message: `accepted_clients may list at most ${ACCEPTED_CLIENTS_MAX} client app ids` };
  }
  const seen = new Set<string>();
  for (const item of values) {
    if (typeof item !== "string" || !CONFIRMED_CLIENT_APP_SET.has(item)) {
      return {
        ok: false,
        message: `accepted_clients contains unknown or unconfirmed client id ${JSON.stringify(item)}; only confirmed client app ids are allowed`,
      };
    }
    if (seen.has(item)) {
      return { ok: false, message: `accepted_clients contains duplicate client id ${JSON.stringify(item)}` };
    }
    seen.add(item);
  }
  return { ok: true, value: [...seen].sort(asciiCompare) };
}

export interface PartitionedAcceptedClients {
  /** Deduplicated, ASCII-sorted confirmed `@gray/client-apps` application ids. */
  readonly valid: readonly string[];
  /** Deduplicated, ASCII-sorted non-empty entries that are not in `CONFIRMED_CLIENT_APP_IDS`. */
  readonly unknown: readonly string[];
}

/**
 * Single canonicalizer for persisted `accepted_clients` lists: deduplicates, ASCII-sorts, and partitions
 * entries into confirmed catalog ids (`valid`) and unknown/unconfirmed ids (`unknown`).
 */
export function partitionAcceptedClients(values: readonly unknown[] | null | undefined): PartitionedAcceptedClients {
  if (values === null || values === undefined || values.length === 0) return { valid: [], unknown: [] };
  const validSet = new Set<string>();
  const unknownSet = new Set<string>();
  for (const item of values) {
    if (typeof item !== "string" || item.length === 0) continue;
    if (CONFIRMED_CLIENT_APP_SET.has(item)) validSet.add(item);
    else unknownSet.add(item);
  }
  return {
    valid: [...validSet].sort(asciiCompare),
    unknown: [...unknownSet].sort(asciiCompare),
  };
}

/**
 * Normalizes a persisted `accepted_clients` list for snapshot emission:
 * returns `undefined` when null/empty or no confirmed ids remain, else the deduplicated ASCII-sorted confirmed ids.
 */
export function canonicalAcceptedClients(values: readonly string[] | null | undefined): readonly string[] | undefined {
  const { valid } = partitionAcceptedClients(values);
  return valid.length > 0 ? valid : undefined;
}
