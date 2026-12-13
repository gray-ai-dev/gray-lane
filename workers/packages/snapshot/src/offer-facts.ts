/**
 * The one read of the offer facts (`OfferFacts`, what `activeOffers` reduces), shared by the snapshot writer (gray-jobs'
 * reader) and the console's RFQ timer, which asks whether a pool's routes are priced (`pricedRoutePairs`) by the same
 * read and the same rule the writer prices routes by. Whole (the writer) or scoped to some endpoints (the timer): a
 * scope only filters the offer heads, so a scoped read holds exactly the whole read's rows for those endpoints.
 */

import type { EndpointRowRaw, OfferFacts } from "./snapshot.ts";

/** The APIs whose offers may bill units (`billingUnit` not null): only their passes' probe reports are read. */
export const METERED_PROTOCOLS: readonly string[] = [
  "open_ai_image_generations",
  "open_ai_image_edits",
  "open_ai_speech",
  "open_ai_transcriptions",
  "open_ai_translations",
  "open_ai_videos",
  "rerank",
];

/** A transaction the read runs in: node-postgres' rows (int8 as text), typed here by each query's columns. */
export interface OfferFactsQuery {
  query(sql: string, params?: readonly unknown[]): Promise<readonly object[]>;
}

async function rows<R>(tx: OfferFactsQuery, sql: string, params: readonly unknown[]): Promise<readonly R[]> {
  return (await tx.query(sql, params)) as readonly R[];
}

/** A PostgreSQL integer (int2/int4 as number, int8 as text) as a safe JavaScript integer. */
function int(v: unknown, what: string): number {
  const n = typeof v === "number" ? v : typeof v === "string" && /^-?(0|[1-9][0-9]*)$/.test(v) ? Number(v) : Number.NaN;
  if (!Number.isSafeInteger(n)) throw new RangeError(`${what} is not a safe integer: ${String(v)}`);
  return n;
}

interface EndpointRowDb {
  readonly id: string;
  readonly workspace_id: string;
  readonly owner_user_id: string;
  readonly config: string;
  readonly generation: unknown;
  readonly enabled: unknown;
}

function endpointRaw(r: EndpointRowDb): EndpointRowRaw {
  return {
    id: r.id,
    workspace_id: r.workspace_id,
    owner_user_id: r.owner_user_id,
    config: r.config,
    generation: int(r.generation, "control_endpoints.generation"),
    enabled: int(r.enabled, "control_endpoints.enabled"),
  };
}

/**
 * Reads the offer facts: the active version of every offer head, the endpoints they name, the approved providers among
 * them, and the newest verification of every head's pair with, for an API that may bill units, the probe report behind
 * it (verified_until_each's query, for every head at once). `endpointIds` scopes every part to those endpoints' heads;
 * null reads them all. A head stores its protocol as serde's text of it, a JSON string (`"open_ai_chat"`); a
 * verification record's protocol read with #>> is the bare name.
 */
export async function readOfferFacts(tx: OfferFactsQuery, endpointIds: readonly string[] | null = null): Promise<OfferFacts> {
  const scope = endpointIds === null ? null : [...endpointIds];
  const records = await rows<{ offer_id: string; endpoint_id: string; workspace_id: string; record: string }>(
    tx,
    "SELECT h.offer_id,h.endpoint_id,v.workspace_id,v.record FROM provider_offer_heads h JOIN provider_offer_versions v ON v.offer_id=h.offer_id AND v.version=h.active_version " +
      "WHERE ($1::TEXT[] IS NULL OR h.endpoint_id=ANY($1)) ORDER BY h.offer_id",
    [scope],
  );
  const endpoints = await rows<EndpointRowDb>(
    tx,
    "SELECT id,workspace_id,owner_user_id,config,generation,enabled FROM control_endpoints WHERE id IN " +
      "(SELECT endpoint_id FROM provider_offer_heads WHERE active_version IS NOT NULL AND ($1::TEXT[] IS NULL OR endpoint_id=ANY($1)))",
    [scope],
  );
  const approved = await rows<{ workspace_id: string }>(
    tx,
    "SELECT workspace_id FROM control_workspace_states WHERE status='active' AND provider_status='active' AND workspace_id IN " +
      "(SELECT e.workspace_id FROM control_endpoints e JOIN provider_offer_heads h ON h.endpoint_id=e.id WHERE h.active_version IS NOT NULL AND ($1::TEXT[] IS NULL OR h.endpoint_id=ANY($1)))",
    [scope],
  );
  const latest = await rows<{ offer_id: string; record: string | null; report: string | null }>(
    tx,
    "SELECT h.offer_id,latest.record,CASE WHEN (h.protocol::jsonb #>> '{}')=ANY($1) THEN r.signed_report END AS report FROM provider_offer_heads h " +
      "LEFT JOIN LATERAL (SELECT record FROM control_verifications WHERE endpoint_id=h.endpoint_id AND ((record::jsonb #>> '{model}'))=h.model " +
      "AND ((record::jsonb #>> '{protocol}'))=(h.protocol::jsonb #>> '{}') ORDER BY CAST(((record::jsonb #>> '{checked_at}')::BIGINT) AS BIGINT) DESC,rowid DESC LIMIT 1) latest ON true " +
      "LEFT JOIN control_probe_reports r ON r.verification_id=(latest.record::jsonb ->> 'id') WHERE h.active_version IS NOT NULL AND ($2::TEXT[] IS NULL OR h.endpoint_id=ANY($2))",
    [METERED_PROTOCOLS, scope],
  );
  return {
    records: records.map((r) => ({ offer_id: r.offer_id, endpoint_id: r.endpoint_id, workspace_id: r.workspace_id, record: r.record })),
    endpoints: endpoints.map(endpointRaw),
    approved: approved.map((a) => a.workspace_id),
    latest: latest.map((l) => ({ offer_id: l.offer_id, record: l.record, report: l.report })),
  };
}
