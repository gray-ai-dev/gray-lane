import { ReceiptBuilder, isLowerHexOf, type ReceiptKeyProvider, type SignedReceipt } from "@gray/attest";
import { toJsonString } from "@gray/json";
import type { LanePolicyOutcome, LaneReceiptDraft } from "./types.ts";
import type { StoredReceipt } from "./state.ts";
import type { LaneReceiptStore } from "./types.ts";

/**
 * The `retention_seconds` member a receipt put into `store` is signed with (docs/design/persisted-receipts.md section
 * 3): the persisted copy's 30 days while the entry keeps one, nothing otherwise. Spread into a `ReceiptBuilder`'s
 * metadata at every site that signs a receipt the store will hold.
 */
export function retentionOf(store: Pick<LaneReceiptStore, "retentionSeconds">): { readonly retentionSeconds?: bigint } {
  return store.retentionSeconds === null ? {} : { retentionSeconds: store.retentionSeconds };
}

/**
 * Entry-attested Ed25519 relay signing public keys for forwarded peer attempts (`peer_relay_keys`), keyed by
 * decimal attempt number (`"1"`, `"2"`, ...). Spread into an outer peer `ReceiptBuilder`'s metadata; returns an
 * empty object when no forwarded attempt carries a valid 64-hex relay key so non-peer receipts stay unchanged.
 */
export function peerRelayKeysOf(
  calls: readonly { readonly envelopeSha256: string | null; readonly n: number; readonly peer: { readonly target: { readonly relayKey: string } } }[],
): { readonly peerRelayKeys?: Readonly<Record<string, string>> } {
  const keys: Record<string, string> = {};
  for (const call of calls) {
    if (call.envelopeSha256 === null) continue;
    const key = call.peer.target.relayKey;
    if (Number.isSafeInteger(call.n) && call.n >= 1 && isLowerHexOf(key, 32)) {
      keys[String(call.n)] = key;
    }
  }
  return Object.keys(keys).length === 0 ? {} : { peerRelayKeys: keys };
}

/**
 * The lane's receipts: the ACI headers (§7.1, §7.3), the document built from a request's bytes and
 * an attempt's draft, and the owner check of `GET /v1/aci/receipts/{id}` (§7.6).
 *
 * A receipt exists for an authenticated request whose body was read (M21). Inbound `Content-Encoding`
 * (`gzip` or `deflate`) is decoded by `readBody` within the body cap before JSON parsing, so
 * `request.received` hashes the decoded request body bytes (the exact payload parsed and forwarded or
 * rewritten). A refusal before the
 * body (401, a malformed header, 415 unsupported content encoding, the 413 of a body past the cap, 404) has no `request.received`, so
 * it carries no receipt and no `X-Receipt-Id`. A request that committed an attempt but failed
 * before its response closed keeps its id (m11). The receipt is signed and stored as soon as the
 * answer has ended; until then (the answer still streaming, or ended a moment ago) the GET of an id
 * this boot named answers 503 `receipt_pending` with `Retry-After`, never the 404 of an unknown id,
 * and a request that ends with no receipt to sign (`checkEventLog` refuses its log) withdraws its id,
 * which then answers 404. `X-Receipt` (the whole document in a header) is not served: one document,
 * one encoding.
 */

export const ACI_VERSION_HEADER = "x-aci-version";
export const ACI_API_VERSION = "aci/1";
export const ACI_KEYSET_DIGEST_HEADER = "x-aci-keyset-digest";
/** M0's name for the same digest, kept as an alias so an M0-era client keeps working (M9). */
export const WORKLOAD_KEYSET_DIGEST_HEADER = "x-workload-keyset-digest";
/** The receipt a response will be at; set only when an attempt committed (M9). */
export const RECEIPT_ID_HEADER = "x-receipt-id";
/**
 * The origin of the entry replica that answered (docs/design/entry-replicas.md ER6, EI8): each replica keeps its own
 * receipts, so a verifier asks this origin for them. A hint, and not signed: it says where to ask, never what to
 * trust, because a receipt verifies only against the keyset the verifier attested at that origin. Sent beside the
 * keyset digest by an entry with a replica index, and by no other lane.
 */
export const LANE_ORIGIN_HEADER = "x-gray-lane-origin";

/** The headers every lane response carries, receipt or not; `laneOrigin` is an entry replica's own origin, or null. */
export function aciHeaders(keysetDigest: string, laneOrigin: string | null = null): Record<string, string> {
  const headers = { [ACI_VERSION_HEADER]: ACI_API_VERSION, [ACI_KEYSET_DIGEST_HEADER]: keysetDigest, [WORKLOAD_KEYSET_DIGEST_HEADER]: keysetDigest };
  return laneOrigin === null ? headers : { ...headers, [LANE_ORIGIN_HEADER]: laneOrigin };
}

/** Adds the ACI headers to `response` (a fresh response: the body is passed on, never read). */
export function withAciHeaders(response: Response, keysetDigest: string, laneOrigin: string | null = null): Response {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(aciHeaders(keysetDigest, laneOrigin))) headers.set(name, value);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

/** A JSON answer with the ACI headers and no caching. */
export function aciJson(status: number, value: Record<string, unknown>, keysetDigest: string, extra: Record<string, string> = {}): Response {
  const headers = new Headers(aciHeaders(keysetDigest));
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("cache-control", "no-store");
  for (const [name, value] of Object.entries(extra)) headers.set(name, value);
  return new Response(toJsonString(value as never), { status, headers });
}

/**
 * After a `put`: the persisted copy's flush in the putting request's `waitUntil`, so the receipt is written while that
 * request still runs (docs/design/persisted-receipts.md section 5). Nothing for a store that keeps memory alone.
 */
export function persistReceipts(store: Pick<LaneReceiptStore, "settle">, ctx: Pick<ExecutionContext, "waitUntil">): void {
  if (store.settle === undefined) return;
  ctx.waitUntil(store.settle().catch(() => undefined));
}

/** What finalizing a receipt needs, besides the request's own bytes and the attempt's draft. */
export interface LaneReceiptInput {
  readonly receiptId: string;
  /** The response's id when it has one (`chat.completion.id`), which the receipt's `chat_id` names. */
  readonly chatId: string | null;
  /** The requested model (customer-visible), never the route's upstream model. */
  readonly model: string | null;
  /** The public path the client called (`/v1/messages`, ...), never a host or an upstream URL (m10). */
  readonly endpoint: string;
  readonly method: string;
  /** Unix seconds; a u64. */
  readonly servedAt: bigint;
  /** The keyset digest this boot published (§3.1, §7.3). */
  readonly workloadKeysetDigest: string;
  readonly received: Uint8Array;
  /** The exact bytes forwarded to the vendor, or null when nothing was forwarded (a refusal). */
  readonly forwarded: Uint8Array | null;
  /** The bytes handed to the client, up to the end or the failure (M7: an abort still hashes what went out). */
  readonly returned: Uint8Array;
  readonly draft: LaneReceiptDraft | null;
  readonly keys: ReceiptKeyProvider;
  readonly keyId: string;
  /** `retentionOf(store)`'s value: the signed `retention_seconds`, absent when the receipt is kept in memory alone. */
  readonly retentionSeconds?: bigint;
}

/**
 * Build and sign one lane receipt (§C.8): `request.received`; the draft's `request.modified` events
 * in application order; its `relay_policy.*` outcome (a refusal has no `request.forwarded` at all);
 * `upstream.verified {result: "failed", required: false, reason: "vendor_api_not_tee"}` (the honest
 * aggregator rule of ACI §7.5, M8); then `request.forwarded` when something was forwarded and
 * `response.returned`. `response.received` is deliberately absent: not an ACI event (m9).
 */
export async function buildLaneReceipt(input: LaneReceiptInput): Promise<SignedReceipt> {
  const builder = new ReceiptBuilder({
    receiptId: input.receiptId,
    chatId: input.chatId,
    model: input.model,
    workloadKeysetDigest: input.workloadKeysetDigest,
    endpoint: input.endpoint,
    method: input.method,
    servedAt: input.servedAt,
    ...(input.retentionSeconds === undefined ? {} : { retentionSeconds: input.retentionSeconds }),
  });
  builder.addRequestReceived(input.received);
  for (const event of input.draft?.modifiedEvents ?? []) addModified(builder, event);
  addPolicyOutcome(builder, input.draft?.policy ?? null);
  builder.addUpstreamVerificationFailed({ modelId: input.draft?.upstreamModel ?? input.model ?? "unknown", required: false, reason: "vendor_api_not_tee" });
  if (input.forwarded !== null) builder.addRequestForwarded(input.forwarded);
  builder.addResponseReturned(input.returned);
  return builder.finalize(input.keys, input.keyId);
}

/**
 * Re-adds one `request.modified` event the attempt built. The builder validates it again, so a draft
 * assembled by hand cannot sign a malformed event.
 */
function addModified(builder: ReceiptBuilder, event: Readonly<Record<string, unknown>>): void {
  if (event.type !== "request.modified") throw new Error(`a draft's modified event is not request.modified: ${String(event.type)}`);
  const op = event.op;
  if (op !== "set_member" && op !== "insert_member" && op !== "remove_member" && op !== "wrap_input_text") throw new Error(`unknown request.modified op: ${String(op)}`);
  const path = event.path;
  const declaredIn = event.declared_in;
  if (typeof path !== "string" || typeof declaredIn !== "string") throw new Error("a request.modified event names its path and declared_in");
  const valueSha256 = event.value_sha256;
  if (valueSha256 !== undefined && typeof valueSha256 !== "string") throw new Error("a request.modified value_sha256 is a hex string");
  builder.addRequestModified({
    op,
    path,
    declaredIn,
    ...(valueSha256 === undefined ? {} : { valueSha256 }),
    ...(event.value === undefined ? {} : { value: event.value as Parameters<ReceiptBuilder["addRequestModified"]>[0]["value"] }),
  });
}

/** The `relay_policy.*` event of a draft, through the builder's two extension builders. */
function addPolicyOutcome(builder: ReceiptBuilder, policy: LanePolicyOutcome | null): void {
  if (policy === null) return;
  if (policy.type === "relay_policy.applied") {
    builder.addRelayPolicyApplied({
      moduleSha256: policy.moduleSha256,
      policyVersion: policy.policyVersion,
      appended: policy.appended.map((append) => ({ template_id: append.templateId, position: append.position, text_sha256: append.textSha256 })),
    });
    return;
  }
  builder.addRelayPolicyRefused({ moduleSha256: policy.moduleSha256, policyVersion: policy.policyVersion, reasonCode: policy.reasonCode });
}

/**
 * The body of `GET /v1/aci/receipts/{id}`: the JCS bytes that were signed. A receipt is one
 * document, so the answer is the document as it was signed, never re-serialised.
 */
export function receiptResponse(entry: StoredReceipt, keysetDigest: string): Response {
  const headers = new Headers(aciHeaders(keysetDigest));
  headers.set("content-type", "application/json; charset=utf-8");
  // A receipt is bound to one request and never reusable: no cache may keep it.
  headers.set("cache-control", "no-store");
  return new Response(entry.receipt.document, { status: 200, headers });
}

/** The one 404 body the receipt route answers (an unknown id, an expired one, or another key's). */
export function receiptNotFound(keysetDigest: string): Response {
  return aciJson(404, { error: { type: "not_found", code: "receipt_not_found", message: "No receipt with this id, or it was made with another key." } }, keysetDigest);
}

/** The seconds `receiptPending` tells the client to wait: signing takes milliseconds once the answer has ended. */
export const RECEIPT_PENDING_RETRY_AFTER_S = 1;

/**
 * The answer for an id this boot named whose receipt is not stored yet (`LaneReceiptStore.pending`): the answer it
 * covers is still being sent, or ended a moment ago. Retryable, and never the 404 of an unknown id.
 */
export function receiptPending(keysetDigest: string): Response {
  return aciJson(
    503,
    { error: { type: "not_ready", code: "receipt_pending", message: "This receipt is not stored yet: the answer it covers is still being sent, or ended a moment ago. Ask again after Retry-After seconds." } },
    keysetDigest,
    { "retry-after": String(RECEIPT_PENDING_RETRY_AFTER_S) },
  );
}

/**
 * A receipt this replica does not hold whose sealed copy could not be read now: the bridge or the bucket failed or
 * timed out, or this replica is past its lookups a second (docs/design/persisted-receipts.md section 6). Retryable, and
 * never the 404 of an unknown id.
 */
export function receiptLookupUnavailable(keysetDigest: string): Response {
  return aciJson(
    503,
    { error: { type: "not_ready", code: "receipt_lookup_unavailable", message: "This receipt's stored copy could not be read just now. Ask again after Retry-After seconds." } },
    keysetDigest,
    { "retry-after": String(RECEIPT_PENDING_RETRY_AFTER_S) },
  );
}

/** The 401 body when no credential was presented at all (ACI §7.6: `unauthorized`). */
export function receiptUnauthorized(keysetDigest: string): Response {
  return aciJson(401, { error: { type: "unauthorized", code: "missing_api_key", message: "Present the key that made the request to read its receipt." } }, keysetDigest, { "www-authenticate": "Bearer" });
}
