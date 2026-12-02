import { bridgeCall, receiptObjectsOf, receiptsGetRequestDtoOf, receiptsPutRequestDtoOf, receiptsPutResultOf, RECEIPTS_TARGET, type ReceiptObject } from "@gray/lane-wire";
import type { ReceiptObjects } from "../receipt-persist.ts";
import { BridgeClient, type BridgeClientOptions } from "./client.ts";

/**
 * The entry's sealed receipt copies behind the bridge (`receipts.put`, `receipts.get`, @gray/lane-wire receipts.ts;
 * docs/design/persisted-receipts.md section 4). The bridge stores opaque objects by name and knows nothing of what they
 * hold. A call that fails (no answer, a timeout, a status that is not 2xx, a document off the schema) throws, as every
 * bridge call does (client.ts); the persister decides what that means.
 */

/**
 * Per-call bounds for persisted receipt ops over the bridge (measured 7-day unsampled Workers Logs, 2026-11-23..30):
 * - `receipts.put`: p99 664 ms prod / 1,273 ms staging (max 1,581 ms, 2 canceled at 2 s) -> 5,000 ms (~3.9x staging p99).
 * - `receipts.get`: p99 361 ms prod / 289 ms staging (max 361 ms) -> 4,000 ms (>11x prod p99).
 */
export const RECEIPTS_PUT_CALL_MS = 5_000;
export const RECEIPTS_GET_CALL_MS = 4_000;

export class RemoteReceiptObjects extends BridgeClient implements ReceiptObjects {
  readonly #putTimeoutMs: number;
  readonly #getTimeoutMs: number;

  constructor(options: BridgeClientOptions) {
    super({ timeoutMs: RECEIPTS_PUT_CALL_MS, ...options });
    this.#putTimeoutMs = options.timeoutMs ?? RECEIPTS_PUT_CALL_MS;
    this.#getTimeoutMs = options.timeoutMs ?? RECEIPTS_GET_CALL_MS;
  }

  async put(objects: readonly ReceiptObject[], options?: { readonly timeoutMs?: number }): Promise<{ readonly stored: readonly string[]; readonly failed: readonly string[] }> {
    const timeoutMs = options?.timeoutMs === undefined ? this.#putTimeoutMs : Math.min(this.#putTimeoutMs, Math.max(1, options.timeoutMs));
    return receiptsPutResultOf(await this.call("receipts.put", bridgeCall("receipts.put", RECEIPTS_TARGET), receiptsPutRequestDtoOf(objects), { timeoutMs }));
  }

  async get(keys: readonly string[], options?: { readonly timeoutMs?: number }): Promise<readonly (ReceiptObject | null)[]> {
    const timeoutMs = options?.timeoutMs === undefined ? this.#getTimeoutMs : Math.min(this.#getTimeoutMs, Math.max(1, options.timeoutMs));
    return receiptObjectsOf(await this.call("receipts.get", bridgeCall("receipts.get", RECEIPTS_TARGET), receiptsGetRequestDtoOf(keys), { timeoutMs }));
  }
}
