import { z } from "zod";
import { fromZod } from "./error.ts";

/**
 * `entry.stack_keys`: the entry reads the registered Ed25519 bridge public keys of all relay stack VMs
 * (`LANE_BRIDGE_PUBLIC_KEYS` + `LANE_BRIDGE_STACK_RELAYS` and console DB `lane_bridge_keys`), so the entry can
 * cryptographically verify cold-start attach co-signatures (`x-gray-peer-attach-bridge`) signed with each stack
 * VM's `LANE_BRIDGE_KEY_SEED` before admitting or preempting unverified slots.
 *
 * Only an entry's key (`lane` class) may call this op: a stack VM's key is refused before its nonce is spent.
 * Response carries public keys only (never seeds), including overlapping keys during a rotation handoff window.
 */

export const ENTRY_STACK_KEYS_TARGET = "entry-stack-keys";

const RELAY_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const HEX64 = /^[0-9a-f]{64}$/;

export const entryStackKeysRequestSchema = z.object({}).strict();
export type EntryStackKeysRequestDto = z.infer<typeof entryStackKeysRequestSchema>;

export const entryStackKeyRowSchema = z
  .object({
    relay_id: z.string().regex(RELAY_ID),
    public_key: z.string().regex(HEX64),
  })
  .strict();
export type EntryStackKeyRowDto = z.infer<typeof entryStackKeyRowSchema>;

export const entryStackKeysAnswerSchema = z
  .object({
    keys: z.array(entryStackKeyRowSchema).max(4096),
  })
  .strict();
export type EntryStackKeysAnswerDto = z.infer<typeof entryStackKeysAnswerSchema>;

function checked<T>(schema: z.ZodType<T>, value: unknown): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw fromZod("invalid_document", parsed.error);
  return parsed.data;
}

export function entryStackKeysRequestDtoOf(): EntryStackKeysRequestDto {
  return checked(entryStackKeysRequestSchema, {});
}

export function entryStackKeysAnswerDtoOf(keys: readonly EntryStackKeyRowDto[]): EntryStackKeysAnswerDto {
  return checked(entryStackKeysAnswerSchema, { keys });
}

/** Groups validated wire rows into a per-relay deduplicated map of 64-lower-hex Ed25519 public keys. */
export function entryStackKeysOf(dto: EntryStackKeysAnswerDto): Map<string, readonly string[]> {
  const grouped = new Map<string, Set<string>>();
  for (const row of dto.keys) {
    let set = grouped.get(row.relay_id);
    if (set === undefined) {
      set = new Set<string>();
      grouped.set(row.relay_id, set);
    }
    set.add(row.public_key);
  }
  const out = new Map<string, readonly string[]>();
  for (const [relayId, set] of grouped) out.set(relayId, [...set]);
  return out;
}
