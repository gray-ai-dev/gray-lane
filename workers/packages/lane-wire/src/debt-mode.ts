import { z } from "zod";
import type { DebtModeView } from "@gray/snapshot";
import { fromZod } from "./error.ts";
import { asBigint, asNumber, uintSchema } from "./ints.ts";

/**
 * `debt.mode`: debt mode's switch and breaker reading for a lane VM that admits requests (docs/holds-debt-mode.md 3.4).
 * The lane's switch is lane-bridge's DEBT_MODE and DEBT_MODE_WORKSPACES (decided 2026-12-14: debt mode is turned off by
 * one config deploy, never by an entry release), so the answer carries them: `{mode, workspaces, view}`. With the switch
 * off the bridge answers `{mode: "off", workspaces: "none", view: null}` and asks no replica. With it on, `view` is the
 * region's ConfigReplicaDO reading (`debtMode`, the one the Workers gateway reads, gateway/src/debt-mode.ts), or null
 * while the replica has none. A lane entry has no CONFIG_REPLICA binding of its own.
 *
 * The lane holds the answer in the Workers gateway's `DebtModeCache`, refreshed in the background and never awaited on a
 * request: a reading that is absent, failed or older than DEBT_MODE_STALE_MS holds the request for its worst case
 * (@gray/snapshot `debtBreakerRead`), and so does a switch whose answer is that old or that failed. The reading carries no
 * workspace's money (each workspace's paid exposure stays at its account root), only the breaker, when it was read and
 * Gray's own answer lengths by client and model. A bridge of a release before this op answers its path 404 `not_found`,
 * which the lane reads as no answer: every request is held for its worst case, as before the op.
 */

/** The target every `debt.mode` call signs: the op's one name, whichever replica the bridge asks. */
export const DEBT_MODE_TARGET = "debt-mode";

/** The most answer lengths one reading carries (client and model pairs); a longer list is refused, which holds M. */
export const DEBT_MODE_LEARNED_MAX = 4_096;

/** DEBT_MODE's values (@gray/config `DEBT_MODES`, which the bridge's tests hold equal). */
export const DEBT_MODE_SWITCHES = ["off", "auto"] as const;
export type DebtModeSwitchValue = (typeof DEBT_MODE_SWITCHES)[number];

/** The longest DEBT_MODE_WORKSPACES list one answer carries. */
export const DEBT_MODE_WORKSPACES_MAX_CHARS = 16_384;

/** What one `debt.mode` answer says: the bridge's switch and, with it on, the replica's reading. */
export interface DebtModeAnswer {
  readonly mode: DebtModeSwitchValue;
  readonly workspaces: string;
  readonly view: DebtModeView | null;
}

const name = z.string().min(1).max(256);

export const debtModeRequestSchema = z.object({}).strict();
export type DebtModeRequestDto = z.infer<typeof debtModeRequestSchema>;

const breakerSchema = z
  .object({
    day: uintSchema,
    bad_debt_microusd: uintSchema,
    failure_advances_microusd: uintSchema,
    fee_previous_day_microusd: uintSchema,
    open: z.boolean(),
  })
  .strict();

const learnedSchema = z.object({ client: name, model: name, others: uintSchema, p999: uintSchema.nullable() }).strict();

const statisticsSchema = z
  .object({
    read_at_ms: uintSchema,
    waiting_microusd: uintSchema,
    unsettled_requests: uintSchema,
    inflight_discount_microusd: uintSchema,
    learned: z.array(learnedSchema).max(DEBT_MODE_LEARNED_MAX),
  })
  .strict();

export const debtModeViewSchema = z.object({ read_at_ms: uintSchema, breaker: breakerSchema, statistics: statisticsSchema.nullable() }).strict();
export type DebtModeViewDto = z.infer<typeof debtModeViewSchema>;

export const debtModeAnswerSchema = z
  .object({ mode: z.enum(DEBT_MODE_SWITCHES), workspaces: z.string().min(1).max(DEBT_MODE_WORKSPACES_MAX_CHARS), view: debtModeViewSchema.nullable() })
  .strict()
  .refine((a) => a.mode === "auto" || (a.workspaces === "none" && a.view === null), { message: "a switch that is off names no workspace and carries no reading", path: ["mode"] });
export type DebtModeAnswerDto = z.infer<typeof debtModeAnswerSchema>;

function checked<T>(schema: z.ZodType<T>, value: unknown): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw fromZod("invalid_document", parsed.error);
  return parsed.data;
}

export function debtModeRequestDtoOf(): DebtModeRequestDto {
  return checked(debtModeRequestSchema, {});
}

/** The bridge's answer with its switch off: no workspace, no reading (no replica was asked). */
export const DEBT_MODE_OFF: DebtModeAnswer = Object.freeze({ mode: "off", workspaces: "none", view: null });

/** The bridge's answer: its switch, and the replica's reading (already checked with @gray/snapshot `parseDebtModeView`) or null. */
export function debtModeAnswerDtoOf(answer: DebtModeAnswer): DebtModeAnswerDto {
  return checked(debtModeAnswerSchema, { mode: answer.mode, workspaces: answer.workspaces, view: viewDtoOf(answer.view) });
}

function viewDtoOf(view: DebtModeView | null): DebtModeViewDto | null {
  if (view === null) return null;
  const s = view.statistics;
return {
    read_at_ms: asBigint(view.readAtMs, "readAtMs"),
    breaker: {
      day: asBigint(view.breaker.day, "breaker.day"),
      bad_debt_microusd: asBigint(view.breaker.badDebtMicrousd, "breaker.badDebtMicrousd"),
      failure_advances_microusd: asBigint(view.breaker.failureAdvancesMicrousd, "breaker.failureAdvancesMicrousd"),
      fee_previous_day_microusd: asBigint(view.breaker.feePreviousDayMicrousd, "breaker.feePreviousDayMicrousd"),
      open: view.breaker.open,
    },
    statistics:
      s === null
        ? null
        : {
            read_at_ms: asBigint(s.readAtMs, "statistics.readAtMs"),
            waiting_microusd: asBigint(s.waitingMicrousd, "statistics.waitingMicrousd"),
            unsettled_requests: asBigint(s.unsettledRequests, "statistics.unsettledRequests"),
            inflight_discount_microusd: asBigint(s.inflightDiscountMicrousd, "statistics.inflightDiscountMicrousd"),
            learned: s.learned.map((l, i) => ({ client: l.client, model: l.model, others: asBigint(l.others, `statistics.learned[${i}].others`), p999: l.p999 === null ? null : asBigint(l.p999, `statistics.learned[${i}].p999`) })),
          },
  };
}

/** The answer a lane VM holds: the bridge's switch, and the reading in @gray/snapshot's shape or null for none. */
export function debtModeAnswerOf(dto: DebtModeAnswerDto): DebtModeAnswer {
  return { mode: dto.mode, workspaces: dto.workspaces, view: viewOf(dto.view) };
}

function viewOf(v: DebtModeViewDto | null): DebtModeView | null {
  if (v === null) return null;
  const s = v.statistics;
  return {
    readAtMs: asNumber(v.read_at_ms, "read_at_ms"),
    breaker: {
      day: asNumber(v.breaker.day, "breaker.day"),
      badDebtMicrousd: asNumber(v.breaker.bad_debt_microusd, "breaker.bad_debt_microusd"),
      failureAdvancesMicrousd: asNumber(v.breaker.failure_advances_microusd, "breaker.failure_advances_microusd"),
      feePreviousDayMicrousd: asNumber(v.breaker.fee_previous_day_microusd, "breaker.fee_previous_day_microusd"),
      open: v.breaker.open,
    },
    statistics:
      s === null
        ? null
        : {
            readAtMs: asNumber(s.read_at_ms, "statistics.read_at_ms"),
            waitingMicrousd: asNumber(s.waiting_microusd, "statistics.waiting_microusd"),
            unsettledRequests: asNumber(s.unsettled_requests, "statistics.unsettled_requests"),
            inflightDiscountMicrousd: asNumber(s.inflight_discount_microusd, "statistics.inflight_discount_microusd"),
            learned: s.learned.map((l, i) => ({ client: l.client, model: l.model, others: asNumber(l.others, `statistics.learned[${i}].others`), p999: l.p999 === null ? null : asNumber(l.p999, `statistics.learned[${i}].p999`) })),
          },
  };
}
