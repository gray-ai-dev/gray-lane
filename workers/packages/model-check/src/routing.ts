/**
 * What a route's model check does to routing (specs/lean/GraySpecs/ModelCheckRouting.lean proves this table and
 * scripts/check-lean.mjs compares every row with it). Pure: a status and a caller in, a decision out.
 *
 * Since 2026-12-15 an adverse standing holds the route back from customer traffic: a route whose answers did not match
 * its model (`not_model`) or matched it less often than a genuine route does (`mixed`) is not sent customer requests
 * until a later check clears it. Before that date (milestone 1) checks moved no routing at all, and a confirmed
 * `not_model` route kept full unpinned traffic. Every other standing admits: `insufficient` and `not_covered` say there
 * is no finding (a detector outage or missing evidence must never remove a valid route), and `consistent` is the
 * finding we want.
 *
 * A model check itself is always admitted, whatever the standing: it is how a held route is checked again, and a held
 * route that could not be probed could never be cleared. The gateway keeps that column by exempting
 * `run.caller.modelCheck` where it skips a held route (serve-model.ts), which check-lean.mjs pins as a seam.
 */
import type { Status } from "./types.ts";

/** Who sends the request: a customer (every request that is not a model check), or Gray's own model check. */
export const MODEL_CHECK_CALLERS = ["customer", "model_check"] as const;
export type ModelCheckCaller = (typeof MODEL_CHECK_CALLERS)[number];

/** What routing does with the route for that request: send it (`allow`) or leave it out (`hold`). */
export const MODEL_CHECK_ADMISSIONS = ["allow", "hold"] as const;
export type ModelCheckAdmission = (typeof MODEL_CHECK_ADMISSIONS)[number];

/** Whether routing may send `caller`'s request to a route that stands at `status`. */
export function modelCheckAdmission(status: Status, caller: ModelCheckCaller): ModelCheckAdmission {
  if (caller === "model_check") return "allow";
  if (status === "not_model") return "hold";
  if (status === "mixed") return "hold";
  return "allow";
}

/** Whether a route that stands at `status` is held back from customer traffic (the snapshot's `modelCheckHeld`). */
export function heldFromCustomers(status: Status): boolean {
  return modelCheckAdmission(status, "customer") === "hold";
}
