/** Before a step that keeps the isolate busy for a large body (lane/heavy-turns.ts): its turn, and the log of a long one. */
import { emitLaneSafeWarn } from "../lane/bridge-budgets.ts";
import { HEAVY_BODY_BYTES, type HeavyStep } from "../lane/heavy-turns.ts";
import type { RunCore } from "./state.ts";

/** A wait for a turn, or a step, that is logged. */
export const HEAVY_STEP_LOG_MS = 1_000;

/**
 * Waits for the request's turn at an entry or a stack VM; at once for a body below HEAVY_BODY_BYTES. False once `signal` is
 * aborted, for the client left or the attempt's time is up: the step must not run then, and the request ends. The step has to
 * start right behind it, before anything else is awaited. The wait is not taken from what the request may wait for Gray's
 * own dependencies (budget.ts): behind other customers' steps that would be spent before its balance is asked for. A step cannot be cut short; what bounds it is the bound on one body's
 * parsed size. `begun` is for a further turn of a step that took one already. One of HEAVY_STEP_LOG_MS or more is logged as `heavy_step`, with how long its turn took to come.
 */
export async function heavyTurn(run: Pick<RunCore, "lane" | "facts" | "caller" | "answerShare" | "deps" | "budget"> & { readonly request: Request; readonly requestId: string }, step: HeavyStep, signal: AbortSignal = run.request.signal, begun = false): Promise<boolean> {
  if (run.lane === null || (run.facts.requestBytes ?? 0) < HEAVY_BODY_BYTES) return true;
  const { clock, waitTimers } = run.deps;
  const asked = clock();
  const counting = !run.budget.paused;
  run.budget.pause();
  const came = await run.answerShare.heavyTurns.take(run.caller.key?.workspaceId ?? "", step, waitTimers, signal, begun);
  if (counting) run.budget.resume();
  if (!came) return false;
  const started = clock();
  const over = (): void => {
    const waited = started - asked;
    const busy = clock() - started;
    // The only request in flight leaves its time to nobody.
    run.answerShare.heavyTurns.ended(run.deps.load.inFlight > 1 ? busy : 0);
    if (waited >= HEAVY_STEP_LOG_MS || busy >= HEAVY_STEP_LOG_MS) emitLaneSafeWarn({ level: "warn", event: "heavy_step", request_id: run.requestId, heavy_step: step, waited_ms: Math.round(waited), busy_ms: Math.round(busy) });
  };
  // Runs once the step gave the isolate back.
  if (waitTimers === undefined) setTimeout(over, 0);
  else waitTimers.setTimeout(over, 0);
  return true;
}
