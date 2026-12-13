import { DeclineMemory } from "@gray/routing";

let isolateMemory: DeclineMemory | null = null;

/**
 * The isolate's recent pre-dial relay declines per route (@gray/routing `DeclineMemory`, docs/utility-routing.md "Draw
 * and order"): an attempt a relay declined says so here (inference/attempt.ts), and each ranking of the isolate draws
 * the route a little less for it (inference/ranking.ts). One per isolate, as its session store: an isolate that starts
 * empty draws every route at 1 until a relay declines there.
 */
export function isolateDeclines(): DeclineMemory {
  isolateMemory ??= new DeclineMemory();
  return isolateMemory;
}
