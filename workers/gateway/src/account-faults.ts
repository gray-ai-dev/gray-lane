import { AccountFaultMemory } from "@gray/routing";

let isolateMemory: AccountFaultMemory | null = null;

/**
 * The isolate's latest stack attempts per route key, account faults among them (@gray/routing `AccountFaultMemory`,
 * design-vendor-reset-blast-radius.md): every ended attempt of a stack route says here what it was
 * (inference/attempt.ts `endAttempt`, inference/stack-peer.ts `peerFailed`), and an account fault counts toward its
 * route's breaker once its window holds more than the guard's share of them. One per isolate, as its session store.
 */
export function isolateAccountFaults(): AccountFaultMemory {
  isolateMemory ??= new AccountFaultMemory();
  return isolateMemory;
}
