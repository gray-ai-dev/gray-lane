/**
 * Whether a stack relay's account fault counts toward its route's breaker (design-vendor-reset-blast-radius.md, ruling of
 * 2026-12-13 item 2). An account fault is an attempt whose last vendor call went through its account's proxy and was
 * reset before any answer, while the relay's stack VM reports another account of the route free
 * (`@gray/lane-wire` `end.account_fault.healthy_accounts >= 1`): the fault is one account's, so the route's breaker, its
 * ranking and its uptime do not count it.
 *
 * The count comes from the VM, so a VM that reported healthy accounts forever would hide a broken relay. The guard: once
 * more than `ACCOUNT_FAULT_GUARD_MAX` of the route's last `ACCOUNT_FAULT_GUARD_WINDOW` attempts (this one included) were
 * account faults, this one counts toward the breaker as any relay failure does.
 *
 * The one owner of the rule. `accountFaultCounted` is pure; `AccountFaultMemory` holds an isolate's last attempts per
 * route key, bounded. Kept per isolate, not in the route's EndpointRoot: no new durable state, and nothing the shard
 * protocol carries changes. Each isolate sees only its own attempts, so on a route that only fails this way every isolate
 * trips its own guard within `ACCOUNT_FAULT_GUARD_MAX + 1` of its attempts, and one that restarts starts its window empty.
 */

/** How many of a route's latest attempts the guard looks at. */
export const ACCOUNT_FAULT_GUARD_WINDOW = 10;
/** The most account faults among them that the breaker does not count; one more and the attempt counts. */
export const ACCOUNT_FAULT_GUARD_MAX = 5;
/** The routes a memory holds; past it the one written longest ago goes. */
export const ACCOUNT_FAULT_MEMORY_ROUTES = 4096;

/** Whether an account fault counts toward its route's breaker, with `faults` account faults in the window (this one included). */
export function accountFaultCounted(faults: number): boolean {
  return faults > ACCOUNT_FAULT_GUARD_MAX;
}

/** An account fault as the guard judged it: the account faults in the window (this one included), and whether it counts. */
export interface AccountFaultVerdict {
  readonly faults: number;
  readonly counted: boolean;
}

/** A route's `window` once one more attempt, an account fault or not, has ended: the latest `ACCOUNT_FAULT_GUARD_WINDOW`. */
function windowWith(window: readonly boolean[] | undefined, fault: boolean): readonly boolean[] {
  return [...(window ?? []), fault].slice(-ACCOUNT_FAULT_GUARD_WINDOW);
}

/** The guard's verdict of the account fault a window ends with. */
function verdictOf(window: readonly boolean[]): AccountFaultVerdict {
  const faults = window.filter(Boolean).length;
  return { faults, counted: accountFaultCounted(faults) };
}

/**
 * An isolate's latest attempts per route key (the circuit's: endpoint, model, protocol, region, stream mode), each an
 * account fault or not, at most `ACCOUNT_FAULT_GUARD_WINDOW` per route and `ACCOUNT_FAULT_MEMORY_ROUTES` routes, the
 * route written longest ago leaving first. Every ended attempt of a stack route is said once: an account fault through
 * `fault`, which answers the guard's verdict, any other end through `other`. One that tells its route's health nothing
 * (a ModelTrace fingerprint probe's) is never said: `judged` answers the verdict alone.
 */
export class AccountFaultMemory {
  private readonly held = new Map<string, readonly boolean[]>();
  private readonly maxRoutes: number;

  constructor(maxRoutes = ACCOUNT_FAULT_MEMORY_ROUTES) {
    this.maxRoutes = maxRoutes;
  }

  /** An account fault at the route of `key`: its window with it, and whether it counts toward the breaker. */
  fault(key: string): AccountFaultVerdict {
    return verdictOf(this.push(key, true));
  }

  /** What `fault` would answer for an account fault at the route of `key`, with nothing kept of it. */
  judged(key: string): AccountFaultVerdict {
    return verdictOf(windowWith(this.held.get(key), true));
  }

  /**
   * Any other end of an attempt at the route of `key`. A route is held only while its window has an account fault: the
   * attempts before its first one, and a window whose faults all left it, count none, as an empty window does.
   */
  other(key: string): void {
    if (!this.held.has(key)) return;
    if (!this.push(key, false).includes(true)) this.held.delete(key);
  }

  /** The account faults in the window of `key` (tests, reads). */
  faults(key: string): number {
    return (this.held.get(key) ?? []).filter(Boolean).length;
  }

  /** How many routes it holds (tests, bounds). */
  get size(): number {
    return this.held.size;
  }

  private push(key: string, fault: boolean): readonly boolean[] {
    const window = windowWith(this.held.get(key), fault);
    // Written again: it moves to the end of the map's order, the newest.
    this.held.delete(key);
    this.held.set(key, window);
    while (this.held.size > this.maxRoutes) {
      const oldest = this.held.keys().next().value;
      if (oldest === undefined) break;
      this.held.delete(oldest);
    }
    return window;
  }
}
