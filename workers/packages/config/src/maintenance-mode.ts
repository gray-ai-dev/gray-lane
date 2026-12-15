import { emitStructuredLog } from "./wide-log.ts";

// A leaf of the package (package.json `exports` "./maintenance"): the confidential lane's bundle reads it, and a leaf
// keeps the package root's settings tables out of that bundle and its public-source export (gateway
// test/lane/bundle-inputs.test.ts). Import nothing here but other leaves.

/**
 * The maintenance switch of the gateway and console Workers (docs/cloudflare-native/cutover.md 2.1): the optional secret
 * GRAY_MAINTENANCE. It is a secret rather than a var so that an operator flips it with `scripts/cf-prod.sh secret-put`,
 * which takes effect on a new version at once and needs no PR; production's layout keeps it when its file is absent
 * (layout.ts `grayKept`), so a deploy in the middle of a freeze does not turn it off.
 *
 * - absent or `off`: normal service;
 * - `on`: maintenance;
 * - anything else: maintenance too. A typo must not reopen the service in the middle of a freeze (fail closed), and the
 *   Worker says so once per isolate (`MaintenanceSwitch`).
 */
export type MaintenanceState = "off" | "on" | "malformed";

export function maintenanceState(value: string | undefined): MaintenanceState {
  if (value === undefined) return "off";
  // wrangler trims a secret's trailing whitespace, but a value set another way may keep its newline: `off\n` is off,
  // never a malformed value that would close the service.
  const v = value.trim();
  if (v === "off") return "off";
  if (v === "on") return "on";
  return "malformed";
}

/** The structured line a malformed value gets: its length only, never the value (it is a secret). */
export interface MaintenanceMalformedLog {
  readonly level: "error";
  readonly event: "maintenance_switch_malformed";
  readonly worker: string;
  readonly length: number;
}

/**
 * One Worker's reading of GRAY_MAINTENANCE: whether its requests get the maintenance answer. Hold one per isolate (a
 * module-level instance); a malformed value is logged by the first request that reads it in the isolate, not by every
 * request, which would flood the logs for the whole window.
 */
export class MaintenanceSwitch {
  private logged = false;
  private readonly worker: string;
  private readonly log: (record: MaintenanceMalformedLog) => void;

  constructor(worker: string, log: (record: MaintenanceMalformedLog) => void = (record) => emitStructuredLog(record, { stream: "error" })) {
    this.worker = worker;
    this.log = log;
  }

  /** Whether maintenance is on for `value` (`env.GRAY_MAINTENANCE`). */
  on(value: string | undefined): boolean {
    const state = maintenanceState(value);
    if (state === "malformed" && !this.logged) {
      this.logged = true;
      this.log({ level: "error", event: "maintenance_switch_malformed", worker: this.worker, length: value?.length ?? 0 });
    }
    return state !== "off";
  }
}

/** The seconds both Workers' maintenance answers name in `retry-after`: a cutover's freeze lasts 10 to 15 minutes. */
export const MAINTENANCE_RETRY_AFTER_SECONDS = 120;

/**
 * The message of the lane bridge's maintenance refusal: an account shard's `unavailable` refusal that the bridge
 * answers for `account.admit` and `account.count` while GRAY_MAINTENANCE is on, without asking the shard. The entry
 * (its gateway code, @gray/account `admitWithRetry`, gateway sizing.ts and key-rate.ts) reads exactly this message as
 * maintenance: 503 `service_maintenance` with `retry-after`, and no other shard asked, since every shard answers the
 * same while the switch is on. Any other `unavailable` keeps its own handling. An entry of a release before this reads
 * it as any `unavailable` (503 `service_unavailable`), so the bridge's answer is safe on either entry.
 */
export const MAINTENANCE_REFUSAL_MESSAGE = "service_maintenance";

/** Whether a shard answer is the lane bridge's maintenance refusal: `unavailable` with exactly that message. */
export function isMaintenanceRefusal(result: { readonly ok: boolean; readonly code?: string; readonly message?: string }): boolean {
  return result.ok === false && result.code === "unavailable" && result.message === MAINTENANCE_REFUSAL_MESSAGE;
}
