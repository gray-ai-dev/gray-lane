import { emitStructuredLog } from "@gray/config/wide-log";
import { bridgeCall, LANE_ALERTS_TARGET, laneAlertDtoOf, type LaneAlertDto } from "@gray/lane-wire";
import { laneSafeLog } from "../hooks.ts";
import { BridgeCallError, BridgeClient, type BridgeClientOptions } from "./client.ts";

/**
 * The lane VM's way to the alert router. The router reads the Workers' logs, and a VM's log is its container's, so an
 * `alert` line of the entry or of a relay stack VM told nobody. The VM still writes it, and sends it to the bridge
 * (`lane.alert`, lane-wire lane-alert.ts), which says it again as its own.
 *
 * Best effort, behind the request: what caused the alert is often the bridge or an account shard not answering, so a call
 * that got no answer or a 5xx is made again after each of ALERT_RETRY_MS. A 4xx is final: the bridge is of a release before
 * the op, or the key is past its allowance. A line given up is said in the VM's log
 * (`lane_alert_unsent`: `stage` is the alert's event, `attempt` the tries made). A line whose answer was lost may be
 * written twice, which the router counts on one key.
 */
export type LaneAlerts = (line: Readonly<Record<string, unknown>>) => void;

/** The waits before the second and the third try. */
export const ALERT_RETRY_MS: readonly number[] = [2_000, 10_000];

class LaneAlertClient extends BridgeClient {
  constructor(options: BridgeClientOptions) {
    super(options);
  }

  async say(alert: LaneAlertDto): Promise<void> {
    await this.call("lane.alert", bridgeCall("lane.alert", LANE_ALERTS_TARGET), alert);
  }
}

const platformSleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/** `LaneDeps.alerts` over the bridge: takes any log line and sends those the op carries. Never throws. */
export function laneAlerts(options: BridgeClientOptions, waitUntil: (work: Promise<unknown>) => void, sleep: (ms: number) => Promise<void> = platformSleep): LaneAlerts {
  return (line) => {
    const unsent = (tries: number, code: string, status: number | null = null): void =>
      emitStructuredLog(laneSafeLog({ level: "warn", event: "lane_alert_unsent", stage: String(line.event), attempt: tries, code, status }), { stream: "warn" });
    let alert: LaneAlertDto | null;
    try {
      alert = laneAlertDtoOf(line);
    } catch {
      return unsent(0, "malformed");
    }
    if (alert === null) return;
    const send = async (said: LaneAlertDto): Promise<void> => {
      const client = new LaneAlertClient(options);
      for (let tries = 1; ; tries += 1) {
        try {
          return await client.say(said);
        } catch (error) {
          const status = error instanceof BridgeCallError ? error.status : null;
          const wait = ALERT_RETRY_MS[tries - 1];
          if (wait === undefined || (status !== null && status < 500)) return unsent(tries, error instanceof BridgeCallError ? error.code : "error", status);
          await sleep(wait);
        }
      }
    };
    waitUntil(send(alert));
  };
}
