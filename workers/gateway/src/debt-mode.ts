/**
 * Debt mode's breaker reading as this isolate holds it (docs/holds-debt-mode.md 3.4, on the Workers gateway since 2026-12-13): read from the region's
 * ConfigReplicaDO (`debtMode`, gray-jobs config-replica.ts) beside the snapshot, refreshed in the background every
 * CONFIG_VERSION_CHECK_MS, and never awaited on a request. A request takes whatever the isolate holds; `debtBreakerRead`
 * (@gray/snapshot) then judges it, so a reading that is absent, failed or older than DEBT_MODE_STALE_MS holds the
 * request for its worst case, which is what every request is held for today.
 *
 * Read only while DEBT_MODE is auto (`gatewayDeps`): with the switch off no replica is asked anything.
 */
import type { DebtModeView } from "@gray/snapshot";
import { WithinTimeout, parseDebtModeView, replicaNames, within } from "@gray/snapshot";
import type { DebtMode, GatewayConfig, LocationHint } from "@gray/config";
import { emitStructuredLog } from "@gray/config/wide-log";
import type { GatewayEnv } from "./env.ts";

/** Debt mode's switch as a reader's source states it: DEBT_MODE's value and DEBT_MODE_WORKSPACES' list. */
export interface DebtModeSwitch {
  readonly mode: DebtMode;
  readonly workspaces: string;
}

/** What a request asks: the isolate's reading now, a refresh started in `background` when one is due. */
export interface DebtModeReader {
  read(nowMs: number, background: (work: Promise<unknown>) => void): DebtModeView | null;
  /**
   * The switch as the reader's source last stated it, judged at `nowMs`: the confidential lane's reader has one
   * (lane-bridge's DEBT_MODE and DEBT_MODE_WORKSPACES, lane/remote/debt-mode.ts). Absent on the Workers gateway's, whose
   * switch is its own settings (admission.ts `debtTermsFor`).
   */
  readonly switchAt?: (nowMs: number) => DebtModeSwitch;
}

/** The replica's call (its RPC surface's `debtMode`, @gray/config rpc.ts). */
export interface DebtModeSource {
  debtMode(): Promise<unknown>;
}

/** One isolate's reading: the newest it was given, when it last asked, and whether a refresh is on its way. */
export class DebtModeCache {
  private view: DebtModeView | null = null;
  private askedAt: number | null = null;
  private asking = false;

  private readonly log: (event: Record<string, unknown>) => void;

  constructor(log: (event: Record<string, unknown>) => void = (e) => emitStructuredLog(e, { stream: "warn" })) {
    this.log = log;
  }

  /** The reading held now; asks `source` again in the background once `checkMs` passed since the last ask and none is on its way. */
  read(source: () => DebtModeSource, nowMs: number, checkMs: number, timeoutMs: number, background: (work: Promise<unknown>) => void): DebtModeView | null {
    if (!this.asking && (this.askedAt === null || nowMs - this.askedAt >= checkMs)) {
      this.asking = true;
      this.askedAt = nowMs;
      background(this.refresh(source, timeoutMs));
    }
    return this.view;
  }

  private async refresh(source: () => DebtModeSource, timeoutMs: number): Promise<void> {
    try {
      const raw = await within(source().debtMode(), timeoutMs, "debtMode");
      // A replica that has no reading yet answers null: the isolate keeps what it has, which ages to stale.
      if (raw === null || raw === undefined) return;
      const view = parseDebtModeView(raw);
      if (this.view === null || view.readAtMs >= this.view.readAtMs) this.view = view;
    } catch (err) {
      this.log({ level: "warn", event: "debt_mode_read_failed", error: err instanceof WithinTimeout ? "timeout" : err instanceof Error ? err.name : "unknown" });
    } finally {
      this.asking = false;
    }
  }
}

/** The isolate's one cache. */
const isolateCache = new DebtModeCache();

/** The reader of `region`'s own replica (the isolate's draw, @gray/snapshot `replicaNames`). */
export function debtModeReader(
  env: Pick<GatewayEnv, "CONFIG_REPLICA">,
  region: LocationHint,
  cfg: Pick<GatewayConfig, "configReplicasPerRegion" | "configVersionCheckMs" | "configCallTimeoutMs">,
  cache: DebtModeCache = isolateCache,
): DebtModeReader {
  const name = replicaNames(region, cfg.configReplicasPerRegion)[0]!;
  const source = () => env.CONFIG_REPLICA.get(env.CONFIG_REPLICA.idFromName(name), { locationHint: region }) as unknown as DebtModeSource;
  return { read: (nowMs, background) => cache.read(source, nowMs, cfg.configVersionCheckMs, cfg.configCallTimeoutMs, background) };
}
