import { bridgeCall, DEBT_MODE_TARGET, debtModeAnswerOf, debtModeRequestDtoOf, LANE_BRIDGE_BUDGET_MARGIN_MS, LANE_BRIDGE_CALL_MS, type DebtModeAnswer } from "@gray/lane-wire";
import { DEBT_MODE_STALE_MS } from "@gray/snapshot";
import type { GatewayConfig } from "@gray/config/gateway";
import { DebtModeCache, type DebtModeReader, type DebtModeSource, type DebtModeSwitch } from "../../debt-mode.ts";
import { BridgeClient, type BridgeClientOptions } from "./client.ts";

/**
 * Debt mode on a lane VM that admits requests (docs/holds-debt-mode.md 3.4). The lane's switch is lane-bridge's
 * DEBT_MODE and DEBT_MODE_WORKSPACES, never the VM's own settings (decided 2026-12-14: debt mode is turned off by one
 * config deploy, never by an entry release), and the breaker reading is the region replica's; both come in one bridge
 * call (`debt.mode`, lane-wire debt-mode.ts). The reading is kept in the Workers gateway's `DebtModeCache`, the same
 * code, and the switch beside it, both process-scoped (`LaneProcessState`), asked at most once per
 * CONFIG_VERSION_CHECK_MS in the background of a request and never awaited on one.
 *
 * The lane cannot know the switch until the bridge says, so it always asks: with the bridge's switch off that is one
 * signed call per CONFIG_VERSION_CHECK_MS, which the bridge answers without asking any replica. Every failure is a throw,
 * as for every bridge call (client.ts's error table): a bridge of a release before the op (404 `not_found`), a 5xx (its
 * settings missing are `config_invalid`), a timeout, an answer that is not the op's document. A failure drops the switch
 * at once, and a switch whose answer was asked for more than DEBT_MODE_STALE_MS ago counts as off too: the request is then
 * held for its worst case. No header or other word from the bridge is needed for an older bridge: an op it does not have
 * is a failed read.
 */
export class RemoteDebtModeSource extends BridgeClient {
  constructor(options: BridgeClientOptions) {
    super(options);
  }

  async debtMode(): Promise<DebtModeAnswer> {
    return debtModeAnswerOf(await this.call("debt.mode", bridgeCall("debt.mode", DEBT_MODE_TARGET), debtModeRequestDtoOf()));
  }
}

/** The switch while no fresh answer says otherwise: off. */
export const LANE_DEBT_MODE_OFF: DebtModeSwitch = Object.freeze({ mode: "off", workspaces: "none" });

/** One lane process's debt mode: the reading's cache, and the switch of the newest answer with when it was asked for. */
export class LaneDebtMode {
  readonly cache: DebtModeCache;
  private switchHeld: { readonly value: DebtModeSwitch; readonly askedAtMs: number } | null = null;

  constructor(cache: DebtModeCache = new DebtModeCache()) {
    this.cache = cache;
  }

  /** The switch at `nowMs`: the newest answer's while it was asked for at most DEBT_MODE_STALE_MS ago, else off. */
  switchAt(nowMs: number): DebtModeSwitch {
    const held = this.switchHeld;
    if (held === null || nowMs - held.askedAtMs > DEBT_MODE_STALE_MS) return LANE_DEBT_MODE_OFF;
    return held.value;
  }

  /** The cache's source over `client`: each ask keeps its answer's switch (dropped on a failure) and hands the cache the reading. */
  sourceOver(client: { debtMode(): Promise<DebtModeAnswer> }, askedAtMs: number): DebtModeSource {
    return {
      debtMode: async () => {
        try {
          const answer = await client.debtMode();
          if (this.switchHeld === null || askedAtMs >= this.switchHeld.askedAtMs) this.switchHeld = { value: { mode: answer.mode, workspaces: answer.workspaces }, askedAtMs };
          return answer.view;
        } catch (error) {
          this.switchHeld = null;
          throw error;
        }
      },
    };
  }
}

/**
 * The cache's bound on one refresh: the bridge call's own (LANE_BRIDGE_CALL_MS, which holds the bridge's one replica call
 * of CONFIG_CALL_TIMEOUT_MS with room for the signature and the nonce) and a margin, so the client's own timeout always
 * ends the call first and names it `bridge_timeout`.
 */
export const LANE_DEBT_MODE_REFRESH_MS = LANE_BRIDGE_CALL_MS + LANE_BRIDGE_BUDGET_MARGIN_MS;

/**
 * The reader of one lane request over the process's `LaneDebtMode`: it states the switch (`switchAt`), so admission takes
 * the bridge's and not this VM's (admission.ts `debtTermsFor`). The refresh is never awaited on a request, so its bound
 * only spaces the next attempt.
 */
export function laneDebtModeReader(bridge: BridgeClientOptions, cfg: Pick<GatewayConfig, "configVersionCheckMs">, state: LaneDebtMode): DebtModeReader {
  const client = new RemoteDebtModeSource({ ...bridge, timeoutMs: LANE_BRIDGE_CALL_MS });
  return {
    read: (nowMs, background) => state.cache.read(() => state.sourceOver(client, nowMs), nowMs, cfg.configVersionCheckMs, LANE_DEBT_MODE_REFRESH_MS, background),
    switchAt: (nowMs) => state.switchAt(nowMs),
  };
}
