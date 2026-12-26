import {
  bridgeCall,
  integersOfJson,
  numbersOfJson,
  stackConfigAnswerOf,
  stackReportDtoOf,
  stackRulesAnswerOf,
  stackDebugSharesRequestDtoOf,
  stackInstanceRequestDtoOf,
  stackTarget,
  STACK_CAPABILITY_ACCEPTED_CLIENTS,
  STACK_VAULT_DESIGNATION_SEQ_HEADER,
  STACK_VAULT_SHARE_FLOOR_HEADER,
  stackVaultCopyOf,
  stackVaultGetRequestDtoOf,
  stackVaultPutRequestDtoOf,
  stackVaultPutResultOf,
  stackVaultShareAnswerOf,
  stackVaultShareNonceRequestDtoOf,
  stackVaultShareRequestDtoOf,
  type PendingProxyCheck,
  type StackDebugShare,
  type StackInstanceRole,
  type ProxyCheckResult,
  type StackConfigAnswer,
  type StackReport,
  type StackRulesAnswer,
  type StackTestResult,
  type StackTestsAnswer,
  type StackTestsRequestDto,
  type StackVaultCopy,
  type StackVaultPair,
  type StackVaultPutResult,
  type StackVaultShareAnswer,
} from "@gray/lane-wire";
import { BridgeCallError, BridgeClient, type BridgeClientOptions } from "./client.ts";

/** How long this process asks for `stack.config` without `capabilities` after an older bridge refused the member. */
const PLAIN_CONFIG_MS = 3_600_000;

/**
 * `stack.config` over the bridge (S28a, package E): the console's metadata of one relay stack. One
 * signed POST at the target `stack/<relay_id>`, `{relay_id, have}`; the answer's `config` is null
 * when `have` is the current version (`have: 0` always gets it, with the windows' used counters as of
 * now). A relay the console does not have is the bridge's 404 `unknown_relay`, which `call` throws as
 * a `BridgeCallError` with that status, like every other failure. `stack.proxy_checks` is the same
 * relay's proxy checks, bound to it the same way (LANE_BRIDGE_STACK_RELAYS), and so are account health's
 * three (S41, S42, S44): `stack.rules`, `stack.report` and `stack.tests`, and Gray's copy of the VM's sealed records,
 * `stack.vault.get` and `stack.vault.put`.
 */
export class StackConfigClient extends BridgeClient {
  /** Until when `stack.config` is asked without `capabilities`, after a bridge from before the member refused it. */
  #plainConfigUntil = 0;

  constructor(options: BridgeClientOptions) {
    super(options);
  }

  async config(relayId: string, have: number): Promise<StackConfigAnswer & { readonly plain?: true }> {
    const call = bridgeCall("stack.config", stackTarget(relayId));
    const request = { relay_id: relayId, have: BigInt(have) };
    const ask = async (body: typeof request & { capabilities?: string[] }) => stackConfigAnswerOf(await this.call("stack.config", call, body, { readUnrecognizedKeysOn400: true }));
    // `plain`: the question named no capability, so the answer can lack the accounts' client limits.
    const askPlain = async () => ({ ...(await ask(request)), plain: true as const });
    if (this.#plainConfigUntil > Date.now()) return askPlain();
    try {
      return await ask({ ...request, capabilities: [STACK_CAPABILITY_ACCEPTED_CLIENTS] });
    } catch (error) {
      // A bridge from before the member refuses the request whole: asked again without it, and so for an hour, since a VM
      // without its configuration serves nobody. The console then sends no client limits.
      if (!(error instanceof BridgeCallError) || error.status !== 400 || error.unrecognizedKeys?.join() !== "capabilities") throw error;
      this.#plainConfigUntil = Date.now() + PLAIN_CONFIG_MS;
      return askPlain();
    }
  }

  /**
   * `stack.proxy_checks` (design §8.1, E1b): the results of the checks this VM ran (at most
   * `PROXY_CHECK_RESULTS_MAX`), and the checks still pending for the relay. A pending check whose
   * `credential_version` is not a safe integer is left out: no sealed version could reach it.
   */
  async proxyChecks(relayId: string, results: readonly ProxyCheckResult[]): Promise<readonly PendingProxyCheck[]> {
    const call = bridgeCall("stack.proxy_checks", stackTarget(relayId));
    const answer = await this.call("stack.proxy_checks", call, {
      relay_id: relayId,
      results: results.map((result) => ({
        check_id: result.check_id,
        outcome: result.outcome,
        code: result.code,
        latency_ms: result.latency_ms === null ? null : BigInt(result.latency_ms),
        checked_ms: BigInt(result.checked_ms),
      })),
    });
    return answer.pending
      .filter((check) => check.credential_version <= BigInt(Number.MAX_SAFE_INTEGER))
      .map((check) => ({ check_id: check.check_id, proxy_id: check.proxy_id, vendor: check.vendor, credential_version: Number(check.credential_version) }));
  }

  /**
   * `stack.rules` (S41): the relay's cooling rules unless `have` is their digest (`""`: none held), and,
   * when `restore`, the cooling entries of the VM's last report the console keeps (after an egress restart).
   */
  async rules(relayId: string, have: string, restore: boolean): Promise<StackRulesAnswer> {
    const call = bridgeCall("stack.rules", stackTarget(relayId));
    return stackRulesAnswerOf(await this.call("stack.rules", call, { relay_id: relayId, have, restore }));
  }

  /** `stack.report` (S42): whether the console recorded it (false for a `seq` not newer than its latest of the boot). */
  async report(report: StackReport): Promise<boolean> {
    const call = bridgeCall("stack.report", stackTarget(report.relay_id));
    return (await this.call("stack.report", call, stackReportDtoOf(report), { readUnrecognizedKeysOn400: true, readStackReportDowngradesOn400: true })).recorded;
  }

  /** `stack.tests` (S44): the results this VM ran (at most STACK_TESTS_MAX), and the tests still pending with the relay's profiles. */
  async tests(relayId: string, results: readonly StackTestResult[]): Promise<StackTestsAnswer> {
    const call = bridgeCall("stack.tests", stackTarget(relayId));
    const answer = await this.call("stack.tests", call, { relay_id: relayId, results: integersOfJson(results, "results") as StackTestsRequestDto["results"] });
    return numbersOfJson(answer, "") as StackTestsAnswer;
  }

  /** `stack.debug_shares` (docs/design/relay-debug-sharing.md §7): the shares this VM made or delivered, metadata only. */
  async debugShares(relayId: string, shares: readonly StackDebugShare[]): Promise<number> {
    const call = bridgeCall("stack.debug_shares", stackTarget(relayId));
    return Number((await this.call("stack.debug_shares", call, stackDebugSharesRequestDtoOf(relayId, shares))).accepted);
  }

  /**
   * `stack.vault.get` (docs/design/relay-no-always-on-host.md §3.1, 13.4, P7-4): Gray's ciphertext pair of this app's
   * records (boot box, vault, previous image's vault), version 0 and no pair when Gray holds none. The caller opens them
   * (`@gray/relay-connector/vault` `newestRecord`) beside its disk's; Gray cannot.
   */
  async vaultGet(relayId: string, appId: string): Promise<StackVaultCopy> {
    const call = bridgeCall("stack.vault.get", stackTarget(relayId));
    return stackVaultCopyOf(await this.call("stack.vault.get", call, stackVaultGetRequestDtoOf(relayId, appId)));
  }

  /**
   * `stack.vault.put`: upload the pair the disk holds (`serializeRecord` texts, each at most STACK_VAULT_RECORD_MAX_CHARS),
   * built on Gray's pair version `baseVersion` (0 when Gray held none); stored as `baseVersion + 1`. `stored: false` is a
   * lost compare-and-swap, with Gray's current version: read it and decide again (13.4, "Two instances, one vault"). A
   * pair Gray will not keep (another app, a record that does not fit its slot, one below Gray's in its slot) is the
   * bridge's 422 `vault_record_refused`, thrown as a `BridgeCallError`.
   */
  async vaultPut(relayId: string, appId: string, baseVersion: number, pair: StackVaultPair, final = false, designationSeq?: number): Promise<StackVaultPutResult> {
    const call = bridgeCall("stack.vault.put", stackTarget(relayId));
    const headers = designationSeq === undefined ? undefined : { [STACK_VAULT_DESIGNATION_SEQ_HEADER]: String(designationSeq) };
    return stackVaultPutResultOf(await this.call("stack.vault.put", call, stackVaultPutRequestDtoOf(relayId, appId, baseVersion, pair, final), headers === undefined ? {} : { headers }));
  }

  /**
   * `stack.instance` (docs/design/relay-no-always-on-host.md 13.4, P7): whether this VM (its bridge key) is the relay's
   * serving instance or a draining one during a rollout. A bridge or console from before the op is a `BridgeCallError`,
   * which the caller reads as an unknown role.
   */
  async instance(relayId: string): Promise<{ readonly role: StackInstanceRole; readonly retiring: string | null }> {
    const call = bridgeCall("stack.instance", stackTarget(relayId));
    const answer = await this.call("stack.instance", call, stackInstanceRequestDtoOf(relayId));
    return { role: answer.role, retiring: answer.retiring ?? null };
  }

  /**
   * `stack.vault.share_nonce` (docs/design/relay-no-always-on-host.md §3.1, H5): Gray's nonce for a share of `appId`'s
   * record keys, accepted for STACK_VAULT_SHARE_NONCE_TTL_MS. The quote for `vaultShare` binds it
   * (`@gray/relay-connector/vault-share` `vaultShareRequest`).
   */
  async vaultShareNonce(relayId: string, appId: string): Promise<string> {
    const call = bridgeCall("stack.vault.share_nonce", stackTarget(relayId));
    return (await this.call("stack.vault.share_nonce", call, stackVaultShareNonceRequestDtoOf(relayId, appId))).nonce;
  }

  /**
   * `stack.vault.share` (H5): Gray's share, sealed to `ephemeralPublicKey` (`openVaultShare` opens it). `quote` is the
   * guest agent's quote of `vaultShareRequest(appId, nonce).reportData` as hex and `eventLog` its event log as it
   * answered it. A quote Gray will not answer (it does not verify, is not this request's, its TCB is not up to date, its
   * compose hash is not effective on the relay's contract, the nonce is too old) is the bridge's 403
   * `vault_share_refused`, thrown as a `BridgeCallError`: ask for a new nonce and quote. A 5xx is a retry.
   */
  async vaultShare(relayId: string, appId: string, quote: string, eventLog: string, ephemeralPublicKey: string, nonce: string): Promise<string> {
    const call = bridgeCall("stack.vault.share", stackTarget(relayId));
    return (await this.call("stack.vault.share", call, stackVaultShareRequestDtoOf(relayId, appId, quote, eventLog, ephemeralPublicKey, nonce))).sealed;
  }

  /**
   * TEE-01: `stack.vault.share` opting into Gray's HPKE-authenticated anti-rollback floor via
   * `STACK_VAULT_SHARE_FLOOR_HEADER`. Pre-upgrade bridges ignore the header and return `floor: null`.
   */
  async vaultShareWithFloor(relayId: string, appId: string, quote: string, eventLog: string, ephemeralPublicKey: string, nonce: string): Promise<StackVaultShareAnswer> {
    const call = bridgeCall("stack.vault.share", stackTarget(relayId));
    const dto = await this.call("stack.vault.share", call, stackVaultShareRequestDtoOf(relayId, appId, quote, eventLog, ephemeralPublicKey, nonce), {
      headers: { [STACK_VAULT_SHARE_FLOOR_HEADER]: "1" },
    });
    return stackVaultShareAnswerOf(dto);
  }
}
