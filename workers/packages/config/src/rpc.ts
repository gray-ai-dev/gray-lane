/**
 * Every RPC surface a Worker's code may reach on another version of itself or of another Worker
 * (docs/request-path-availability.md M6, invariant I6): each Durable Object class and service entrypoint another
 * Worker binds, and each object of the gateway, whose isolates and objects run two versions side by side during a
 * gradual deploy. During a deploy a caller of one version calls an object or an entrypoint of the other ("version
 * skew": developers.cloudflare.com/workers/versions-and-deployments/gradual-deployments/#version-skew; an object
 * rolls minutes after its Worker's deploy, docs/request-path-availability.md P4), so every call must work across one
 * release both ways:
 *
 * - The list is the surface's calls. Its class implements every one and has no other public method but its `hooks`
 *   (`Exposes`, asserted in the callee Worker's `src/rpc.ts`); every interface a caller types its stub with names only
 *   listed calls (`CallsOnly`, in the caller Worker's `src/rpc.ts`). A method added to a class, or a call added to a
 *   caller, is a compile error until it is listed here.
 * - A release removes or renames no listed call: an older caller may still make it. `RETIRED_CALLS` names a call
 *   taken off a list once no release that runs calls it.
 * - A call listed now and not in the previous release's lists (`rpc-surfaces.previous.json`) is new: an older callee
 *   lacks it ("The RPC receiver does not implement the method", workerd's TypeError), and its callers answer that
 *   as the call's own failure (C7, request-path-availability.md 1.1), never a 500. `ADDED_CALLS` names, for each such
 *   call, the test that pins that answer (a `missing()` fault of @gray/faults); test/rpc.test.ts holds the lists to
 *   both rules, and the production deploy compares the previous release's lists with what runs
 *   (docs/cloudflare-native/cutover.md section 9).
 * - Fields: a callee ignores an input field it does not know and a caller reads a field an older callee does not
 *   send as absent (the account shard's parsers read named fields only, @gray/account protocol.ts; the gateway reads
 *   ConfigReplicaDO's `confirmedAt` as optional, gateway/src/snapshot.ts `ReplicaAnswer`).
 * - Storage one Worker writes and another reads is no call and has no list here: the snapshot's Workers KV copy
 *   (SNAPSHOT_KV, jobs writes, the gateway reads) is keyed by its format, and a reader takes a value it cannot read,
 *   or none, as absent and asks the replicas (@gray/snapshot stored.ts, I6), whichever of the two runs the newer code.
 *
 * Here, in @gray/config, because it is the one package every Worker already resolves, credit's included (its
 * wrangler `alias`). Data only: nothing else is imported.
 */

/** The Workers (layout ids, workers/production/src/layout.ts) that own or call a surface. */
export type RpcWorker = "alerts" | "credit-api" | "credit-signer" | "jobs" | "gateway" | "console" | "lane-bridge" | "lane-watch" | "identity" | "content" | "feedback-bot";

export interface RpcSurface {
  /** The Worker whose code the surface is. */
  readonly callee: RpcWorker;
  /** The Durable Object class, or the service entrypoint, a binding names. */
  readonly target: string;
  readonly kind: "object" | "entrypoint";
  /** The Workers that call it (the callee itself when its own objects or isolates do). */
  readonly callers: readonly RpcWorker[];
  /** Every method a caller may call. */
  readonly calls: readonly string[];
  /** Public methods only the tests call (never another version). */
  readonly hooks?: readonly string[];
}

export const RPC_SURFACES = {
  accountShard: {
    callee: "credit-api",
    target: "AccountShardDO",
    kind: "object",
    callers: ["jobs", "credit-api", "console"],
    calls: ["admit", "count", "raise", "settle", "release", "push", "recall", "spendNow", "limitsUse", "claim", "arbitrate", "drain", "refill", "audit", "storedItems", "books", "repairQuarantine", "markWrittenOff", "releaseInDoubt"],
  },
  accountRoot: {
    callee: "credit-api",
    target: "AccountDO",
    kind: "object",
    callers: ["jobs", "console", "credit-signer", "credit-api"],
    calls: ["handle", "applyChainEvents", "exchange", "sealNow", "entries", "topUp", "recordChargebackDebit", "heldChargebackDebits", "writeOffQuarantinedShard", "heldTopUps", "putKey", "revokeKey", "keyRevoked", "balance", "liveBalance", "limitsUse", "audit", "opsView", "backfillPromoReceived", "reserveCommitment", "releaseCommitment", "settleCommitment", "commitmentCharged"],
    // The tests' seams: the relayer stub of a lane, the clock and the storage commit (instance fields, which RPC does
    // not reach).
    hooks: ["relayer", "clock", "syncStorage"],
  },
  // Capability-scoped runtime entrypoint for internet-facing gateway and lane-bridge callers (LED-34).
  accountRuntime: {
    callee: "credit-api",
    target: "AccountRuntimeEntrypoint",
    kind: "entrypoint",
    callers: ["gateway", "lane-bridge"],
    calls: ["admit", "count", "raise", "settle", "release", "keyRevoked", "reserveDarkPoolBudget", "settleDarkPoolBudget", "releaseDarkPoolBudget"],
  },
  // Authoritative per-pool daily loss-budget Durable Object.
  // Internet-facing callers never bind this DO directly (LED-34); they reach reserve/settle/release via AccountRuntimeEntrypoint.
  darkPoolBudget: {
    callee: "credit-api",
    target: "DarkPoolBudgetDO",
    kind: "object",
    callers: ["credit-api", "jobs", "console"],
    calls: ["reserve", "settle", "release", "syncDay", "halt", "clearHalt", "reconcileExpired", "state"],
    hooks: ["clock"],
  },
  // The signer's objects keep the tests' seams as instance fields (credit/src/signer/base.ts), which RPC does not reach.
  signerRelayer: { callee: "credit-signer", target: "RelayerDO", kind: "object", callers: ["credit-api", "credit-signer"], calls: ["enqueue", "inspect", "handleLane", "laneStatus"], hooks: ["clock", "rpcFetch"] },
  signerMinter: { callee: "credit-signer", target: "MinterDO", kind: "object", callers: ["credit-api", "jobs"], calls: ["handle", "handleLane", "laneStatus"], hooks: ["clock", "rpcFetch"] },
  signerPayer: { callee: "credit-signer", target: "PayerDO", kind: "object", callers: ["credit-api", "jobs"], calls: ["handle", "inspect", "handleLane", "laneStatus"], hooks: ["clock", "rpcFetch"] },
  signerFunder: { callee: "credit-signer", target: "FunderDO", kind: "object", callers: ["credit-api", "jobs"], calls: ["handle", "storeId", "spentOn", "handleLane", "laneStatus"], hooks: ["clock", "rpcFetch"] },
  // `laneStatus` is a hook here: no Worker calls it (the lanes route goes through `handleLane`), only the tests.
  signerRegistrar: { callee: "credit-signer", target: "RegistrarDO", kind: "object", callers: ["credit-api", "jobs"], calls: ["handle", "handleLane"], hooks: ["clock", "rpcFetch", "laneStatus"] },
  config: {
    callee: "jobs",
    target: "ConfigDO",
    kind: "object",
    callers: ["console", "jobs"],
    calls: ["current", "putDebtMode", "debtMode", "catalog", "catalogV2", "ensure", "rebuild", "status", "emergencyRevoke", "tellAgain", "syncReferenceCatalog", "routeFailureSignal", "ledgerScopes"],
  },
  // Read-only ConfigDO entrypoint for lane-bridge (GW-33).
  configReader: {
    callee: "jobs",
    target: "ConfigReaderEntrypoint",
    kind: "entrypoint",
    callers: ["lane-bridge"],
    calls: ["current"],
  },
  // Narrow runtime ConfigDO entrypoint for gateway (GW-33, LED-39).
  gatewayConfig: {
    callee: "jobs",
    target: "GatewayConfigEntrypoint",
    kind: "entrypoint",
    callers: ["gateway"],
    calls: ["current", "tellAgain", "routeFailureSignal"],
  },
  configReplica: { callee: "jobs", target: "ConfigReplicaDO", kind: "object", callers: ["gateway", "lane-bridge", "jobs"], calls: ["current", "version", "snapshot", "gatewaySnapshot", "debtMode"] },
  round: {
    callee: "jobs",
    target: "RoundDO",
    kind: "object",
    callers: ["console", "jobs"],
    calls: ["ensure", "wake", "status", "putStatistics", "debtMode", "view", "providerBalance", "grantsAvailable", "registrarAvailable", "fundStatus", "cancelGrantFunding", "handGrantToMinter", "retryGrantMint", "runDue", "mintCaps", "verifyCardMintRevertFinalized", "verifyMintAbsentFinalized", "reopenRejectedDepositMint", "cancelPausedCardMint", "roundPreflight", "resumeHaltedRound", "clearLedgerChainHalt", "confirmIncompletePayoutChunk", "rotatePendingProviderSalt", "backfillPromoReceived", "burst", "ledgerScope", "walletBalances"],
  },
  contentUpkeep: {
    callee: "jobs",
    target: "ContentUpkeepDO",
    kind: "object",
    callers: ["console", "jobs"],
    calls: ["ensure", "orphanSweepStatus", "resumeOrphanSweep"],
    hooks: ["run", "state"],
  },
  claimer: {
    callee: "jobs",
    target: "ClaimerDO",
    kind: "object",
    callers: ["jobs", "console"],
    calls: ["ensure", "triggerClaim", "status", "claimableOf"],
  },
  endpointRoot: {
    callee: "gateway",
    target: "EndpointRootDO",
    kind: "object",
    // The lane bridge files a lane attempt's rest (`rest`, endpoint.file_rest, r16): a call every root has long had.
    callers: ["jobs", "console", "gateway", "lane-bridge"],
    calls: ["configure", "withdraw", "reinstate", "report", "flushRanking", "rankingExport", "claimProbe", "probeResult", "rest", "answered", "endRests", "probeAnswered", "probeSent", "health", "rankingState", "view", "state"],
  },
  endpointShard: {
    callee: "gateway",
    target: "EndpointShardDO",
    kind: "object",
    callers: ["lane-bridge", "gateway"],
    calls: ["acquire", "release", "reserveRetry", "releaseRetry", "note", "probeAnswered", "probeSent", "apply", "state", "warm", "acquireExempt", "releaseExempt"],
  },
  endpointRanking: { callee: "gateway", target: "EndpointRankingDO", kind: "object", callers: ["jobs", "gateway"], calls: ["push", "since"] },
  continuation: { callee: "gateway", target: "ContinuationDO", kind: "object", callers: ["gateway"], calls: ["lookup", "bind", "stats"] },
  toolCallIds: { callee: "gateway", target: "ToolCallIdDO", kind: "object", callers: ["gateway"], calls: ["find", "issue", "lookup", "write", "import", "deleteBefore", "close", "stats"] },
  toolCallIdDeletions: { callee: "gateway", target: "ToolCallIdDeletionDO", kind: "object", callers: ["console", "gateway"], calls: ["request", "status"] },
  setupCatalog: { callee: "gateway", target: "SetupCatalog", kind: "entrypoint", callers: ["console"], calls: ["setupCatalog", "routingViews", "routeEstimates"] },
  publicSetup: { callee: "console", target: "PublicSetup", kind: "entrypoint", callers: ["gateway"], calls: ["fetch", "keyStatus"] },
  consoleBackground: { callee: "console", target: "ConsoleBackground", kind: "entrypoint", callers: ["jobs"], calls: ["refreshReconciliationCases", "requestReverify"] },
  laneStackConfig: { callee: "console", target: "LaneStackConfig", kind: "entrypoint", callers: ["lane-bridge"], calls: ["bridgeKeys", "stackConfig", "proxyChecks", "stackRules", "stackReport", "stackTests", "debugShares", "vaultGet", "vaultPut", "vaultShareNonce", "vaultShare", "stackInstance", "entryRole"] },
  laneStackSignals: { callee: "console", target: "LaneStackSignals", kind: "entrypoint", callers: ["lane-watch"], calls: ["releaseList", "runningRelays", "peerConnectivity", "signEntryRefusalsRead"] },
  // `endpoint.credential` (docs/design/lane-provider-routes.md section 3.2): a provider endpoint's key sealed to a lane
  // entry's one-time key, an entrypoint of its own so the binding that reads relay stacks' configuration reaches no key.
  laneEndpointCredentials: { callee: "console", target: "LaneEndpointCredentials", kind: "entrypoint", callers: ["lane-bridge"], calls: ["endpointCredential"] },
  identity: { callee: "identity", target: "IdentityService", kind: "entrypoint", callers: ["console"], calls: ["challenge", "verify"] },
  content: { callee: "content", target: "ContentService", kind: "entrypoint", callers: ["console"], calls: ["open", "ensureWorkspace"] },
  alertsOps: { callee: "alerts", target: "AlertsOps", kind: "entrypoint", callers: ["console"], calls: ["snapshot", "ack", "mute"] },
  // The /ops customer feedback page. The bot does not import `@gray/config`'s `RPC_SURFACES` (its package has no
  // workspace dependencies; it uses path imports for `wide-log.ts` and type-only shared contract state unions), so
  // only the caller holds itself to this list (console src/rpc-surfaces.ts). The console no longer calls `fixNotify`: it
  // stays listed for a console of the page's first release that still runs, which the bot answers as switched off.
  feedbackOps: {
    callee: "feedback-bot",
    target: "FeedbackOps",
    kind: "entrypoint",
    callers: ["console"],
    calls: ["list", "detail", "photo", "preview", "reply", "progress", "file", "close", "reopen", "link", "unlink", "undoLink", "fixConfirm", "fixReject", "fixNotify", "fixUndo", "fixLookup", "fixSearch", "setStatus", "assign", "markAnswered", "dismissSolved", "draft", "suggestNext"],
  },
} as const satisfies Readonly<Record<string, RpcSurface>>;

export type RpcSurfaceId = keyof typeof RPC_SURFACES;

const FEEDBACK_OPS_SKEW =
  "console/test/workerd/ops-feedback.test.ts > a feedback bot of a release before a call: the page reads nothing and no action was taken, never a 5xx";

/**
 * Each call added since the previous release's lists, as `<surface>.<call>`: the test (`<file> > <test name>`, the file
 * from workers/) that shows its callers' answer when an older callee lacks it. test/rpc.test.ts finds the test.
 */
export const ADDED_CALLS: Readonly<Record<string, string>> = {
  // A larger bound for an open hold (docs/holds-raise.md): a credit-api of a release before it raises nothing, and the
  // request goes to no route its hold does not cover.
  "accountShard.raise": "packages/account/test/raise-client.test.ts > a shard of a release before raise answers no such method: the raise is unanswered, and nothing is known of the hold",
  "accountRuntime.raise": "packages/account/test/raise-client.test.ts > a shard of a release before raise answers no such method: the raise is unanswered, and nothing is known of the hold",
  // A workspace's use of its limits (gray-console GET /api/v1/workspace/limits): the root leaves a shard of a release
  // before the call out and says so, and the console answers the limits without the use for a root of one.
  "accountShard.limitsUse": "packages/account/test/workerd/workspace-limits.test.ts > reads what the workspace uses of its limits from the shards that serve it, the highest of each, and says when one did not answer",
  "accountRoot.limitsUse": "console/test/workerd/workspace-limits.test.ts > a root of a release before limitsUse, or one that does not answer: the limits without the use",
  // The cutover's reading of the jobs objects' ledger scope (console GET /api/v1/ops/ledger/scope): a gray-jobs of a
  // release before it throws, and the route answers 503 ledger_scope_unavailable, so the switch has no reading and the
  // database reset refuses (workers/production/src/jobs-scope.ts).
  "config.ledgerScopes": "console/test/workerd/ledger-scope.test.ts > a gray-jobs of a release before ledgerScopes: 503 ledger_scope_unavailable",
  // Alert router ops surface for `/api/v1/ops/alerts`, `POST /api/v1/ops/alerts/:key/ack`, and
  // `POST /api/v1/ops/alerts/:key/mute`: an older gray-alerts release lacking any of these methods throws, and the
  // console answers cleanly (`available: false` on snapshot, `503 alerts_worker_unreachable` on ack/mute), never 500.
  "alertsOps.snapshot": "console/test/workerd/ops-alerts.test.ts > an older alerts Worker without AlertsOps.snapshot returns unavailable cleanly",
  "alertsOps.ack": "console/test/workerd/ops-alerts.test.ts > an older alerts Worker without AlertsOps.ack returns 503 cleanly",
  "alertsOps.mute": "console/test/workerd/ops-alerts.test.ts > an older alerts Worker without AlertsOps.mute returns 503 cleanly",
  // The /ops customer feedback page's calls of gray-feedback-bot: one of a release before the entrypoint or the method
  // throws, and every route answers 200 with `available: false` (`feedback_bot_unreachable` on reads/preview,
  // `outcome_unknown` on writes) so a bot outage never trips the console's 5xx release watches.
  "feedbackOps.list": FEEDBACK_OPS_SKEW,
  "feedbackOps.detail": FEEDBACK_OPS_SKEW,
  "feedbackOps.photo": FEEDBACK_OPS_SKEW,
  "feedbackOps.preview": FEEDBACK_OPS_SKEW,
  "feedbackOps.reply": FEEDBACK_OPS_SKEW,
  "feedbackOps.progress": FEEDBACK_OPS_SKEW,
  "feedbackOps.file": FEEDBACK_OPS_SKEW,
  "feedbackOps.close": FEEDBACK_OPS_SKEW,
  "feedbackOps.reopen": FEEDBACK_OPS_SKEW,
  "feedbackOps.link": FEEDBACK_OPS_SKEW,
  "feedbackOps.unlink": FEEDBACK_OPS_SKEW,
  "feedbackOps.undoLink": FEEDBACK_OPS_SKEW,
  "feedbackOps.fixConfirm": FEEDBACK_OPS_SKEW,
  "feedbackOps.fixReject": FEEDBACK_OPS_SKEW,
  "feedbackOps.fixNotify": FEEDBACK_OPS_SKEW,
  "feedbackOps.fixUndo": FEEDBACK_OPS_SKEW,
  "feedbackOps.fixLookup": FEEDBACK_OPS_SKEW,
  "feedbackOps.fixSearch": FEEDBACK_OPS_SKEW,
  "feedbackOps.setStatus": FEEDBACK_OPS_SKEW,
  "feedbackOps.assign": FEEDBACK_OPS_SKEW,
  "feedbackOps.markAnswered": FEEDBACK_OPS_SKEW,
  "feedbackOps.dismissSolved": FEEDBACK_OPS_SKEW,
  "feedbackOps.draft": FEEDBACK_OPS_SKEW,
  "feedbackOps.suggestNext": FEEDBACK_OPS_SKEW,
  // The jobs' objects ask the `chain` RoundDO for its ledger scope record during a ledger reset (jobs/src/ledger-scope.ts):
  // a gray-jobs object of a release before it throws, the asker reads the writer as unread, and resets only on an empty
  // chain cursor (otherwise it refuses, ledger_unread, and reads again on its next call).
  "round.ledgerScope": "jobs/test/ledger-scope.test.ts > a chain RoundDO of a release before ledgerScope: a follower reads it as unread and resets only on an empty cursor",
  // RegistrarDO is new in gray-credit-signer: a signer of a release before it has no such class or method. The jobs'
  // registration pass takes the throw as the credit Worker unreachable, says so, and leaves every provider pending for
  // its next pass; credit-api's lanes route answers 503 unavailable, never 500.
  "signerRegistrar.handle": "jobs/test/credit-delivery.test.ts > a signer of a release before RegistrarDO: the registration pass says so and leaves the providers pending",
  "signerRegistrar.handleLane": "credit/test/object-call-http.test.ts > a signer of a release before RegistrarDO: its lane and register calls answer 503 unavailable, never 500",
  // A member's wake of a deposit chain (gray-console POST /api/v1/deposits/wake, Brief 17) asks the chain's watcher to
  // burst after answering: a gray-jobs of a release before `burst` throws, the console logs deposit_wake_failed, and
  // the member's deposit shows at the watcher's next scan as before.
  "round.burst": "console/test/workerd/deposits.test.ts > a gray-jobs of a release before burst: 202, and the deposit shows at the next scan",
  // gray-lane-watch reads running stack relays and reports 30-minute peer disconnects through LaneStackSignals:
  // a gray-console from before these methods throws, and the watcher logs lane_watch_relays_failed /
  // lane_watch_peer_notice_failed while keeping its own health and list checks running.
  "laneStackSignals.runningRelays": "lane-watch/test/workerd/watch.test.ts > a gray-console of a release before runningRelays and peerConnectivity: warns and keeps its own lines",
  "laneStackSignals.peerConnectivity": "lane-watch/test/workerd/watch.test.ts > a gray-console of a release before runningRelays and peerConnectivity: warns and keeps its own lines",
  "laneStackSignals.signEntryRefusalsRead": "lane-watch/test/workerd/watch.test.ts > a gray-console of a release before runningRelays and peerConnectivity: warns and keeps its own lines",
  // An operator's credit of a held deposit (gray-console POST /api/v1/ops/deposits/{id}/resolve) reads GrayCredit's caps
  // through the jobs' `chain` object first: a gray-jobs of a release before `mintCaps` throws, and the console answers
  // 503 mint_caps_unavailable and changes nothing.
  "round.mintCaps": "console/test/workerd/ops-deposits.test.ts > a gray-jobs of a release before mintCaps: 503 mint_caps_unavailable",
  // gray-console's /ops wallet table (2026-12-15) reads the `wallet_balances` object; a gray-jobs of a release before the
  // call throws, and the console answers 503 wallet_balances_unavailable, which the page shows.
  "round.walletBalances": "console/test/workerd/ops-wallet-balances.test.ts > a gray-jobs of a release before walletBalances: 503 wallet_balances_unavailable",
  // The Ops ledger overview reads whether the jobs register provider addresses (`registrar_enabled`) from the `chain`
  // object: a gray-jobs of a release before `registrarAvailable` throws, the console answers null (cannot tell), and
  // the page makes no claim either way.
  "round.registrarAvailable": "console/test/workerd/ledger.test.ts > a gray-jobs of a release before registrarAvailable: the overview answers registrar_enabled null",
  // An operator's retry of a rejected grant (gray-console POST /api/v1/ops/ledger/grants/{id}/attach-funding with its
  // funding recorded) is done whole by the jobs' `grants` object: a gray-jobs of a release before `retryGrantMint`
  // throws, and the console answers 503 credit_unavailable and changes nothing.
  "round.retryGrantMint": "console/test/workerd/ops-actions.test.ts > a gray-jobs of a release before retryGrantMint: 503 credit_unavailable, the grant stays rejected",
  // An operator's cancel of an unfunded credit grant (gray-console POST /api/v1/ops/ledger/grants/{id}/cancel) cancels
  // or tombstones the grant in FunderDO via jobs' `grants` object before mutating PostgreSQL: a gray-jobs of a release
  // before `cancelGrantFunding` throws, and the console answers 503 credit_unavailable and changes nothing.
  "round.cancelGrantFunding": "console/test/workerd/ops-actions.test.ts > a gray-jobs of a release before cancelGrantFunding: 503 credit_unavailable, the grant stays funding",
  // The hourly reconciliation compares card chargeback debits with the root (gray-jobs reconcile.ts): a gray-credit-api
  // of a release before `heldChargebackDebits` throws, the step logs reconcile_chargebacks_skipped once and compares no
  // debit, so no workspace pages; the reversal credits are still compared. Deploy credit-api before jobs.
  "accountRoot.heldChargebackDebits": "jobs/test/chargebacks-due.test.ts > a gray-credit-api of a release before heldChargebackDebits: one warning a step, no debit page, reversals still compared",
  // The one-off start of the account roots' promo counters (gray-jobs promo-backfill.ts, pool-commitment design section 4):
  // a gray-credit-api of a release before `backfillPromoReceived` throws, the run stops as `root_outdated` before that
  // workspace with nothing changed there, and the operator's next call goes on from it once credit-api is deployed.
  "accountRoot.backfillPromoReceived": "jobs/test/promo-backfill.test.ts > a root of a release before backfillPromoReceived: the run stops as root_outdated, no root changes, and it goes on once the roots have it",
  // An operator's step of that run (gray-console POST /api/v1/ops/credit/promo-backfill) is the jobs' `grants` object's:
  // a gray-jobs of a release before `backfillPromoReceived` throws, and the console answers 503 credit_unavailable.
  "round.backfillPromoReceived": "console/test/workerd/ops-promo-backfill.test.ts > a gray-jobs of a release before backfillPromoReceived: 503 credit_unavailable, audit records unknown",
  // An operator's read of a workspace's account root (gray-console GET /api/v1/ops/credit/roots/{workspace}): a
  // gray-credit-api of a release before `opsView` throws, and the console answers 503 credit_unavailable.
  "accountRoot.opsView": "console/test/workerd/ops-credit-roots.test.ts > a root of a release before opsView answers that it has no such method: 503 credit_unavailable",
  // A private pool's term commitments (gray-console pools/rfq-store.ts `reserveTerm`, the RFQ timer's commitment pass,
  // Dark Pools commercial Brief 3): the award reserves the term at the buyer's root; a gray-credit-api of a release before
  // `reserveCommitment` throws, the award answers 503 commitment_unavailable and nothing is awarded (the reservation is
  // left for the reconciler).
  "accountRoot.reserveCommitment": "console/test/workerd/pool-commitments.test.ts > a root of a release before reserveCommitment: the award answers 503 commitment_unavailable and awards nothing",
  // The timer moves the root to what the RFQ store decided, row by row: a root of a release before the call fails that
  // row's step (counted, alerted), the row stays behind, and it is caught up once credit-api has the call.
  "accountRoot.releaseCommitment": "console/test/workerd/pool-commitments.test.ts > a root of a release before releaseCommitment: a cancelled committed pool's term stays to release, and is released once the root has the call",
  "accountRoot.settleCommitment": "console/test/workerd/pool-commitments.test.ts > a root of a release before settleCommitment: the ended term waits, nothing is charged, and it settles once the root has the call",
  "accountRoot.commitmentCharged": "console/test/workerd/pool-commitments.test.ts > a root of a release before commitmentCharged: the settled term stays settling at the root until it has the call",
  // A root whose storage started over asks every shard address for its books (docs/request-path-availability.md M12): one
  // of a release before `books` stays missing, and the operator's end of the rebuild is refused until it answers.
  "accountShard.books": "packages/account/test/workerd/storage-loss.test.ts > a shard of a release before books keeps the rebuild open",
  // An operator's repair of a quarantined account shard (gray-console POST /api/v1/ops/credit/shards/{workspace}/{region}/{index}/repair):
  // a gray-credit-api of a release before `repairQuarantine` throws, and the console answers 503 credit_unavailable.
  "accountShard.repairQuarantine": "console/test/workerd/ops-credit-shards.test.ts > a shard of a release before repairQuarantine answers that it has no such method: 503 credit_unavailable",
  // An operator's audited release of stale in-doubt allowance on a healthy idle shard (gray-console POST /api/v1/ops/credit/shards/{workspace}/{region}/{index}/release-in-doubt):
  // a gray-credit-api of a release before `releaseInDoubt` throws, and the console answers 503 credit_unavailable.
  "accountShard.releaseInDoubt": "console/test/workerd/ops-credit-shards.test.ts > a shard of a release before releaseInDoubt answers that it has no such method: 503 credit_unavailable",
  // AccountRoot.writeOffQuarantinedShard persists a durable shard write-off tombstone via shard.markWrittenOff before
  // mutating root state: a gray-credit-api shard of a release before `markWrittenOff` fails closed without touching
  // AccountRoot, and the console answers 503 credit_unavailable.
  "accountShard.markWrittenOff": "console/test/workerd/ops-credit-shards.test.ts > a shard of a release before markWrittenOff answers that it has no such method: 503 credit_unavailable",
  // An operator's root-side write-off of an unrepairable quarantined shard (gray-console POST /api/v1/ops/credit/shards/{workspace}/{region}/{index}/write-off):
  // a gray-credit-api of a release before `writeOffQuarantinedShard` throws, and the console answers 503 credit_unavailable.
  "accountRoot.writeOffQuarantinedShard": "console/test/workerd/ops-credit-shards.test.ts > a root of a release before writeOffQuarantinedShard answers that it has no such method: 503 credit_unavailable",
  // An endpoint root whose storage started over asks ConfigDO to tell it its terms again (M12): a gray-jobs of a release
  // before `tellAgain` throws, and the root waits for the hourly re-send as before.
  "config.tellAgain": "gateway/test/workerd/endpoint.test.ts > a root whose storage started over waits for the hourly re-send when gray-jobs is of a release before tellAgain",
  // An operator's refresh of the live reference catalog (gray-console POST /api/v1/ops/reference-catalog/refresh): a
  // gray-jobs of a release before `syncReferenceCatalog` throws, and the console answers 503 reference_catalog_unavailable.
  // The jobs cron's own call goes to its own ConfigDO, which rolls after it: that failure is a warning, tried next minute.
  "config.syncReferenceCatalog": "console/test/workerd/reference-catalog.test.ts > a gray-jobs of a release before syncReferenceCatalog: 503 reference_catalog_unavailable",
  // The lane bridge asks a lane route's shard to hold its standing permit before the route's first request (M13): a shard
  // of a release before `warm` throws, the bridge answers unavailable, and the lane serves as before (its first request borrows).
  "endpointShard.warm": "lane-bridge/test/workerd/bridge.test.ts > a shard of a release before warm answers that it has no such method: unavailable, and the lane serves as before",
  // A ModelTrace fingerprint probe's permit (docs/model-authenticity-workflow.md "Which check it is"): a shard of a release
  // before `acquireExempt` throws, so nothing is leased or sent and the probe's route is passed over; one a rollback put
  // under a permit out throws on `releaseExempt`, and the permit goes back by `release`, saying nothing of the route's health.
  "endpointShard.acquireExempt": "gateway/test/workerd/version-skew.test.ts > a shard of a release before acquireExempt: a fingerprint probe is refused, nothing is leased and nothing is sent",
  "endpointShard.releaseExempt": "gateway/test/workerd/version-skew.test.ts > a shard of a release before releaseExempt: a fingerprint probe's permit goes back and counts nowhere",
  // The console's route reads ask the gateway how routing sees a workspace's routes (docs/utility-routing-reads.md "The
  // route reads"): a gray-gateway of a release before `routingViews` throws, the provider read answers 503
  // routing_unavailable, and the operator's route health answers without the routing members.
  "setupCatalog.routingViews": "console/test/workerd/routes.test.ts > a gateway of a release before routingViews: the provider read answers 503 routing_unavailable",
  // The console's provider read shows each text route's current estimate (r24; since r29 its diagnostic alone,
  // docs/live-speed.md "The performance reads"): a gray-gateway of a release before `routeEstimates` throws, the
  // diagnostic is null, and every windowed figure stands on the recorded hours.
  "setupCatalog.routeEstimates": "console/test/workerd/performance.test.ts > a gateway of a release before routeEstimates leaves the provider's diagnostic none, and every windowed figure stands",
  // A relay's VM reports its debug shares (docs/design/relay-debug-sharing.md section 7): a gray-console of a release before
  // `debugShares` throws, the bridge answers unavailable, and the VM sends the shares again with its next poll.
  "laneStackConfig.debugShares": "lane-bridge/test/workerd/stack-health.test.ts > a console of a release before debugShares answers that it has no such method: unavailable, and the VM sends the shares again",
  // Gray's copy of a relay VM's sealed records (docs/design/relay-no-always-on-host.md §3.1, 13.4): a gray-console of a
  // release before `vaultGet` or `vaultPut` throws, the bridge answers unavailable, and the VM tries again.
  "laneStackConfig.vaultGet": "lane-bridge/test/workerd/stack-health.test.ts > a console of a release before vaultGet answers that it has no such method: unavailable, and the VM reads again",
  "laneStackConfig.vaultPut": "lane-bridge/test/workerd/stack-health.test.ts > a console of a release before vaultPut answers that it has no such method: unavailable, and the VM writes again",
  // Gray's share of a relay's record keys (docs/design/relay-no-always-on-host.md H5): a gray-console of a release before
  // `vaultShareNonce` or `vaultShare` throws, the bridge answers unavailable, and the VM asks again.
  "laneStackConfig.vaultShareNonce": "lane-bridge/test/workerd/stack-health.test.ts > a console of a release before vaultShareNonce answers that it has no such method: unavailable, and the VM asks again",
  "laneStackConfig.vaultShare": "lane-bridge/test/stack-vault-share.test.ts > a console of a release before vaultShare answers that it has no such method: unavailable, and the VM asks again",
  // A relay VM's role in a rollout (docs/design/relay-no-always-on-host.md 13.4, P7): a gray-console of a release before
  // `stackInstance` throws, the bridge answers unavailable, and the VM's role stays unknown (it writes nothing).
  "laneStackConfig.stackInstance": "lane-bridge/test/workerd/stack-health.test.ts > a console of a release before stackInstance answers that it has no such method: unavailable, and the VM writes nothing",
  // An entry replica's role (docs/design/entry-replicas.md ER9 as revised): a gray-console of a release before `entryRole`
  // throws, the bridge answers unavailable, and the replica keeps the role it last read (serving before any).
  "laneStackConfig.entryRole": "lane-bridge/test/entry-role.test.ts > a console of a release before entryRole answers that it has no such method: unavailable, and the replica keeps its role",
  // A lane entry's provider endpoint key (docs/design/lane-provider-routes.md section 3.2): a gray-console of a release
  // before `LaneEndpointCredentials` throws, the bridge answers unavailable, and the entry passes the route over.
  "laneEndpointCredentials.endpointCredential": "lane-bridge/test/endpoint-credential.test.ts > a console of a release before endpointCredential answers that it has no such method: unavailable, and the entry passes the route over",
  // The /api/v2 catalog and the model page's compact model checks (model checks, milestone 1) read the jobs'
  // ConfigDO `catalogV2`: a gray-jobs of a release before it throws, the console says catalog_unavailable as an alert
  // and answers the v1 catalog in the v2 shape, no route assessed. The deploy scripts put jobs first, and the jobs guard
  // refuses a console-only deploy beside a jobs commit without it (staging/src/jobs-guard.ts); a `wrangler rollback`
  // of jobs alone bypasses the guard.
  "config.catalogV2": "console/test/workerd/model-check.test.ts > a gray-jobs of a release before catalogV2: /api/v2/catalog answers the v1 catalog in the v2 shape, its routes not checked",
  // An endpoint root reports a circuit-open transition or non-rate rest to ConfigDO so MaintenanceDO re-verifies
  // direct-API routes on demand: a gray-jobs of a release before `routeFailureSignal` throws, and the root logs a
  // warning while continuing normally.
  "config.routeFailureSignal": "gateway/test/workerd/auto-reverify.test.ts > a gray-jobs of a release before routeFailureSignal: warns and keeps serving",
  // gray-jobs forwards direct-API permanent-refusal and circuit-open signals to gray-console's MaintenanceDO: a
  // gray-console of a release before `requestReverify` throws, and gray-jobs logs a warning without failing queue acks
  // or snapshot rebuilds.
  "consoleBackground.requestReverify": "jobs/test/workerd/auto-reverify.test.ts > a gray-console of a release before requestReverify: warns without failing queue acks or routeFailureSignal",
  // gray-console records a post-mint card chargeback clawback debit on AccountDO: a gray-credit-api of a release
  // before `recordChargebackDebit` throws, and the dispute webhook still commits card_order_disputes +
  // workspace_card_controls suspension and alerts without failing or losing the dispute notice.
  "accountRoot.recordChargebackDebit": "console/test/workerd/card-orders.test.ts > a root of a release before recordChargebackDebit: dispute is recorded and workspace suspended without failing webhook",
  // An operator's recovery or refund of a reverted card mint (gray-console POST /api/v1/ops/card-orders/{id}/resolve)
  // verifies finalized revert proof on chain through jobs' `chain` object first: a gray-jobs of a release before
  // `verifyCardMintRevertFinalized` throws, and the console answers 503 card_revert_proof_unavailable and changes nothing.
  "round.verifyCardMintRevertFinalized": "console/test/workerd/card-orders-disputes.test.ts > a gray-jobs of a release before verifyCardMintRevertFinalized: 503 card_revert_proof_unavailable, nothing written",
  // An operator's refund of a `mint_requested` deposit whose rejected mint has no recorded tx hash (gray-console
  // POST /api/v1/ops/deposits/{id}/resolve) verifies finalized absence of a `Minted` event on chain through jobs'
  // `chain` object first: an older gray-jobs lacks `verifyMintAbsentFinalized` and console answers 503 deposit_mint_proof_unavailable.
  "round.verifyMintAbsentFinalized": "console/test/workerd/ops-deposits.test.ts > a gray-jobs of a release before verifyMintAbsentFinalized: 503 deposit_mint_proof_unavailable, nothing written",
  // An operator's credit recovery of a recoverable rejected deposit mint routes `credit_mints` reopening through
  // jobs' `mints` object (`reopenRejectedDepositMint`): an older gray-jobs lacks the method and console answers 503 credit_unavailable.
  "round.reopenRejectedDepositMint": "console/test/workerd/ops-deposits.test.ts > a gray-jobs of a release before reopenRejectedDepositMint: 503 credit_unavailable, nothing written",
  // Narrow runtime account entrypoint for gateway and lane-bridge (LED-34): credit-api deploys before gateway and
  // lane-bridge; if a callee lacks a method during skew, admission/rate/revocation fail closed with 503/502 and
  // settle/release retry cleanly without throwing 500.
  "accountRuntime.admit": "gateway/test/workerd/entrypoint-isolation.test.ts > AccountRuntimeEntrypoint missing methods fail closed without 500",
  "accountRuntime.count": "gateway/test/workerd/entrypoint-isolation.test.ts > AccountRuntimeEntrypoint missing methods fail closed without 500",
  "accountRuntime.settle": "gateway/test/workerd/entrypoint-isolation.test.ts > AccountRuntimeEntrypoint missing methods fail closed without 500",
  "accountRuntime.release": "gateway/test/workerd/entrypoint-isolation.test.ts > AccountRuntimeEntrypoint missing methods fail closed without 500",
  "accountRuntime.keyRevoked": "gateway/test/workerd/entrypoint-isolation.test.ts > AccountRuntimeEntrypoint missing methods fail closed without 500",
  // Read-only ConfigDO entrypoint for lane-bridge (GW-33): jobs deploys before lane-bridge; if ConfigReaderEntrypoint
  // lacks `current`, lane-bridge returns 502 object_unavailable.
  "configReader.current": "lane-bridge/test/workerd/entrypoint-isolation.test.ts > ConfigReaderEntrypoint missing current returns 502 object_unavailable",
  // Narrow runtime ConfigDO entrypoint for gateway (GW-33, LED-39): jobs deploys before gateway; missing methods fall
  // back or warn cleanly without breaking serving.
  "gatewayConfig.current": "gateway/test/workerd/entrypoint-isolation.test.ts > GatewayConfigEntrypoint missing current fails closed cleanly",
  "gatewayConfig.tellAgain": "gateway/test/workerd/endpoint.test.ts > a root whose storage started over waits for the hourly re-send when gray-jobs is of a release before tellAgain",
  "gatewayConfig.routeFailureSignal": "gateway/test/workerd/auto-reverify.test.ts > a gray-jobs of a release before routeFailureSignal: warns and keeps serving",
  // ContentUpkeepDO orphan-sweep circuit breaker inspection and operator resume (console GET/POST
  // /api/v1/ops/content/orphan-sweep[/resume]): an older gray-jobs lacks these methods and console answers
  // 503 content_upkeep_unavailable; jobs' own cron kick catches missing ensure without affecting other kicks.
  "contentUpkeep.ensure": "jobs/test/workerd/content.test.ts > scheduled cron kick isolates a missing ContentUpkeepDO ensure method",
  "contentUpkeep.orphanSweepStatus": "console/test/workerd/ops-content-upkeep.test.ts > a gray-jobs of a release before orphanSweepStatus: 503 content_upkeep_unavailable",
  "contentUpkeep.resumeOrphanSweep": "console/test/workerd/ops-content-upkeep.test.ts > a gray-jobs of a release before resumeOrphanSweep: 503 content_upkeep_unavailable, audit records unknown",
  // Audited ops round resume and chain halt clear endpoints (H3): an older gray-jobs lacks these methods on
  // RoundDO("chain") and the console fails closed with 503 credit_unavailable without changing ledger state.
  "round.roundPreflight": "console/test/workerd/ops-ledger-unhalt.test.ts > a gray-jobs of a release before roundPreflight: 503 credit_unavailable",
  "round.resumeHaltedRound": "console/test/workerd/ops-ledger-unhalt.test.ts > a gray-jobs of a release before resumeHaltedRound: 503 credit_unavailable, audit records refused",
  "round.clearLedgerChainHalt": "console/test/workerd/ops-ledger-unhalt.test.ts > a gray-jobs of a release before clearLedgerChainHalt: 503 credit_unavailable, audit records refused",
  "round.confirmIncompletePayoutChunk": "console/test/workerd/ops-ledger-unhalt.test.ts > a gray-jobs of a release before confirmIncompletePayoutChunk: 503 credit_unavailable, audit records refused",
  // Audited pending-provider salt rotation (audit 4 A-06): an older gray-jobs lacks it and the console answers 503
  // credit_unavailable with nothing changed.
  "round.rotatePendingProviderSalt": "console/test/workerd/ops-provider-salt-rotation.test.ts > a gray-jobs of a release before rotatePendingProviderSalt: 503 credit_unavailable, audit records refused",
  // Paused card-order manual ops refund routes unsubmitted mint cancellation through jobs' `mints` object
  // (`cancelPausedCardMint`, D-12): an older gray-jobs lacks the method and console fails closed with 503 credit_unavailable.
  "round.cancelPausedCardMint": "console/test/workerd/card-orders.test.ts > a gray-jobs of a release before cancelPausedCardMint: 503 credit_unavailable, nothing written",
  // Per-pool daily budget RPCs: credit-api deploys before jobs and console; missing methods fail closed without 500 or breaking RoundDO ticks.
  "accountRuntime.reserveDarkPoolBudget": "credit/test/root/entrypoint-isolation.test.ts > AccountRuntimeEntrypoint dark-pool budget calls isolate a missing DarkPoolBudgetDO method without 500",
  "accountRuntime.settleDarkPoolBudget": "credit/test/root/entrypoint-isolation.test.ts > AccountRuntimeEntrypoint dark-pool budget calls isolate a missing DarkPoolBudgetDO method without 500",
  "accountRuntime.releaseDarkPoolBudget": "credit/test/root/entrypoint-isolation.test.ts > AccountRuntimeEntrypoint dark-pool budget calls isolate a missing DarkPoolBudgetDO method without 500",
  "darkPoolBudget.reserve": "credit/test/root/entrypoint-isolation.test.ts > AccountRuntimeEntrypoint dark-pool budget calls isolate a missing DarkPoolBudgetDO method without 500",
  "darkPoolBudget.settle": "credit/test/root/entrypoint-isolation.test.ts > AccountRuntimeEntrypoint dark-pool budget calls isolate a missing DarkPoolBudgetDO method without 500",
  "darkPoolBudget.release": "credit/test/root/entrypoint-isolation.test.ts > AccountRuntimeEntrypoint dark-pool budget calls isolate a missing DarkPoolBudgetDO method without 500",
  "darkPoolBudget.syncDay": "jobs/test/workerd/dark-pool-solvency.test.ts > a credit-api of a release before DarkPoolBudgetDO methods fails closed and isolates missing RPC methods without breaking RoundDO",
  "darkPoolBudget.halt": "jobs/test/workerd/dark-pool-solvency.test.ts > a credit-api of a release before DarkPoolBudgetDO methods fails closed and isolates missing RPC methods without breaking RoundDO",
  "darkPoolBudget.clearHalt": "jobs/test/workerd/dark-pool-solvency.test.ts > a credit-api of a release before DarkPoolBudgetDO methods fails closed and isolates missing RPC methods without breaking RoundDO",
  "darkPoolBudget.reconcileExpired": "jobs/test/workerd/dark-pool-solvency.test.ts > a credit-api of a release before DarkPoolBudgetDO methods fails closed and isolates missing RPC methods without breaking RoundDO",
  "darkPoolBudget.state": "jobs/test/workerd/dark-pool-solvency.test.ts > a credit-api of a release before DarkPoolBudgetDO methods fails closed and isolates missing RPC methods without breaking RoundDO",
  // GrayClaim ClaimerDO (docs/design/supplier-cashout.md Sections 3.4 & 4): dark-launched behind CASHOUT_MODE=off;
  // an older gray-jobs lacking ClaimerDO methods isolates the scheduled kick failure without affecting other jobs.
  "claimer.ensure": "jobs/test/cashout-claimer.test.ts > ClaimerDO version skew isolates missing ensure/triggerClaim/status methods",
  "claimer.triggerClaim": "jobs/test/cashout-claimer.test.ts > ClaimerDO version skew isolates missing ensure/triggerClaim/status methods",
  "claimer.status": "jobs/test/cashout-claimer.test.ts > ClaimerDO version skew isolates missing ensure/triggerClaim/status methods",
  "claimer.claimableOf": "console/test/workerd/cashout.test.ts > a gray-jobs of a release before claimableOf leaves provider claimable_microusd null cleanly",
};

/** Each call taken off a list since the previous release's lists, as `<surface>.<call>`: why no release that runs calls it. */
export const RETIRED_CALLS: Readonly<Record<string, string>> = {
  // The API Worker's video jobs (docs/design/standard-media-at-entry.md section 3): VideoJobDO and VideoIndexDO had the
  // gateway alone as caller, from its request path, its job routes and its video Workflow. The release that drops them
  // deletes both classes (migration v5-video-jobs-deleted), so no version that runs calls them; the entry's jobs live
  // behind the lane bridge (LaneVideoJobDO).
  "videoJob.create": "deleted with VideoJobDO (migration v5-video-jobs-deleted); the gateway was its one caller",
  "videoJob.get": "deleted with VideoJobDO (migration v5-video-jobs-deleted); the gateway was its one caller",
  "videoJob.claimPoll": "deleted with VideoJobDO (migration v5-video-jobs-deleted); the gateway was its one caller",
  "videoJob.observe": "deleted with VideoJobDO (migration v5-video-jobs-deleted); the gateway was its one caller",
  "videoJob.settled": "deleted with VideoJobDO (migration v5-video-jobs-deleted); the gateway was its one caller",
  "videoJob.hide": "deleted with VideoJobDO (migration v5-video-jobs-deleted); the gateway was its one caller",
  "videoIndex.add": "deleted with VideoIndexDO (migration v5-video-jobs-deleted); the gateway was its one caller",
  "videoIndex.hide": "deleted with VideoIndexDO (migration v5-video-jobs-deleted); the gateway was its one caller",
  "videoIndex.page": "deleted with VideoIndexDO (migration v5-video-jobs-deleted); the gateway was its one caller",
};

/** A type's methods by name (a `never` member, the platform's brand, is none). */
export type MethodNames<T> = { [K in keyof T]-?: [T[K]] extends [never] ? never : T[K] extends (...args: never[]) => unknown ? K : never }[keyof T] & string;

type CallsOf<S extends RpcSurface> = S["calls"][number];
type HooksOf<S extends RpcSurface> = S extends { readonly hooks: readonly (infer H)[] } ? H : never;

/**
 * `true` when the class `T` (a Durable Object or an entrypoint, whose platform base is `Base`) has every call of `S`
 * and no other public method but `S`'s hooks; otherwise the names that differ, which no `true` is assignable to.
 */
export type Exposes<T, Base, S extends RpcSurface> = [Exclude<CallsOf<S>, MethodNames<T>>] extends [never]
  ? [Exclude<MethodNames<T>, CallsOf<S> | HooksOf<S> | keyof Base>] extends [never]
    ? true
    : { readonly unlisted: Exclude<MethodNames<T>, CallsOf<S> | HooksOf<S> | keyof Base> }
  : { readonly missing: Exclude<CallsOf<S>, MethodNames<T>> };

/** `true` when a caller's stub type `Rpc` names only calls of `S`; otherwise the calls it makes that `S` does not list. */
export type CallsOnly<S extends RpcSurface, Rpc> = [Exclude<MethodNames<Rpc>, CallsOf<S>>] extends [never] ? true : { readonly unlisted: Exclude<MethodNames<Rpc>, CallsOf<S>> };

/** The lists as plain data, by surface (what `rpc-surfaces.previous.json` holds of a release). */
export function rpcLists(): Record<string, readonly string[]> {
  return Object.fromEntries(Object.entries(RPC_SURFACES).map(([id, s]) => [id, [...s.calls]]));
}

/** A release's lists against the previous one's, by `<surface>.<call>`: the calls it lacks and the ones it adds. */
export function rpcChanges(previous: Readonly<Record<string, readonly string[]>>, current: Readonly<Record<string, readonly string[]>>): { readonly removed: string[]; readonly added: string[] } {
  const removed: string[] = [];
  const added: string[] = [];
  for (const [id, calls] of Object.entries(previous)) for (const c of calls) if (!(current[id] ?? []).includes(c)) removed.push(`${id}.${c}`);
  for (const [id, calls] of Object.entries(current)) for (const c of calls) if (!(previous[id] ?? []).includes(c)) added.push(`${id}.${c}`);
  return { removed, added };
}

/** What a release's lists break against the previous one's: a removal not retired, an addition without its test. */
export function rpcProblems(previous: Readonly<Record<string, readonly string[]>>, current: Readonly<Record<string, readonly string[]>> = rpcLists()): string[] {
  const { removed, added } = rpcChanges(previous, current);
  return [
    ...removed.filter((c) => RETIRED_CALLS[c] === undefined).map((c) => `${c} is gone, but an older caller may still call it: keep it, or name it in RETIRED_CALLS with why no release that runs calls it`),
    ...added.filter((c) => ADDED_CALLS[c] === undefined).map((c) => `${c} is new: an older callee lacks it; name in ADDED_CALLS the test of its callers' answer then (a missing() fault)`),
  ];
}

const RPC_DISPOSE = (Symbol as { readonly dispose?: symbol }).dispose;

/**
 * Materializes a plain-data Durable Object RPC return value via `structuredClone` and disposes any
 * underlying workerd RPC stub handle (`Symbol.dispose`, including callable stubs where `typeof` is
 * `"function"`) before returning it across a `WorkerEntrypoint` boundary.
 */
export function detachRpcValue<T>(value: T): T {
  if (value === null || (typeof value !== "object" && typeof value !== "function")) return value;
  try {
    return structuredClone(value);
  } finally {
    if (RPC_DISPOSE !== undefined) {
      const dispose = (value as Record<symbol, unknown>)[RPC_DISPOSE];
      if (typeof dispose === "function") (dispose as () => void).call(value);
    }
  }
}
