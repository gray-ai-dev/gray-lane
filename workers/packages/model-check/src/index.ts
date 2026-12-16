/**
 * @gray/model-check: whether a route serves the model it declares, from what its detection methods found. A leaf
 * package (@gray/json only): stored text and caller-supplied times in, assessments out; no I/O, no clock, no randomness.
 * The caller owns probing, storage and scheduling; what routing does with a standing is this package's table
 * (`modelCheckAdmission`: an adverse one holds the route back from customers, since 2026-12-15).
 *
 * A detection method keeps the contract `CheckMethod`: it folds its rounds into a state of its own and assesses it.
 * ModelTrace (@gray/modeltrace `modelTraceMethod`) is the first. A route's standing is its methods' fused (`fuse`): the
 * worst finding of its verdict methods, which every reader but an operator sees through the publish gate (`review.ts`:
 * an adverse finding only once an operator confirmed it, ruled 2026-12-15). Public and provider APIs serialize only
 * `publicAssessment`. A route's history is
 * kept by UTC hour (`addCheck`) and read as a strip (`hourSummaries`). Also here: the pacing of active-probe rounds
 * (`recheckAt`, `nextRoundDue`, ...), the binomial arithmetic count-based methods share, and the built-in model-check
 * identity (also the subpath `@gray/model-check/identity`).
 */
export type {
  Assessment,
  CheckMethod,
  Diagnostics,
  Finding,
  HourSummary,
  HourSums,
  Json,
  JsonObject,
  MethodAuthority,
  MethodFold,
  MethodStanding,
  PendingFollowUp,
  PublicAssessment,
  RecheckHint,
  RoundVerdict,
  Source,
  Status,
} from "./types.ts";
export { STATUSES } from "./types.ts";
export { clamp01, diagnostics } from "./base.ts";
export { tail, threshold, upperBound } from "./statistics.ts";
export {
  closedHourAssessment,
  epochOf,
  INSUFFICIENT,
  isAssessment,
  methodRecords,
  NOT_COVERED,
  parseAssessment,
  projectAssessmentForEpoch,
  publicAssessment,
  routeAssessment,
  slimAssessment,
  standingAt,
  standingExpiresAt,
  worse,
  type MethodRecord,
  type StoredRoute,
} from "./assessment.ts";
export { addCheck, decodeRounds, emptyHour, HOUR_MS, hourStartMs, hourSummaries, type HourCheck } from "./hours.ts";
export { fuse, type MethodEntry } from "./fuse.ts";
export {
  awaitingReview,
  isAdverse,
  publishedAssessment,
  publishedVerdict,
  REVIEW_ACTIONS,
  REVIEW_DISMISS_MS,
  REVIEW_STATES,
  reviewAfterRound,
  reviewRefusal,
  type AdverseStatus,
  type ReviewAction,
  type ReviewState,
  type RouteReview,
} from "./review.ts";
export {
  DAY_MS,
  DEFAULT_INTERVAL_MS,
  DEFAULT_TRAFFIC_SHARE_BPS,
  EVIDENCE_TTL_MS,
  MAX_INTERVAL_MS,
  MAX_TRAFFIC_SHARE_BPS,
  MIN_INTERVAL_MS,
  nextRoundDue,
  recheckAt,
  recheckServed,
  spendDay,
  spentToday,
  trafficDue,
  type LatestRound,
} from "./schedule.ts";
export { heldFromCustomers, MODEL_CHECK_ADMISSIONS, MODEL_CHECK_CALLERS, modelCheckAdmission, type ModelCheckAdmission, type ModelCheckCaller } from "./routing.ts";
export { MODEL_CHECK_API_KEY_KID, MODEL_CHECK_USER_ID, MODEL_CHECK_USER_WALLET, MODEL_CHECK_WORKSPACE_ID, MODEL_CHECK_WORKSPACE_NAME, modelCheckKeyId } from "./identity.ts";
