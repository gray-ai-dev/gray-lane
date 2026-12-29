import { STACK_WAITING_EXCLUSIONS, type StackAccountState, type StackAccountStateReason, type StackAttemptClass } from "./stack-health.ts";
import type { StackReport, StackReportAccount, StackReportCooling, StackReportWindow } from "./stack-report.ts";

/**
 * One state per account of a relay stack (docs/confidential-lane-supply-implementation.md S46, review C1/C4), from the
 * VM's latest report, the panel's account and the attempts by class the request index kept. Pure: its readers read,
 * this decides. The console's panel, alerts and lane uptime pass (workers/console/src/lane-stack/state.ts re-exports it)
 * and gray-jobs' snapshot rebuild (which routes of a relay stack an account can serve, `stackRouteCovered`) read the
 * same rule. The words are STACK_ACCOUNT_STATES and STACK_ACCOUNT_STATE_REASONS (stack-health.ts), the panel's contract.
 *
 * Precedence, first match wins (S46):
 * 1. `not_served`: an exclusion other than the waiting ones; also an active account the latest report does not list
 *    (`not_reported`), or every account when the VM's configuration was refused (`config_refused`).
 * 2. `waiting_credential`: `not_sealed`, `credential_waiting`, `proxy_waiting`, `login_waiting` (a password account the
 *    relay's software has not signed in inside the VM yet), or no sealed credential.
 * 3. `paused`: paused in the panel or in the report.
 * 4. `held`: an enforced hold (the reason is its class; the panel says "banned · replace" for forbidden, restricted,
 *    billing and auth). An account-wide hold before one model's.
 * 5. `proxy_failing`: an enforced cool of class `proxy` (egress rests an account whose proxy is down), whatever the
 *    attempts say: a rested account makes few, so the count of row 8 would end while its proxy is still down.
 * 6. `at_limit`: an enforced cool of class `window_exhausted`, a window `rejected`, or `used_percent` ≥ 100, while its
 *    reset is ahead; `until_ms` the latest of their ends.
 * 7. `cooling`: any other enforced cool; `until_ms` the latest end of the account-wide ones (or of one model's).
 * 8. `proxy_failing`: ≥ 5 `proxy` attempts and none `ok` in 15 min.
 * 9. `credential_expiring`: the sealed credential is expiring within `CREDENTIAL_EXPIRING_LEAD_MS` (2 h) or expired
 *    (`credentialStateOf` / `credentialEndingMs`), whoever renews it; for an account with an in-VM renewal in flight
 *    (`renewalInFlight`), `RENEWED_IN_VM_GRACE_MS` (15 min) only delays calling it `credential_expired` while it still
 *    shows `credential_expiring`.
 * 10. `failing`: ≥ 20 attempts in 1 h, at least half of them failures (FAILURE_CLASSES).
 * 11. `serving`.
 *
 * Observe-mode entries (`observed`) refuse nothing, so they decide no state; the panel lists them beside it. An entry
 * or window whose end has passed is over even when the report that named it is older. Times are the report's minutes.
 */

/** S46 row 8: proxy attempts in the window, none ok [推算: replaced by measured values from observe mode]. */
export const PROXY_FAILING_MIN = 5;
export const PROXY_FAILING_WINDOW_MS = 15 * 60_000;
/** S46 row 10: attempts in the window, the failure share [推算]. */
export const FAILING_MIN_ATTEMPTS = 20;
export const FAILING_WINDOW_MS = 60 * 60_000;
/**
 * S45: a sealed credential or the VM's credential lease is shown as ending once its renewal is overdue: less than
 * `RENEWAL_OVERDUE_SHARE` of its own length left (or it ended), and never more than `EXPIRING_WITHIN_MS` ahead.
 *
 * gray-assistant renews a lease once `renew_fraction` of it passed (relay-kit daemon.ts `#renewalDue`; the kit's defaults
 * are `lease_lifetime` 3600 s and `renew_fraction` 0.5, relay-kit init.ts), so a healthy lease keeps at least half its
 * length; a quarter left is a renewal half its margin late (15 minutes for the default lease). A lease is at most
 * `MAX_CREDENTIAL_LEASE_SECONDS` (86 400 s, relay-connector lease.ts), so a fixed day held every lease, renewed or not:
 * the rehearsal of 2026-11-03 showed "ends …" on a relay whose lease gray-assistant renewed every half hour. A sealed
 * credential that gray-assistant re-seals whenever its source refreshes it is read the same way, its length from the seal
 * (a clock version) to its end; with no length known it keeps the day.
 */
export const EXPIRING_WITHIN_MS = 24 * 60 * 60_000;
export const RENEWAL_OVERDUE_SHARE = 0.25;
/** Lead time ahead of `expires_at` at which any sealed credential reads `expiring`, whoever renews it (2 hours). */
export const CREDENTIAL_EXPIRING_LEAD_MS = 2 * 60 * 60_000;

/**
 * Whether what ends at `endsMs` is past its renewal at `nowMs`: under `RENEWAL_OVERDUE_SHARE` of its length left (or
 * ended), the length from `givenMs` when known (else `fallbackMs`, else only the day), at most `EXPIRING_WITHIN_MS` ahead.
 */
export function renewalOverdue(endsMs: number, givenMs: number | null, nowMs: number, fallbackMs: number | null = null): boolean {
  const length = givenMs !== null && givenMs < endsMs ? endsMs - givenMs : fallbackMs;
  const margin = length === null ? EXPIRING_WITHIN_MS : Math.min(EXPIRING_WITHIN_MS, length * RENEWAL_OVERDUE_SHARE);
  return endsMs - nowMs < margin;
}

/**
 * How long past its end an in-VM renewed account's token may stay `expiring` (rather than `expired`) while a renewal
 * is in flight: the relay's software refreshes ahead of the end, and the report naming the new token comes a moment later.
 */
export const RENEWED_IN_VM_GRACE_MS = 15 * 60_000;
/**
 * An account the relay's software renews inside the VM (docs/design/relay-sign-in-in-vm.md): the report's `login`, whose
 * `by` is `relay`. Not `login.vm_sign_in`, which reads false once a refresh in the VM re-sealed the account as a token
 * (the gateway's stack-health.ts reads it off the sealed credential's type).
 */
export const renewedInVm = (report: Pick<StackReportAccount, "login">): boolean => report.login?.by === "relay";

/**
 * What the console remembers of a report in which the relay renews the account in the VM (`renewedInVm`): the sealed
 * version that report names, else null. Egress keeps `login` in memory only (deploy/tee/egress/signin_session.go), so a
 * new boot (a release move, a restart) reports none until the relay's software next exchanges a token through the
 * sign-in proxy; the console keeps this across reports (lane_stack_account_state.renewed_in_vm_version) and hands it
 * back as `StateInput.renewedInVmVersion`.
 */
export const renewedInVmVersion = (report: Pick<StackReportAccount, "sealed" | "login">): number | null =>
  renewedInVm(report) && report.sealed !== null ? report.sealed.version : null;

/**
 * Whether the relay renews the account in the VM by the report or by what the console remembers: an earlier report
 * showed it renewing the credential the VM still holds (`rememberedVersion`, `renewedInVmVersion` of that report, is the
 * report's sealed version). Egress keeps a refreshed token under the first seal's version, and the vault hands it to
 * the next boot under the same one; a credential sealed again from the source (a new version) is the source's to renew
 * until a report shows the relay renewing it again.
 */
export function renewedInVmNow(report: Pick<StackReportAccount, "sealed" | "login">, rememberedVersion: number | null): boolean {
  if (renewedInVm(report)) return true;
  return rememberedVersion !== null && report.sealed !== null && report.sealed.version === rememberedVersion;
}

/**
 * Whether an in-VM credential renewal may still be in flight for `report`: the relay renews the account in the VM
 * (`renewedInVmNow`) and the report's `login` health does not show a failed refresh (`failures > 0` or
 * `last.outcome === "failed"`). Egress flips `login.state` to `"needed"` purely from the clock 5 minutes before
 * `expires_at` (`deploy/tee/egress/stack_login.go` `loginNeeded`), so `"needed"` with zero failures does not indicate
 * a failed renewal.
 */
export function renewalInFlight(report: Pick<StackReportAccount, "sealed" | "login">, rememberedVersion: number | null = null): boolean {
  if (!renewedInVmNow(report, rememberedVersion)) return false;
  const login = report.login;
  if (login === null || login === undefined) return true;
  if (login.failures > 0 || login.last?.outcome === "failed") return false;
  return true;
}

const HOUR_MS = 3_600_000;

/**
 * `report` with the sign-in of a paused account read as `needed` when its last renewal was refused, or when the vendor
 * refused its credential (`calls.auth`, the minute of the last such call) after its last good call and its last good
 * exchange. The VM forgets both once the account is paused and reports `signed_in` (production, 2026-12-25: three accounts,
 * none of which could serve). A refusal within the hour of the last good exchange is not read as one, as the report names
 * that exchange by its hour only.
 *
 * The renewal's own result says it was refused. `login.last.code` does not: egress writes `vendor_rejected` for a 429 and a
 * 5xx too, after which the sign-in is as good as before. A VM older than `renewals` says no more than that code, so there
 * the calls alone decide. Pure.
 */
export function pausedSignIn<R extends Pick<StackReportAccount, "login">>(
  report: R | null,
  paused: boolean,
  calls: { readonly ok: number | null; readonly auth: number | null } | null,
): R | null {
  const login = report?.login;
  if (report === null || !paused || login === null || login === undefined || login.by !== "relay" || login.state !== "signed_in") return report;
  const exchangeRefused = login.failures > 0 && login.renewals?.at(-1)?.result === "refused";
  const auth = calls?.auth ?? null;
  const callRefused = auth !== null && auth > (calls?.ok ?? 0) && auth >= (login.last_ok_hour_ms === null ? 0 : login.last_ok_hour_ms + HOUR_MS);
  return exchangeRefused || callRefused ? { ...report, login: { ...login, state: "needed" } } : report;
}

/**
 * Canonical sealed-credential expiry state of one account (Root Fix 1D): read by every panel (`accountStateOf`,
 * `credentialIssues`) and by the owner-only credential expiry watch (`credential-expiry-watch.ts`).
 *
 * - `none`: no report, no sealed credential, or non-finite/negative `expires_at_s`.
 * - `non_expiring`: sealed credential with `expires_at_s === null` (API key).
 * - `fresh`: `expires_at_ms > nowMs + CREDENTIAL_EXPIRING_LEAD_MS` (more than 2 hours left).
 * - `expiring`: within `CREDENTIAL_EXPIRING_LEAD_MS` (2 hours) of expiry (`in_grace: false`), whoever renews; OR past
 *   `expires_at` within `RENEWED_IN_VM_GRACE_MS` (15 min) while an in-VM renewal is in flight (`in_grace: true`,
 *   `remaining_ms: 0`). The grace only delays calling it `expired` — it never hides `expiring`.
 * - `expired`: `expires_at_ms <= nowMs` and either no in-VM renewal is in flight or `RENEWED_IN_VM_GRACE_MS` has elapsed.
 */
export type CredentialState =
  | { readonly status: "none" }
  | { readonly status: "non_expiring" }
  | { readonly status: "fresh"; readonly expires_at_ms: number; readonly remaining_ms: number }
  | { readonly status: "expiring"; readonly expires_at_ms: number; readonly remaining_ms: number; readonly in_grace: boolean }
  | { readonly status: "expired"; readonly expires_at_ms: number };

/** Single pure owner of an account's sealed-credential expiry state (`CredentialState`). */
export function credentialStateOf(
  report: Pick<StackReportAccount, "sealed" | "login"> | null,
  nowMs: number,
  rememberedVersion: number | null = null,
): CredentialState {
  const sealed = report?.sealed ?? null;
  if (report === null || sealed === null) return { status: "none" };
  if (sealed.expires_at_s === null) return { status: "non_expiring" };
  if (typeof sealed.expires_at_s !== "number" || !Number.isFinite(sealed.expires_at_s) || sealed.expires_at_s < 0) {
    return { status: "none" };
  }
  const endsMs = sealed.expires_at_s * 1000;
  if (endsMs <= nowMs) {
    if (renewalInFlight(report, rememberedVersion) && nowMs < endsMs + RENEWED_IN_VM_GRACE_MS) {
      return { status: "expiring", expires_at_ms: endsMs, remaining_ms: 0, in_grace: true };
    }
    return { status: "expired", expires_at_ms: endsMs };
  }
  const remainingMs = endsMs - nowMs;
  if (remainingMs <= CREDENTIAL_EXPIRING_LEAD_MS) {
    return { status: "expiring", expires_at_ms: endsMs, remaining_ms: remainingMs, in_grace: false };
  }
  return { status: "fresh", expires_at_ms: endsMs, remaining_ms: remainingMs };
}

/**
 * When an account's sealed credential ends if `credentialStateOf` reads `expiring` or `expired`, else null.
 * Shows 2 hours ahead of `expires_at` (`CREDENTIAL_EXPIRING_LEAD_MS`) whoever renews; `RENEWED_IN_VM_GRACE_MS` only
 * delays `expired` while an in-VM renewal is in flight (`credentialStateOf`).
 */
export function credentialEndingMs(report: Pick<StackReportAccount, "sealed" | "login">, nowMs: number, rememberedVersion: number | null = null): number | null {
  const state = credentialStateOf(report, nowMs, rememberedVersion);
  return state.status === "expiring" || state.status === "expired" ? state.expires_at_ms : null;
}

/**
 * The classes that count as an account's failures for `failing`: the vendor's or the network's answers. Left out with
 * `client_error` and `gray_ended` (S46): what no vendor answered for the account (`relay_refused`, `cooling`,
 * `egress_limit`, the container closing first, `relay_closed`) and the rows of no account.
 */
export const FAILURE_CLASSES: ReadonlySet<StackAttemptClass> = new Set<StackAttemptClass>([
  "stream_error",
  "vendor_reset",
  "auth",
  "forbidden",
  "billing",
  "restricted",
  "account_block",
  "window_exhausted",
  "rate_limit",
  "overloaded",
  "unavailable",
  "vendor_5xx",
  "challenge",
  "connect",
  "proxy",
]);

/** An account's attempts by class over the two windows the states read. */
export interface AttemptCounts {
  /** The last 15 minutes (`proxy_failing`). */
  readonly quarter: ReadonlyMap<string, number>;
  /** The last hour (`failing`). */
  readonly hour: ReadonlyMap<string, number>;
}

export const NO_ATTEMPTS: AttemptCounts = { quarter: new Map(), hour: new Map() };

export interface StateInput {
  readonly status: "active" | "paused";
  /** The account's object in the latest report, or null when that report did not list it (or none came). */
  readonly report: StackReportAccount | null;
  /** When the console took the report the account's state is from. */
  readonly reportedMs: number | null;
  /** Why the VM had no configuration, from its latest report. */
  readonly absent: StackReport["config"]["absent"];
  readonly attempts: AttemptCounts;
  readonly nowMs: number;
  /**
   * The sealed version under which an earlier report showed the relay renewing the account in the VM
   * (`renewedInVmVersion`, kept by the console across boots); null or absent when none did (`credentialEndingMs`).
   */
  readonly renewedInVmVersion?: number | null;
  /** Present for a database read, including an explicit null before the first report. */
  readonly current?: {
    readonly vmReportedMs: number | null;
    readonly clearGeneration: number;
    readonly credentialVersion: number;
    readonly enforcing: boolean;
  };
}

export interface AccountState {
  readonly state: StackAccountState;
  readonly reason: StackAccountStateReason;
  /** When a cool or a window ends (`at_limit`, `cooling`), or the credential (`credential_expiring`); else null. */
  readonly until_ms: number | null;
  /** The model a hold or a cool covers when it is one model's; null when it is the account's. */
  readonly model: string | null;
  /** When the console took the report the state is from; the panel says "as of" when it is over 3 minutes old. */
  readonly as_of_ms: number | null;
}

const WAITING: ReadonlySet<string> = new Set(STACK_WAITING_EXCLUSIONS);

/**
 * The S46 states in which an account serves no call of a model until something changes that is not the clock: not
 * served by the VM (an exclusion, an account the VM's latest report does not list, a refused configuration), waiting
 * for its credential, paused, or held (an enforced hold has no end). Every other state serves, or will by itself:
 * `at_limit` and `cooling` end at their times, `proxy_failing` and `failing` pass with the failures. An expired
 * credential alone never withdraws the mapping.
 */
export const STACK_UNSERVING_STATES: ReadonlySet<StackAccountState> = new Set<StackAccountState>(["not_served", "waiting_credential", "paused", "held"]);

export const activeCooling = (e: StackReportCooling, nowMs: number): boolean => !e.observed && (e.until_minute_ms === null || e.until_minute_ms > nowMs);

/**
 * Whether a vendor rate-limit window describes a model-family limit rather than an account-wide quota
 * (mirrors egress `stackWindow.modelWindow`): Anthropic's `7d_oi` window, or `unified` when its
 * `representative-claim` is `seven_day_overage_included`.
 */
export function isModelWindow(w: Pick<StackReportWindow, "key" | "claim">): boolean {
  return w.key === "7d_oi" || (w.key === "unified" && w.claim === "seven_day_overage_included");
}
const byModel = (a: StackReportCooling, b: StackReportCooling): number => ((a.model ?? "") < (b.model ?? "") ? -1 : (a.model ?? "") > (b.model ?? "") ? 1 : 0);
const sum = (counts: ReadonlyMap<string, number>, classes: Iterable<string>): number => {
  let n = 0;
  for (const c of classes) n += counts.get(c) ?? 0;
  return n;
};

/** The entries of one scope to show: the account-wide ones, else those of the first model. */
function scoped(entries: readonly StackReportCooling[]): readonly StackReportCooling[] {
  const wide = entries.filter((e) => e.model === null);
  if (wide.length > 0) return wide;
  const first = [...entries].sort(byModel)[0];
  return first === undefined ? [] : entries.filter((e) => e.model === first.model);
}

const latest = (values: readonly (number | null)[]): number | null => values.reduce<number | null>((m, v) => (v === null ? m : m === null ? v : Math.max(m, v)), null);

/** S46's one state of an account. */
export function accountStateOf(input: StateInput): AccountState {
  const { report, nowMs } = input;
  const as_of_ms = input.reportedMs;
  const of = (state: StackAccountState, reason: StackAccountStateReason, until_ms: number | null = null, model: string | null = null): AccountState => ({ state, reason, until_ms, model, as_of_ms });

  if (input.absent === "stack_config_refused") return of("not_served", "config_refused");
  if (report === null) return input.status === "paused" ? of("paused", "paused") : of("not_served", "not_reported");
  if (report.served === "excluded" && report.reason !== null) return WAITING.has(report.reason) ? of("waiting_credential", report.reason) : of("not_served", report.reason);
  if (report.sealed === null) return of("waiting_credential", "not_sealed");
  if (report.served === "paused" || input.status === "paused") return of("paused", "paused");

  const entries = report.cooling.filter((e) => activeCooling(e, nowMs));
  const holds = scoped(entries.filter((e) => e.kind === "hold"));
  if (holds.length > 0) return of("held", holds[0]!.class, null, holds[0]!.model);

  const cools = entries.filter((e) => e.kind === "cool");
  if (cools.some((e) => e.class === "proxy")) return of("proxy_failing", "proxy_failing");
  const windowCools = cools.filter((e) => e.class === "window_exhausted");
  const limited = report.windows.filter((w) => (w.resets_at_minute_ms === null || w.resets_at_minute_ms > nowMs) && (w.status === "rejected" || (w.used_percent ?? 0) >= 100));
  if (windowCools.length > 0 || limited.length > 0) {
    const accountLimited = limited.filter((w) => !isModelWindow(w));
    const wideWindowCools = windowCools.filter((e) => e.model === null);
    if (accountLimited.length > 0 || wideWindowCools.length > 0) {
      // An account-wide window or account-wide window cool limits the whole account; exclude model-family windows
      // and model-scoped cools so a longer model-family reset does not extend an account-wide limit's `until_ms`.
      const until = latest([...wideWindowCools.map((e) => e.until_minute_ms), ...accountLimited.map((w) => w.resets_at_minute_ms)]);
      const reason: StackAccountStateReason =
        wideWindowCools.length > 0 ? "window_exhausted" : accountLimited.some((w) => w.status === "rejected") ? "window_rejected" : "window_used_up";
      return of("at_limit", reason, until, null);
    }
    const shown = scoped(windowCools);
    if (shown.length > 0) {
      // Only model-scoped window cools (and optionally model-family windows, which do not name a model) are active:
      // preserve the first cooled model instead of clobbering `model` to null.
      return of("at_limit", "window_exhausted", latest(shown.map((e) => e.until_minute_ms)), shown[0]!.model);
    }
    const until = latest(limited.map((w) => w.resets_at_minute_ms));
    const reason: StackAccountStateReason = limited.some((w) => w.status === "rejected") ? "window_rejected" : "window_used_up";
    return of("at_limit", reason, until, null);
  }
  if (cools.length > 0) {
    const shown = scoped(cools);
    return of("cooling", shown[0]!.class, latest(shown.map((e) => e.until_minute_ms)), shown[0]!.model);
  }

  const quarter = input.attempts.quarter;
  if ((quarter.get("proxy") ?? 0) >= PROXY_FAILING_MIN && (quarter.get("ok") ?? 0) === 0) return of("proxy_failing", "proxy_failing");

  const cred = credentialStateOf(report, nowMs, input.renewedInVmVersion ?? null);
  if (cred.status === "expiring") return of("credential_expiring", "credential_expiring", cred.expires_at_ms);
  if (cred.status === "expired") return of("credential_expiring", "credential_expired", cred.expires_at_ms);

  const hour = input.attempts.hour;
  const failures = sum(hour, FAILURE_CLASSES);
  const counted = failures + (hour.get("ok") ?? 0);
  if (counted >= FAILING_MIN_ATTEMPTS && failures * 2 >= counted) return of("failing", "failing");
  return of("serving", "serving");
}

/**
 * The account's state for the calls of one upstream model (`model`: a stack mapping's `upstream_model`, the
 * `rewrite.model.to` egress keys an account × model entry by): `accountStateOf` with the account's own holds, cools
 * and account-wide windows plus that model's holds and cools; another model's entries and model-family windows
 * (`isModelWindow`, which do not name which model they belong to — only model-scoped cooling entries do) are left out,
 * as egress refuses the account for the other model only (S38 `scope`). The panel shows `accountStateOf`, which names
 * the first held or cooled model for the whole account; a relay stack's routes are covered and answered by this
 * (`stackRouteCovered`, `stackRouteAnswered`, `stackRouteAnswersForUptime`).
 */
export function accountStateFor(input: StateInput, model: string): AccountState {
  const report =
    input.report === null
      ? null
      : {
          ...input.report,
          cooling: input.report.cooling.filter((e) => e.model === null || e.model === model),
          windows: input.report.windows.filter((w) => !isModelWindow(w)),
        };
  return accountStateOf({ ...input, report });
}
