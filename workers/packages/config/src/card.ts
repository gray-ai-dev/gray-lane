import type { CrossCheck, SettingSpec, TextCrossCheck } from "./index.ts";
import { DEPOSIT_CONTRACT_MAX_MICROUSD, DEPOSIT_LEDGER_CHAIN_ID } from "./deposit.ts";

/**
 * Card top-ups via J-PAY (hosted redirect, Google Pay, Apple Pay): the Worker vars gray-console
 * and gray-jobs read. Defaults keep card top-ups dark-launched (`JPAY_ENABLED="off"`).
 */

export const JPAY_SWITCHES = ["off", "on"] as const;
export type JPaySwitch = (typeof JPAY_SWITCHES)[number];
/** Default per-merchant J-PAY channel bank code (`pay_bankcode`). */
export const JPAY_DEFAULT_BANKCODE = "901";
export const JPAY_HOSTED_PAY_TYPES = ["card", "apm"] as const;
export type JPayHostedPayType = (typeof JPAY_HOSTED_PAY_TYPES)[number];
export const JPAY_HOSTED_PAY_TYPE_MODES = ["card", "apm", "both"] as const;
export type JPayHostedPayTypeMode = (typeof JPAY_HOSTED_PAY_TYPE_MODES)[number];

/** Floor for configurable minimum card order in micro-USD ($1.00). */
export const JPAY_MIN_ORDER_FLOOR_MICROUSD = 1_000_000;
/** Minimum single card order in micro-USD ($5.00, owner decision 2026-11-30). */
export const JPAY_DEFAULT_MIN_ORDER_MICROUSD = 5_000_000;
/** Maximum single card order in micro-USD ($10,000, aligned with GrayCredit.caps().maxMintAmount). */
export const JPAY_CONTRACT_MAX_ORDER_MICROUSD = DEPOSIT_CONTRACT_MAX_MICROUSD;
/** Default outbound J-PAY HTTP timeout in milliseconds across console and signer Workers. */
export const JPAY_DEFAULT_TIMEOUT_MS = 10_000;

const HOST_SUFFIX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const ISO2_COUNTRY = /^[A-Z]{2}$/;
const JPAY_BANKCODE_PATTERN = /^[0-9A-Za-z_-]{1,32}$/;
const CARD_SOURCE = "J-PAY card top-ups architecture and owner sign-off (2026-11-30).";

function bankCodeProblem(value: string): string | null {
  const trimmed = value.trim();
  if (!JPAY_BANKCODE_PATTERN.test(trimmed)) {
    return "must be a 1 to 32 character J-PAY channel code (letters, digits, _ or -)";
  }
  return null;
}

function httpsBaseUrlProblem(value: string): string | null {
  if (value === "") return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return "is not a valid URL";
  }
  if (url.protocol !== "https:") return "must use https://";
  if (url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") {
    return "must not include credentials, query, or fragment";
  }
  return null;
}

function redirectHostSuffixesProblem(value: string): string | null {
  if (value.trim() === "") return "must list at least one allowed redirect host suffix (e.g. j-pay.net)";
  for (const raw of value.split(",")) {
    const item = raw.trim().toLowerCase();
    if (!HOST_SUFFIX.test(item)) return `${JSON.stringify(item)} is not a valid lowercase DNS suffix`;
  }
  return null;
}

function blockedCountriesProblem(value: string): string | null {
  if (value.trim() === "") return null;
  for (const raw of value.split(",")) {
    const item = raw.trim();
    if (!ISO2_COUNTRY.test(item)) return `${JSON.stringify(item)} is not an uppercase ISO-3166-1 alpha-2 country code`;
  }
  return null;
}

/** Parses `JPAY_ALLOWED_REDIRECT_HOSTS` into normalized lowercase host suffixes. */
export function parseJPayRedirectHosts(value: string): string[] {
  return value
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s !== "");
}

/** Parses `JPAY_BLOCKED_COUNTRIES` into a Set of uppercase ISO-2 codes. */
export function parseJPayBlockedCountries(value: string): Set<string> {
  return new Set(
    value
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s !== ""),
  );
}

/** The rows; index.ts appends them to SETTINGS. */
export function cardSettings(): readonly SettingSpec[] {
  return [
    {
      name: "JPAY_ENABLED",
      key: "jpayEnabled",
      workers: ["console", "jobs"],
      type: "enum",
      values: JPAY_SWITCHES,
      default: "off",
      source: `${CARD_SOURCE} Dark-launched off until production KYB, credentials, and treasury backing are live.`,
      doc: "Enables J-PAY card top-up routes in gray-console and card mint polling in gray-jobs (`on` or `off`).",
    },
    {
      name: "JPAY_API_BASE_URL",
      key: "jpayApiBaseUrl",
      workers: ["console"],
      type: "text",
      default: "",
      textCheck: httpsBaseUrlProblem,
      source: `${CARD_SOURCE} Sandbox is https://sandbox.j-pay.net; production uses the live J-PAY HTTPS gateway base URL.`,
      doc: "Base HTTPS URL for J-PAY API requests (`/pay_index`, `/pay/trade/query`, `/pay/trade/refund`, `/pay/trade/refundQuery`). Required when JPAY_ENABLED=on.",
    },
    {
      name: "JPAY_ALLOWED_REDIRECT_HOSTS",
      key: "jpayAllowedRedirectHosts",
      workers: ["console"],
      type: "text",
      default: "j-pay.net",
      textCheck: redirectHostSuffixesProblem,
      source: `${CARD_SOURCE} Phase 0 sandbox probe verified hosted checkout redirects land on sandbox.j-pay.net and dev.j-pay.net.`,
      doc: "Comma-separated lowercase DNS suffixes allowlisted for J-PAY hosted checkout redirect URLs.",
    },
    {
      name: "JPAY_BANKCODE",
      key: "jpayBankcode",
      workers: ["console"],
      type: "text",
      default: JPAY_DEFAULT_BANKCODE,
      textCheck: bankCodeProblem,
      source: `${CARD_SOURCE} Live sandbox verification (2026-12-01) confirmed bank code 901 works for card and APM while J-PAY docs note channel codes are per-merchant.`,
      doc: "J-PAY channel bank code sent as `pay_bankcode` on `POST /pay_index` (defaults to `901`).",
    },
    {
      name: "JPAY_MERCHANT_URL",
      key: "jpayMerchantUrl",
      workers: ["console"],
      type: "text",
      default: "",
      textCheck: httpsBaseUrlProblem,
      source: `${CARD_SOURCE} Live sandbox verification (2026-12-01) confirmed pay_url is required on POST /pay_index; empty falls back to console ORIGIN.`,
      doc: "Optional HTTPS merchant website URL sent as `pay_url` on `POST /pay_index`; defaults to console `ORIGIN` when empty.",
    },
    {
      name: "JPAY_HOSTED_PAY_TYPE",
      key: "jpayHostedPayType",
      workers: ["console"],
      type: "enum",
      values: JPAY_HOSTED_PAY_TYPE_MODES,
      default: "card",
      source: `${CARD_SOURCE} Hosted checkout mode: card submits standard card checkout; apm enables J-PAY APM wallets (WeChat Pay, Alipay, and J-PAY's hosted wallet selector); both exposes card and APM methods concurrently on Credits.`,
      doc: "Hosted checkout payment types enabled for `hosted_redirect` orders (`card`, `apm`, or `both`).",
    },
    {
      name: "JPAY_GOOGLE_PAY_ENABLED",
      key: "jpayGooglePayEnabled",
      workers: ["console"],
      type: "enum",
      values: JPAY_SWITCHES,
      default: "off",
      source: `${CARD_SOURCE} Phase 0 sandbox probe showed direct Google Pay endpoint 404 while hosted checkout works; gated independently.`,
      doc: "Enables the `google_pay` capture mode on `POST /api/v1/card-orders` when `JPAY_ENABLED=on`.",
    },
    {
      name: "JPAY_APPLE_PAY_ENABLED",
      key: "jpayApplePayEnabled",
      workers: ["console"],
      type: "enum",
      values: JPAY_SWITCHES,
      default: "off",
      source: `${CARD_SOURCE} Phase 0 sandbox probe showed ` + "`pay_method=applepay`" + " returns a sandbox stub; gated independently until production APM is verified.",
      doc: "Enables the `apple_pay` capture mode on `POST /api/v1/card-orders` when `JPAY_ENABLED=on`.",
    },
    {
      name: "JPAY_CHARGEBACK_FREEZE_KEYS",
      key: "jpayChargebackFreezeKeys",
      workers: ["console"],
      type: "enum",
      values: JPAY_SWITCHES,
      default: "on",
      source: `${CARD_SOURCE} Owner decision #3: freeze active workspace API keys immediately alongside V2 chargeback debit clawback.`,
      doc: "When `on`, a verified post-mint chargeback/Ethoca/RDR dispute reversibly freezes active API keys in the workspace immediately.",
    },
    {
      name: "JPAY_MIN_ORDER_MICROUSD",
      key: "jpayMinOrderMicrousd",
      workers: ["console"],
      type: "int",
      default: String(JPAY_DEFAULT_MIN_ORDER_MICROUSD),
      min: JPAY_MIN_ORDER_FLOOR_MICROUSD,
      max: JPAY_CONTRACT_MAX_ORDER_MICROUSD,
      source: `${CARD_SOURCE} Owner decision #4: $5.00 USD minimum card top-up (micro-USD, exact cents).`,
      doc: "Minimum single card top-up amount in micro-USD.",
    },
    {
      name: "JPAY_MAX_ORDER_MICROUSD",
      key: "jpayMaxOrderMicrousd",
      workers: ["console"],
      type: "int",
      default: String(JPAY_CONTRACT_MAX_ORDER_MICROUSD),
      min: JPAY_MIN_ORDER_FLOOR_MICROUSD,
      max: JPAY_CONTRACT_MAX_ORDER_MICROUSD,
      source: `${CARD_SOURCE} Owner decision #4: up to $10,000 USD per order, bounded by GrayCredit.caps().maxMintAmount.`,
      doc: "Maximum single card top-up amount in micro-USD (at most GrayCredit.caps().maxMintAmount).",
    },
    {
      name: "JPAY_WORKSPACE_DAILY_MICROUSD",
      key: "jpayWorkspaceDailyMicrousd",
      workers: ["console"],
      type: "int",
      default: String(JPAY_CONTRACT_MAX_ORDER_MICROUSD),
      min: 1_000_000,
      max: 100_000_000_000,
      source: `${CARD_SOURCE} Owner decision #4: per-workspace 24-hour fiat velocity cap, configurable up to $100,000.`,
      doc: "Maximum total non-failed/non-expired card order volume per workspace over a rolling 24-hour window, in micro-USD.",
    },
    {
      name: "JPAY_GLOBAL_DAILY_MICROUSD",
      key: "jpayGlobalDailyMicrousd",
      workers: ["console"],
      type: "int",
      default: "100000000000",
      min: 1_000_000,
      max: 10_000_000_000_000,
      source: `${CARD_SOURCE} Platform-wide rolling 24-hour card fiat ceiling for gradual rollout and reserve management.`,
      doc: "Maximum platform-wide non-failed/non-expired card order volume over a rolling 24-hour window, in micro-USD.",
    },
    {
      name: "JPAY_MAX_OPEN_ORDERS_PER_WORKSPACE",
      key: "jpayMaxOpenOrdersPerWorkspace",
      workers: ["console"],
      type: "int",
      default: "5",
      min: 1,
      max: 50,
      source: `${CARD_SOURCE} Bounds concurrent draft/submitting/awaiting_action/processing orders per workspace to prevent query amplification.`,
      doc: "Maximum concurrent open card orders allowed per workspace.",
    },
    {
      name: "JPAY_TIMEOUT_MS",
      key: "jpayTimeoutMs",
      workers: ["console"],
      type: "int",
      default: "10000",
      min: 1_000,
      max: 30_000,
      source: `${CARD_SOURCE} Bounded below Cloudflare Worker subrequest wall-clock ceilings while accommodating cross-border J-PAY calls.`,
      doc: "Outbound HTTP timeout in milliseconds for J-PAY API requests.",
    },
    {
      name: "JPAY_DRAFT_TTL_SECONDS",
      key: "jpayDraftTtlSeconds",
      workers: ["console"],
      type: "int",
      default: "3600",
      min: 60,
      max: 86_400,
      source: `${CARD_SOURCE} Unsubmitted draft orders expire to expired_unsubmitted without ever calling J-PAY.`,
      doc: "Age in seconds after which a `draft` card order expires to `expired_unsubmitted`.",
    },
    {
      name: "JPAY_ORDER_TTL_SECONDS",
      key: "jpayOrderTtlSeconds",
      workers: ["console"],
      type: "int",
      default: "86400",
      min: 300,
      max: 604_800,
      source: `${CARD_SOURCE} Reconciler polls awaiting_action/processing orders with exponential backoff up to 24 hours before marking expired.`,
      doc: "Age in seconds after which an unpaid submitted card order transitions to `expired`.",
    },
    {
      name: "JPAY_RECONCILE_BATCH",
      key: "jpayReconcileBatch",
      workers: ["console"],
      type: "int",
      default: "25",
      min: 1,
      max: 200,
      source: `${CARD_SOURCE} Bounds J-PAY outbound queries per minute-cron pass so reconciler ticks stay well under Worker execution limits.`,
      doc: "Maximum due card orders reconciled per scheduled pass.",
    },
    {
      name: "JPAY_BLOCKED_COUNTRIES",
      key: "jpayBlockedCountries",
      workers: ["console"],
      type: "text",
      default: "",
      textCheck: blockedCountriesProblem,
      source: `${CARD_SOURCE} Optional sanction/compliance blocklist checked against billing country and request.cf.country before calling J-PAY.`,
      doc: "Comma-separated uppercase ISO-3166-1 alpha-2 country codes blocked from creating card top-ups.",
    },
  ];
}

export const CARD_CROSS_CHECKS: readonly CrossCheck[] = [
  {
    workers: ["console"],
    names: ["JPAY_MIN_ORDER_MICROUSD", "JPAY_MAX_ORDER_MICROUSD"],
    check: (a, b) => (a <= b ? null : `${a} must be at most JPAY_MAX_ORDER_MICROUSD (${b})`),
    source: `${CARD_SOURCE} A minimum card order above the maximum would refuse every top-up.`,
  },
  {
    workers: ["console"],
    names: ["JPAY_MAX_ORDER_MICROUSD", "JPAY_WORKSPACE_DAILY_MICROUSD"],
    check: (a, b) => (a <= b ? null : `${a} must be at most JPAY_WORKSPACE_DAILY_MICROUSD (${b})`),
    source: `${CARD_SOURCE} A single-order limit above the workspace daily cap cannot be reached.`,
  },
  {
    workers: ["console"],
    names: ["JPAY_WORKSPACE_DAILY_MICROUSD", "JPAY_GLOBAL_DAILY_MICROUSD"],
    check: (a, b) => (a <= b ? null : `${a} must be at most JPAY_GLOBAL_DAILY_MICROUSD (${b})`),
    source: `${CARD_SOURCE} A single workspace's daily cap must not exceed the platform-wide daily ceiling.`,
  },
];

export const CARD_TEXT_CROSS_CHECKS: readonly TextCrossCheck[] = [
  {
    workers: ["console"],
    names: ["JPAY_ENABLED", "JPAY_API_BASE_URL"],
    check: (enabled, baseUrl) => (enabled !== "on" || baseUrl.trim() !== "" ? null : "needs JPAY_API_BASE_URL when JPAY_ENABLED=on"),
    source: `${CARD_SOURCE} Enabling J-PAY requires an explicit HTTPS gateway base URL.`,
  },
  {
    workers: ["console"],
    names: ["JPAY_API_BASE_URL", "DEPLOY_ENV"],
    check: (baseUrl, env) => {
      if (env !== "production" || baseUrl.trim() === "") return null;
      try {
        const host = new URL(baseUrl).hostname.toLowerCase();
        if (host.includes("sandbox") || host.startsWith("dev.")) {
          return `refuses sandbox/dev host ${host} when DEPLOY_ENV=production`;
        }
      } catch {
        return null;
      }
      return null;
    },
    source: `${CARD_SOURCE} Production must never point at J-PAY sandbox or dev hosts.`,
  },
];

/** Production safety rule mirroring depositLedgerProblem: card top-ups in production credit only on MegaETH mainnet (4326). */
export function cardLedgerProblem(worker: string, values: Readonly<Record<string, unknown>>): { name: string; message: string; names: [string, string] } | null {
  if (values.deployEnv !== "production" || values.jpayEnabled !== "on") return null;
  if (worker === "jobs") {
    return values.chainId === DEPOSIT_LEDGER_CHAIN_ID
      ? null
      : {
          name: "JPAY_ENABLED",
          names: ["JPAY_ENABLED", "CHAIN_ID"],
          message: `needs CHAIN_ID ${DEPOSIT_LEDGER_CHAIN_ID} in production: card top-ups credit only on the mainnet ledger (CHAIN_ID is ${String(values.chainId)})`,
        };
  }
  if (worker === "console") {
    const chain = values.creditChainId === "" ? (values.mossNetwork === "mainnet" ? DEPOSIT_LEDGER_CHAIN_ID : 6343) : Number(values.creditChainId);
    return chain === DEPOSIT_LEDGER_CHAIN_ID
      ? null
      : {
          name: "JPAY_ENABLED",
          names: ["JPAY_ENABLED", "CREDIT_CHAIN_ID"],
          message: `needs CREDIT_CHAIN_ID ${DEPOSIT_LEDGER_CHAIN_ID} in production: card top-ups credit only on the mainnet ledger`,
        };
  }
  return null;
}

export interface CardJobsConfig {
  readonly jpayEnabled: JPaySwitch;
}

export interface CardConsoleConfig extends CardJobsConfig {
  readonly jpayApiBaseUrl: string;
  readonly jpayAllowedRedirectHosts: string;
  readonly jpayBankcode: string;
  readonly jpayMerchantUrl: string;
  readonly jpayHostedPayType: JPayHostedPayTypeMode;
  readonly jpayGooglePayEnabled: JPaySwitch;
  readonly jpayApplePayEnabled: JPaySwitch;
  readonly jpayChargebackFreezeKeys: JPaySwitch;
  readonly jpayMinOrderMicrousd: number;
  readonly jpayMaxOrderMicrousd: number;
  readonly jpayWorkspaceDailyMicrousd: number;
  readonly jpayGlobalDailyMicrousd: number;
  readonly jpayMaxOpenOrdersPerWorkspace: number;
  readonly jpayTimeoutMs: number;
  readonly jpayDraftTtlSeconds: number;
  readonly jpayOrderTtlSeconds: number;
  readonly jpayReconcileBatch: number;
  readonly jpayBlockedCountries: string;
}

export function cardTopupsEnabled(config: Pick<CardConsoleConfig, "jpayEnabled" | "jpayApiBaseUrl">): boolean {
  return config.jpayEnabled === "on" && config.jpayApiBaseUrl.trim() !== "";
}

export interface CardSignerConfig {
  readonly jpayEnabled: JPaySwitch;
  readonly jpayApiBaseUrl: string;
  readonly jpayMaxOrderMicrousd: number;
}

export interface JPayCrossWorkerProblem {
  readonly setting: string;
  readonly message: string;
}

function normalizeBaseUrl(raw: string): string {
  return raw.trim().replace(/\/+$/, "").toLowerCase();
}

/**
 * Parses `gray-credit-signer`'s wrangler `vars` into a `CardSignerConfig` for cross-Worker checks.
 * Missing vars take the signer's defaults (`JPAY_ENABLED="off"`, `JPAY_API_BASE_URL=""`,
 * `JPAY_MAX_ORDER_MICRO=JPAY_CONTRACT_MAX_ORDER_MICROUSD`). `MinterDO` has no minimum-order var
 * because partial pre-mint disputes can resize a mint down to one cent.
 */
export function readCardSignerConfig(vars: Readonly<Record<string, unknown>>): {
  readonly config: CardSignerConfig;
  readonly problems: readonly JPayCrossWorkerProblem[];
} {
  const problems: JPayCrossWorkerProblem[] = [];
  const rawEnabled = vars.JPAY_ENABLED === undefined ? "off" : String(vars.JPAY_ENABLED);
  let jpayEnabled: JPaySwitch = "off";
  if (rawEnabled === "on" || rawEnabled === "off") {
    jpayEnabled = rawEnabled;
  } else {
    problems.push({
      setting: "JPAY_ENABLED",
      message: `gray-credit-signer JPAY_ENABLED is ${JSON.stringify(rawEnabled)}, expected "on" or "off"`,
    });
  }
  const jpayApiBaseUrl = vars.JPAY_API_BASE_URL === undefined ? "" : String(vars.JPAY_API_BASE_URL);
  let jpayMaxOrderMicrousd = JPAY_CONTRACT_MAX_ORDER_MICROUSD;
  if (vars.JPAY_MAX_ORDER_MICRO !== undefined) {
    const rawMax = String(vars.JPAY_MAX_ORDER_MICRO);
    if (/^[0-9]+$/.test(rawMax) && Number.isSafeInteger(Number(rawMax)) && Number(rawMax) > 0) {
      jpayMaxOrderMicrousd = Number(rawMax);
    } else {
      problems.push({
        setting: "JPAY_MAX_ORDER_MICRO",
        message: `gray-credit-signer JPAY_MAX_ORDER_MICRO is ${JSON.stringify(rawMax)}, not a positive whole number of micro-USD`,
      });
    }
  }
  return {
    config: { jpayEnabled, jpayApiBaseUrl, jpayMaxOrderMicrousd },
    problems,
  };
}

/**
 * Cross-Worker J-PAY configuration consistency check across `gray-console`, `gray-jobs`, and
 * `gray-credit-signer` (A23, R8). Permits staged rollouts where `jobs`/`signer` turn on before
 * `console` (and `console` turns off first), while rejecting any split where `console` accepts
 * orders that `jobs` or `signer` would refuse or query against a different gateway.
 */
export function checkJPayCrossWorkerConsistency(input: {
  readonly console: Pick<CardConsoleConfig, "jpayEnabled" | "jpayApiBaseUrl" | "jpayMaxOrderMicrousd">;
  readonly jobs: CardJobsConfig;
  readonly signer: CardSignerConfig;
}): readonly JPayCrossWorkerProblem[] {
  const problems: JPayCrossWorkerProblem[] = [];
  if (input.console.jpayEnabled === "on") {
    if (input.jobs.jpayEnabled !== "on") {
      problems.push({
        setting: "JPAY_ENABLED",
        message: "gray-console has JPAY_ENABLED=on while gray-jobs has JPAY_ENABLED=off; paid card orders would never be submitted for minting",
      });
    }
    if (input.signer.jpayEnabled !== "on") {
      problems.push({
        setting: "JPAY_ENABLED",
        message: "gray-console has JPAY_ENABLED=on while gray-credit-signer has JPAY_ENABLED=off; paid card orders would defer indefinitely",
      });
    }
  }
  const consoleBase = normalizeBaseUrl(input.console.jpayApiBaseUrl);
  const signerBase = normalizeBaseUrl(input.signer.jpayApiBaseUrl);
  if (input.console.jpayEnabled === "on" && signerBase === "") {
    problems.push({
      setting: "JPAY_API_BASE_URL",
      message: "gray-credit-signer needs JPAY_API_BASE_URL when gray-console has JPAY_ENABLED=on",
    });
  } else if (consoleBase !== "" && signerBase !== "" && consoleBase !== signerBase) {
    problems.push({
      setting: "JPAY_API_BASE_URL",
      message: `gray-console (${consoleBase}) and gray-credit-signer (${signerBase}) point at different J-PAY gateways`,
    });
  }
  if (input.signer.jpayMaxOrderMicrousd < input.console.jpayMaxOrderMicrousd) {
    problems.push({
      setting: "JPAY_MAX_ORDER_MICROUSD",
      message: `gray-credit-signer max (${input.signer.jpayMaxOrderMicrousd}) is below gray-console max (${input.console.jpayMaxOrderMicrousd})`,
    });
  }
  return problems;
}
