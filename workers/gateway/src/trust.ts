import type { GatewayConfig } from "@gray/config/gateway";
import { type Json, parseStrict } from "@gray/json";
import { type InspectionResult, OutputObserver, RegexEngineUnavailable, SCHEMA_COMPILE_RATE_DEFAULT, type SchemaCompileRate, type StreamCheck, TrustPolicy, answerContract, configureTrust, outputCheck } from "@gray/trust/workerd";
import { type AnswerChecks, type OutputCheck, type Protocol, type ToolCallCheck, UNCOUNTED_CHECKS } from "@gray/protocol";
import { type AnswerInspector, type FragmentUse, GateCapacity, type GateAnswer, type GateRequest, type GateVerdict, type StreamInspector, type ToolGate } from "./gate.ts";

/**
 * The production tool gate: @gray/trust's policy behind the gateway's `ToolGate` (gate.ts;
 * docs/cloudflare-native/trust.md section 2). The policy is the TRUST_POLICY var, the same JSON
 * document as the server's GRAY_TRUST_POLICY_FILE (crates/gray-gateway/src/config/mod.rs:460);
 * unset it is `{}`: tools authorised by the request's own declarations, no secret markers. The gate
 * observes only (owner, 2026-11-17): it records what it finds and refuses, holds or rewrites nothing
 * (audit mode; a document naming `mode` is refused). It is compiled once per isolate (and again only
 * when the var changes), and the gate's tunables (TRUST_*) are set before. The TEE lane's entry builds
 * its gate here too (lane/deps.ts).
 *
 * This module imports `@gray/trust/workerd`, which hands the regex engine its wasm module at import
 * time: Worker code only (index.ts). Tests that are not about the gate use `PASS_THROUGH`.
 */

function verdict(result: InspectionResult): GateVerdict {
  if (!result.ok) return { ok: false, violation: result.violation };
  return { ok: true, violations: result.inspection.violations, passed: result.inspection.passed };
}

/** Both inspections of one request, their findings together; the first refusal wins. */
export function combined(a: GateVerdict, b: GateVerdict): GateVerdict {
  if (!a.ok) return a;
  if (!b.ok) return b;
  return { ok: true, violations: [...a.violations, ...b.violations], passed: [...a.passed, ...b.passed] };
}

/**
 * The answer checks only classify (docs/error-rates.md, r14): one that throws leaves the answer as the gate decided it
 * and is not counted, save an output check the regex engine could not decide (a schema's pattern), which is `unknown`
 * as @gray/trust's own output check says it.
 */
function toolCallOf(read: () => ToolCallCheck | null): ToolCallCheck | null {
  try {
    return read();
  } catch {
    return null;
  }
}

function outputOf(read: () => OutputCheck | null): OutputCheck | null {
  try {
    return read();
  } catch (error) {
    return failedOutput(error);
  }
}

function failedOutput(error: unknown): OutputCheck | null {
  return error instanceof RegexEngineUnavailable ? "unknown" : null;
}

class TrustInspector implements StreamInspector {
  private readonly check: StreamCheck;
  /** The stream's structured output check, fed what the gate observes; null in mode off, where nothing is counted. */
  private readonly output: OutputObserver | null;
  /** The output observer threw while it was fed: its value from then on (`failedOutput`). */
  private outputFailed: { readonly value: OutputCheck | null } | null = null;

  constructor(check: StreamCheck, output: OutputObserver | null) {
    this.check = check;
    this.output = output;
  }

  get holdsToolCalls(): boolean {
    return this.check.holdsToolCalls;
  }

  observe(events: Parameters<StreamCheck["observe"]>[0]): GateVerdict {
    // The output check hears every event the gate observes, a frame the gate then refuses included.
    if (this.output !== null && this.outputFailed === null) {
      try {
        this.output.observe(events);
      } catch (error) {
        this.outputFailed = { value: failedOutput(error) };
      }
    }
    return verdict(this.check.observe(events));
  }

  releasable(): boolean {
    return this.check.releasable();
  }

  finish(): GateVerdict {
    return verdict(this.check.finish());
  }

  fragmentRepairs(): ReadonlySet<bigint> {
    return this.check.fragmentRepairs();
  }

  /**
   * What the stream check keeps of the stream and what the output observer keeps of its text, which it keeps only for a
   * request that asked for structured output (0 otherwise, and none in mode off): the relay weighs both with the frames
   * it holds (relay.ts `streamWeight`; review r14 output-class finding 6).
   */
  retainedBytes(): number {
    return this.check.retainedBytes() + (this.output?.retainedBytes() ?? 0);
  }

  checks(finished: boolean): AnswerChecks {
    const output = this.output;
    if (output === null) return UNCOUNTED_CHECKS;
    return {
      toolCallCheck: toolCallOf(() => this.check.toolCallCheck(finished)),
      outputCheck: this.outputFailed !== null ? this.outputFailed.value : outputOf(() => output.finish()),
    };
  }
}

/** The gate of one compiled policy. */
export class TrustGate implements ToolGate {
  private readonly policy: TrustPolicy;

  constructor(policy: TrustPolicy) {
    this.policy = policy;
  }

  get mode(): string {
    return this.policy.mode;
  }

  inspectRequest(request: GateRequest, opaque: boolean): GateVerdict {
    // A body whose conversation Gray did not read cannot pass a search for secret markers in it.
    // Rust reads every body whole, so the case is the CF gateway's own (tiers B and C); the gate's
    // own rule for a request without its native body gives the code (`trust_opaque_tool_payload`).
    if (opaque && this.policy.config.secretDenyMarkers.length > 0) {
      const opaqueVerdict = verdict(this.policy.decision("trust_opaque_tool_payload", []));
      if (!opaqueVerdict.ok) return opaqueVerdict;
      const rest = this.inspect(request);
      return combined(opaqueVerdict, rest);
    }
    return this.inspect(request);
  }

  private inspect(request: GateRequest): GateVerdict {
    try {
      return verdict(this.policy.inspectRequest(request));
    } catch (error) {
      if (error instanceof RegexEngineUnavailable) throw new GateCapacity(error.message);
      throw error;
    }
  }

  contract(request: GateRequest): GateRequest {
    return answerContract(request);
  }

  holdsToolCalls(request: GateRequest): boolean {
    return this.policy.requiresBufferedStream(request.request);
  }

  stream(contract: GateRequest, answerLimit: number, gated: boolean, fragments: FragmentUse = "forwarded"): StreamInspector {
    const check = this.policy.streamCheck(contract, answerLimit, gated ? { gated: true, fragments } : { fragments });
    // The output check is made from the request as the gate keeps it, the one sent upstream (a translated request's
    // upstream contract, inference.ts `prepare`); in mode off nothing is counted (docs/error-rates.md).
    return new TrustInspector(check, this.policy.mode === "off" ? null : new OutputObserver(contract));
  }

  answer(contract: GateRequest, protocol: Protocol, answerLimit: number): AnswerInspector | null {
    return this.policy.answerCheck(contract, protocol, answerLimit);
  }

  inspectResponse(contract: GateRequest, answer: { readonly protocol: GateRequest["request"]["protocol"]; readonly body: Parameters<TrustPolicy["inspectResponse"]>[1]["body"] }, answerLimit: number): GateVerdict {
    return verdict(this.policy.inspectResponse(contract, answer, answerLimit));
  }

  /** `answer.textCut`: the projection cut a text of it, which the output check reads as `unknown` (@gray/trust `OutputAnswer`). */
  responseChecks(contract: GateRequest, answer: GateAnswer): AnswerChecks {
    if (this.policy.mode === "off") return UNCOUNTED_CHECKS;
    return {
      toolCallCheck: toolCallOf(() => this.policy.responseToolCallCheck(contract, answer)),
      outputCheck: outputOf(() => outputCheck(contract, answer)),
    };
  }
}

let compiled: { readonly key: string; readonly gate: TrustGate } | null = null;

/**
 * The isolate's gate for `cfg`. Throws the policy's TrustConfigError when TRUST_POLICY is not a
 * policy the server would read, so a bad var fails every request rather than serving without it.
 */
export function trustGate(cfg: GatewayConfig): TrustGate {
  const key = JSON.stringify([cfg.trustPolicy, cfg.trustRegexCompileMaxBytes, cfg.trustSchemaCompileBudgetMs, cfg.trustSchemaCacheSubschemas, cfg.trustVerdictCacheKeyUnits]);
  if (compiled !== null && compiled.key === key) return compiled.gate;
  configure(cfg, SCHEMA_COMPILE_RATE_DEFAULT);
  const gate = new TrustGate(TrustPolicy.fromJson(parseStrict(cfg.trustPolicy)));
  compiled = { key, gate };
  return gate;
}

function configure(cfg: GatewayConfig, schemaCompileRate: SchemaCompileRate | null): void {
  configureTrust({
    regexCompileMaxBytes: cfg.trustRegexCompileMaxBytes,
    schemaCompileBudgetMs: cfg.trustSchemaCompileBudgetMs,
    schemaCacheSubschemas: cfg.trustSchemaCacheSubschemas,
    verdictCacheKeyUnits: cfg.trustVerdictCacheKeyUnits,
    schemaCompileRate,
  });
}

/**
 * Test-only: the gate of `document` read by @gray/trust's test-only constructor (`TrustPolicy.withTestMode`: a `mode`
 * member, `enforce` when it names none), with `cfg`'s tunables. Production never runs another mode than the observing
 * one `trustGate` reads (owner, 2026-11-17); the tests of enforce and off build their gate here.
 */
export function testTrustGate(cfg: GatewayConfig, document: Json): TrustGate {
  configure(cfg, null);
  // The isolate's cached gate was made under the tunables it was keyed by, which may be other than these.
  compiled = null;
  return new TrustGate(TrustPolicy.withTestMode(document));
}
