import { parsePlain } from "@gray/json";
import type { ReasoningEffortLevel } from "./sampling.ts";

/**
 * What Gray knows about a model besides its routes (crates/gray-gateway/src/model_metadata.rs
 * `ModelFacts`, the fields the model listings publish: `GET /v1/models`, the agent setup texts). Two
 * sources, in this order: an operator-reviewed metadata record (`model_records` with `source='operator'`),
 * then the reference catalog (frontend/src/catalog/openrouter-models.json), which gray-jobs bundles
 * (workers/jobs/src/model-reference.ts). Provider-proposed rows (`source='provider'`) never take effect
 * globally.
 *
 * The snapshot's writer works the facts out at each rebuild for the models its routes serve
 * (`SnapshotContent.modelFacts`), so the gateway answers its listings from the snapshot it already holds,
 * without the 1.3 MB catalog in its own bundle.
 */
export interface ModelFacts {
  readonly name: string | null;
  /** Unix seconds. */
  readonly created: number | null;
  readonly context_length: number | null;
  readonly max_output_tokens: number | null;
  readonly input_modalities: readonly string[];
  readonly output_modalities: readonly string[];
  /**
   * The sampling controls the model takes (`samplingOf` over the reference catalog's `supported_parameters`); absent
   * when the catalog lists none. The listings advertise only these (`GET /v1/models` `supported_parameters`).
   */
  readonly sampling?: readonly string[];
  /**
   * The reasoning effort levels the model supports (`reasoningLevelsOf` over the reference catalog's
   * `reasoning.supported_efforts`), in ascending order; absent when the model does not support effort-based reasoning.
   * Published on `GET /v1/models` as `supported_reasoning_levels` (alongside `"reasoning_effort"` in
   * `supported_parameters`) only when a live route proved `reasoning`.
   */
  readonly reasoning_levels?: readonly ReasoningEffortLevel[];
  /**
   * The reference catalog's listed maximum output where `max_output_tokens` sets it aside as the source's placeholder
   * (`@gray/snapshot/publisher` `referenceMaxOutput`); absent otherwise. Only `modelLimits`' `longestOutput` reads it,
   * so the hold's upper bound and a stack route's cap stay as listed; `modelFacts` never publishes it.
   */
  readonly listed_max_output_tokens?: number;
}

/** `ModelFacts` of one model, as the snapshot carries them (by model, in byte order). */
export interface SnapshotModelFacts extends ModelFacts {
  readonly model: string;
}

/** A stored metadata record (model_records.rs `ModelMetadata`). */
export interface ModelMetadata {
  readonly name: string;
  readonly context_length: number | null;
  readonly max_output_tokens: number | null;
  readonly input_modalities: readonly string[];
  readonly output_modalities: readonly string[];
}

const METADATA_FIELDS = new Set(["name", "context_length", "max_output_tokens", "input_modalities", "output_modalities"]);

/** A u64 as serde reads one: a non-negative integer (exact as a JSON number up to 2^53). */
function u64(v: unknown): number | null | undefined {
  if (v === null || v === undefined) return null;
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : undefined;
}

function strings(v: unknown): string[] | undefined {
  return Array.isArray(v) && v.every((s) => typeof s === "string") ? (v as string[]) : undefined;
}

/**
 * `ModelRecord::from_row`'s `serde_json::from_str(record)` into `ModelMetadata` (`deny_unknown_fields`,
 * `name` and both modality lists required, the token counts optional): null when the record does not
 * read that way, and the server skips such a row.
 */
export function parseModelRecord(text: string): ModelMetadata | null {
  let v: unknown;
  try {
    v = parsePlain(text);
  } catch {
    return null;
  }
  if (v === null || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  if (Object.keys(o).some((k) => !METADATA_FIELDS.has(k))) return null;
  const contextLength = u64(o.context_length);
  const maxOutput = u64(o.max_output_tokens);
  const input = strings(o.input_modalities);
  const output = strings(o.output_modalities);
  if (typeof o.name !== "string" || contextLength === undefined || maxOutput === undefined || input === undefined || output === undefined) return null;
  return { name: o.name, context_length: contextLength, max_output_tokens: maxOutput, input_modalities: input, output_modalities: output };
}

/**
 * A stored metadata record with who wrote it last (`model_records.source`: only `operator` records apply
 * globally; any other source, including legacy `provider` rows, is ignored).
 */
export interface StoredModelRecord {
  readonly metadata: ModelMetadata;
  readonly source: string;
}

/** Returns `record.metadata` only when an operator wrote it last; any other source is ignored. */
function approvedMetadata(record: StoredModelRecord | null): ModelMetadata | null {
  return record !== null && record.source === "operator" ? record.metadata : null;
}

/**
 * `model_metadata::facts`: an operator record's statements, completed by the reference catalog's (its window and
 * maximum output where the record states none, its release time); null when neither trusted source knows the
 * model. Legacy or unreviewed `source !== "operator"` records are ignored.
 */
export function modelFacts(reference: ModelFacts | null, record: StoredModelRecord | null): ModelFacts | null {
  const approved = approvedMetadata(record);
  if (reference === null && approved === null) return null;
  const base: ModelFacts = reference ?? { name: null, created: null, context_length: null, max_output_tokens: null, input_modalities: [], output_modalities: [] };
  if (approved === null) {
    if (base.listed_max_output_tokens === undefined) return base;
    const { listed_max_output_tokens: _listed, ...stated } = base;
    return stated;
  }
  return {
    name: approved.name,
    created: base.created,
    // An operator record states no parameters: the reference catalog's stand.
    ...(base.sampling === undefined ? {} : { sampling: base.sampling }),
    ...(base.reasoning_levels === undefined ? {} : { reasoning_levels: base.reasoning_levels }),
    context_length: approved.context_length ?? base.context_length,
    max_output_tokens: approved.max_output_tokens ?? base.max_output_tokens,
    input_modalities: approved.input_modalities,
    output_modalities: approved.output_modalities,
  };
}

/**
 * What bounds one request to a model (model_metadata.rs `ModelLimits`), each null where no source states
 * it: its context window, the maximum output a request that states no limit is sent with (and held for),
 * and the longest output such a request may be sent with at most.
 */
export interface ModelLimits {
  readonly window: number | null;
  readonly maxOutput: number | null;
  readonly longestOutput: number | null;
  /** Input token threshold above which the vendor applies long-context tiered pricing (from catalog overrides); omitted/null when flat. */
  readonly longContextThreshold?: number | null;
}

/** `ModelLimits` of one model, as the snapshot carries them (by model, in byte order). */
export interface SnapshotModelLimits extends ModelLimits {
  readonly model: string;
}

/**
 * `model_metadata::limits`: the limits stated by the reference catalog (`reference`) and an operator-reviewed
 * stored record (`source === "operator"`). Unreviewed `source !== "operator"` rows (including legacy
 * `provider` rows) are ignored completely so no workspace can truncate `maxOutput` or inflate `window` /
 * `longestOutput` globally.
 */
export function modelLimits(reference: ModelFacts | null, record: StoredModelRecord | null): ModelLimits {
  const approved = approvedMetadata(record);
  const reviewed = (catalog: number | null, recorded: (m: ModelMetadata) => number | null): number | null => {
    const stated = [catalog, approved === null ? null : recorded(approved)].filter((n): n is number => n !== null);
    return stated.length === 0 ? null : Math.max(...stated);
  };
  const referenceMax = reference?.max_output_tokens ?? null;
  return {
    window: reviewed(reference?.context_length ?? null, (m) => m.context_length),
    maxOutput: approved?.max_output_tokens ?? referenceMax,
    // The listed value, a placeholder included: the hold's upper bound never falls below what the catalog lists.
    longestOutput: reviewed(reference?.listed_max_output_tokens ?? referenceMax, (m) => m.max_output_tokens),
  };
}

/** Whether no source states any of `limits`: the model is one no source states limits for. */
export function noLimits(limits: ModelLimits): boolean {
  return limits.window === null && limits.maxOutput === null && limits.longestOutput === null;
}
