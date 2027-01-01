/**
 * @gray/protocol: request parsing, response and SSE stream decoding, usage and prompt units. The
 * TypeScript port of crates/gray-protocol, held to the Rust-generated conformance fixtures
 * (conformance/README.md, docs/cloudflare-native.md section 6.1). Pure code: no `cloudflare:*`
 * imports, so it runs in Node and in workerd.
 *
 * Rules that apply from the first line (section 6): a client body is never re-serialised with
 * JSON.parse/JSON.stringify; integers above 2^53 keep their exact value; limits count UTF-8 bytes.
 * JSON values, parsing and writing are @gray/json's.
 */

/** The package name; the skeleton's tests check that the module loads in Node and in workerd. */
export const PACKAGE = "@gray/protocol";

export {
  type CanonicalEvent,
  type FinishReason,
  type Protocol,
  type ProtocolErrorDetail,
  type StreamDefect,
  type Usage,
  PROTOCOLS,
  ProtocolError,
  streamDefect,
  ZERO_USAGE,
  isGeneration,
  isProtocol,
  protocolDebugName,
} from "./types.ts";
export { SSE_BUFFER_KEEP_BYTES, type SseEvent, SseDecoder, decodeUtf8, parseSseFrame } from "./sse.ts";
export { type JsonChange, type JsonPath, dropNullsInFrame, editJson, jsonPointer, jsonValueBytes, nullUsageIterations, replaceJsonValue, rewriteSseFrame, sseData } from "./sse-edit.ts";
export { REPAIR_COMPLETE_BYTES, REPAIR_SITE_BYTES, RepairSites } from "./repair.ts";
export {
  ProtocolStreamDecoder,
  RESPONSES_NON_CONTENT_METADATA_EVENTS,
  type ResponsesNonContentMetadataEvent,
  STREAM_CALL_BYTES,
  STREAM_FRAGMENT_BYTES,
  STREAM_ITEM_BYTES,
  argumentText,
  argumentValue,
  isKeepAlive,
  isResponsesNonContentMetadataEvent,
  mergeJson,
  parseStreamEvent,
  rawUsage,
  responsesArgumentSite,
  responsesCompleteCall,
} from "./stream.ts";
export { statedTools, toolRunner, toolType } from "./tool-runner.ts";
export { geminiBlockFinish, mapFinish } from "./finish.ts";
export { GeminiRefusal, geminiBlockReason, isGeminiRefusal } from "./refusal.ts";
export { AnswerEnd, type AnswerEndFailure, type AnswerEndReason, GEMINI_ACCOUNT_LIMITED, UNFINISHED_EMPTY, unfinished } from "./answer-end.ts";
export {
  SERVER_TOOL_INPUT_TOKENS_PER_USE,
  DEFAULT_UNBOUNDED_TOOL_USES,
  HOSTED_TOOL_NAMES,
  NO_PRICING_FEATURES,
  SERVICE_TIER_NAMES,
  StreamBillingObserver,
  attachHostedToolCallsToRawUsage,
  extractBufferedBillingMeta,
  extractPricingFeatures,
  isHostedToolName,
  isServiceTierName,
  resolveAppliedServiceTier,
  unsupportedServiceTier,
  type HostedToolCalls,
  type HostedToolName,
  type RequestedHostedTool,
  type RequestedPricingFeatures,
  type ResponseBillingMeta,
  type ServiceTierName,
} from "./pricing-features.ts";
export {
  type BilledTokens,
  type BilledUsage,
  type CounterNames,
  billedTokens,
  bufferedUsage,
  completeUsage,
  counterNames,
  finalUsageMissingReason,
  foldedCacheWrites,
  gateReasoningTokens,
  unsplitCacheWrites,
  geminiOutputImageTokens,
  missingCounters,
  missingUsageReason,
  parseUsage,
  reasoningTokens,
  safeBilledTokens,
  usageKey,
} from "./usage.ts";
export { isRustWhitespace, rustTrim, utf8Length } from "./text.ts";
export {
  type CacheHints,
  type CanonicalMessage,
  type CanonicalRequest,
  type ClientBody,
  type ContentBlock,
  type ReasoningConfig,
  type ResponseFormat,
  type Role,
  type ToolChoice,
  type ToolDefinition,
  anthropicBlockBreakpoint,
  anthropicCacheControls,
  blocks,
  conversationFields,
  geminiField,
  geminiKey,
  geminiObjectMut,
  geminiProtoName,
  hasMediaInput,
  outputCandidateCount,
  parseClientBody,
  parseRequest,
  reasoningRequested,
  requestArgumentValue,
  structured,
} from "./request.ts";
export {
  type ContentStart,
  type ObservedContentStart,
  type DisconnectSettlementAction,
  type DisconnectSettlementInput,
  type OutputLimit,
  type OutputOverrun,
  type PartialProducedUsage,
  type Settlement,
  ContentStartObserver,
  isObservedContentStart,
  SseFrames,
  StreamObserver,
  bufferedSettlement,
  carriesContent,
  carriesFinalUsage,
  chargedAtLimit,
  checkOutputHardLimit,
  checkOutputLimit,
  outputHardBound,
  disconnectSettlementDecision,
  extractAnthropicMessageStartInputUsage,
  isTerminalEvent,
  keepAlive,
  keepAliveFrame,
  protocolDefinesCumulativeMidStreamOutput,
  reasoningSignal,
  streamSettlement,
} from "./relay.ts";
export { CONVERSATION_TEXT_KEYS, ConversationTextScan, MAX_COUNTED_KEYS } from "./conversation-text.ts";
export {
  ESTIMATED_UTF8_BYTES_PER_TOKEN,
  UTF8_BYTES_PER_TOKEN,
  buildNativeUsageObject,
  clampTokensToBound,
  countCanonicalRequestInputTokens,
  estimateCanonicalRequestInputTokens,
  estimatedTokensFromUtf8Bytes,
  responsesCarriedInputTokens,
  responsesOutputTextBytes,
  tokensFromUtf8Bytes,
} from "./token-count.ts";
export {
  type BodyLayout,
  type LayoutListener,
  type LocateMembersOptions,
  type MemberSpan,
  OPENAI_LINKING_FIELDS,
  Overlay,
  attemptOverlay,
  MEMBER_HELD_BYTES,
  TooManyMembers,
  capOverlay,
  layoutFromPreScan,
  locateMembers,
  locateMembersJs,
  memberHeldBytes,
  openAiFamily,
  serializeOverlaid,
} from "./upstream.ts";
export {
  ANTHROPIC_LOOKBACK_POSITIONS,
  ANTHROPIC_MAX_BREAKPOINTS,
  type AnthropicCache,
  PromptBlock,
  type UnitDigest,
  anthropicCache,
  promptBlocks,
  unitFields,
} from "./prompt.ts";
export {
  MAX_OUTPUT_OVERHEAD_TOKENS,
  MAX_PROMPT_OVERHEAD_TOKENS,
  PromptUnits,
  RESERVED_PROMPT_OVERHEAD_TOKENS,
  Unbounded,
  requestCompacts,
} from "./reservation.ts";
export {
  CLAUDE_MAX_VISUAL_TOKENS,
  type Counting,
  type ImageFamily,
  OPENAI_MAX_PATCHES,
  dataUrlPayload,
  dimensions,
  familyTokens,
  imageBoundFamily,
  imageFamily,
} from "./images.ts";
export { type CanonicalResponse, type ToolCall, parseProviderError, parseResponse } from "./response.ts";
export { KEPT_STRING_UNITS, SCAN_KEY_ENTRY_BYTES, STRING_BUFFER_BYTES, type ScanListener, type ScanPartial, type ScanString, type ScanStringSink, StrictJsonScan, exactStrings, refuseByteOrderMark } from "./answer-scan.ts";
export { AnswerProjection, type AnswerProjectionOptions, type KeepRule, PROJECTION_NODE_BYTES, type PathKey, type ProjectionObserver, keepRule, keptString } from "./answer-projection.ts";
export { jsonHeapBytes, stringHeapBytes } from "./heap.ts";
export {
  type NamespacedToolName,
  type ResponseContext,
  type TranslatedRequest,
  type TranslationCode,
  Refusal,
  StreamTranslator,
  TRANSLATION_CODES,
  TRANSLATOR_CALL_BYTES,
  TRANSLATOR_OP_BYTES,
  applyOutputCap,
  carriedState,
  carrierOrigin,
  checkRequest,
  errorFrame as translationErrorFrame,
  flattenNamespacedTool,
  hasGeminiModelFunctionResponse,
  hasResponsesV4Features,
  hasTranslationV5Features,
  hasTranslationV6Features,
  hasTranslationV7Features,
  hasTranslationV8Features,
  hasTranslationV9Features,
  holdsRemoteImage,
  scrubNative,
  toolCallIdInner,
  translateRequest,
  translateRequestV2,
  translateRequestV3,
  translateRequestV4,
  translateRequestV5,
  translateRequestV6,
  translateRequestV7,
  translateRequestV8,
  translateResponse,
  usesAnthropicAdaptiveThinking,
} from "./translate/index.ts";
export { applyOutputCapV1, translateRequestV1, type TranslatedRequestV1 } from "./translate-v1/index.ts";
export { jsonSchema as normalizeGeminiSchema } from "./translate/decode.ts";
export { SCRUB_SPAN_HELD_BYTES, ScrubScan, ScrubSpansTooMany, type ScrubSpan, withoutSpans } from "./translate/scrub-scan.ts";
export {
  type GeminiModel,
  type Modality,
  billingUnit,
  endpointPath,
  geminiModelValue,
  geminiMethodPath,
  geminiOperationUrl,
  geminiCountModel,
  geminiMethod,
  geminiPathModel,
  geminiStreams,
  geminiWithoutModelsSegment,
  isMultipart,
  modality,
  protocolFromPath,
  TOKEN_COUNTING_SERVED,
} from "./paths.ts";
export {
  type CostParts,
  type CostRates,
  type ImageTokenOverrun,
  type OutputModalities,
  type UsageCounters,
  MeteringError,
  ZERO_COUNTERS,
  billableUsage,
  cacheWriteDefaultInputTokens,
  charge,
  chargeParts,
  countsTokens,
  geminiModalityTokens,
  imageTokenOverrun,
  inLedgerRange,
  modalityUsage,
  nestedCounter,
  outputModalities,
  textInputTokens,
  textOutputTokens,
  tokenSides,
  uncachedInputTokens,
  usageCost,
  usageCostParts,
} from "./counters.ts";
export { COUNT_REPLY_LIMIT, countOverlay, countReply, countTarget, countUpstreamPath, inspectedCountRequest } from "./count.ts";
export { madeNoImage } from "./no-image.ts";
export { MAX_MODEL_BYTES, MAX_MODELS, takeModels } from "./models.ts";
export { type UpstreamAuth, DEFAULT_ACCEPT, credentialHeader, nativeHeaders, upstreamAuthHeaders, withDefaultAccept } from "./auth.ts";
export {
  type AnswerChecks,
  OUTPUT_CHECKS,
  type OutputCheck,
  TOOL_CALL_CHECKS,
  type ToolCallCheck,
  UNCOUNTED_CHECKS,
  isOutputCheck,
  isToolCallCheck,
} from "./answer-checks.ts";
export {
  USAGE_COUNTER_NAMES,
  USAGE_REFUSAL_COUNTERS_MAX,
  USAGE_REFUSAL_KINDS,
  classifyUsageRefusal,
  isUsageCounterName,
  isUsageRefusalKind,
  normalizeUsageRefusal,
  usageRefusalCountersKey,
  withUsageRefusal,
  type UsageCounterName,
  type UsageRefusal,
  type UsageRefusalKind,
} from "./usage-refusal.ts";
export { TRANSLATED_BODY_MAX_BYTES } from "./translate/limits.ts";
export {
  TRANSLATION_PROTOCOLS,
  checkClientRequest,
  createClientStreamTranslator,
  isTranslationProtocol,
  scrubNativeRequest,
  translateClientRequest,
  translateClientResponse,
  type ClientHeaders,
  type ClientRequestTranslationOptions,
  type ClientResponseContext,
  type ClientStreamTranslator,
  type HeaderRecord,
  type ScrubbedNativeRequest,
  type TranslatedClientRequest,
  type TranslatedClientResponse,
  type TranslationProtocol,
  type UpstreamAuthHeader,
} from "./translate/runtime.ts";
