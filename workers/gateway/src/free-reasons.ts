/**
 * Why a client got its answer free: the values of the request log's `free_reason`. A leaf module (re-exported by
 * sinks.ts) so that image-usage.ts and traffic-evidence.ts, which the console's tests import, do not pull in sinks.ts
 * and through it most of the gateway.
 */
/**
 * Why a client got its answer free (record.rs Billing `free_reason`; the server's `FREE_NO_USAGE`): its
 * provider reported no usage for it (GRAY_USAGE_MISSING free, the owner's rule of 2026-10-16). The
 * request log's `free_reason`, and the reason of the hold's release (workers/jobs/src/projection.ts
 * DELIVERED_FREE_REASONS: a release that names no error category).
 */
export const FREE_NO_USAGE = "usage_missing";
/**
 * Why a client got a Gemini image answer free under IMAGE_USAGE_UNSPLIT free (release 4, `FreeDelivery::
 * ImageUsageUnsplit`): its usage did not count the image apart.
 */
export const IMAGE_USAGE_UNSPLIT = "image_usage_unsplit";
/**
 * Why a ModelTrace probe got its answer free: it is a model check, a request whose model-check ticket the gateway verified
 * and used (docs/model-authenticity-workflow.md "Probes are not billed", decided 2026-11-04), which nothing books
 * whatever its usage. No hold was taken for it, so no release names it (projection.ts DELIVERED_FREE_REASONS has no need
 * of it); Workers only.
 */
export const MODEL_CHECK = "model_check";
export type FreeReason = typeof FREE_NO_USAGE | typeof IMAGE_USAGE_UNSPLIT | typeof MODEL_CHECK;
