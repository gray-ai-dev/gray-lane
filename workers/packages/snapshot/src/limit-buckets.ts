import type { SnapshotContent, SnapshotRoute } from "./snapshot.ts";

/** Protocols whose requests have a bucket of their own whatever the model (@gray/config `LIMIT_BUCKETS` `image`, `video`). */
const MEDIA: ReadonlySet<SnapshotRoute["mapping"]["protocol"]> = new Set(["open_ai_image_generations", "open_ai_image_edits", "open_ai_videos"]);

/**
 * The workspace-limit bucket of each text model the snapshot publishes (`SnapshotContent.limitBuckets`): `cvm` when any
 * of its routes is a relay's, since any of its requests may then take a relay's slot, else `open_source`. A model an
 * operator put in a bucket (`overrides`, SNAPSHOT_KV `workspace-bucket-limits:v1` `modelBuckets`) has that one; an
 * override of a model with no published route is left out.
 *
 * Read from the routes, so there is no list of models to keep. A relay route that is paused for now is still published,
 * so a model does not change buckets with its relays' health. Pool routes name no model here (`poolRoutes` reaches a
 * lane only when it asks): a model only a private pool serves has no bucket, and only the workspace's total applies.
 */
export function limitBucketsOf(content: Pick<SnapshotContent, "routes" | "streamedOnlyRoutes">, overrides: Readonly<Record<string, string>> = {}): Record<string, "cvm" | "open_source"> {
  const buckets = new Map<string, "cvm" | "open_source">();
  for (const route of [...content.routes, ...(content.streamedOnlyRoutes ?? [])]) {
    if (MEDIA.has(route.mapping.protocol)) continue;
    const model = route.mapping.requested_model;
    if (route.config.auth === "lane_relay") buckets.set(model, "cvm");
    else if (!buckets.has(model)) buckets.set(model, "open_source");
  }
  return Object.fromEntries(
    [...buckets].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([model, bucket]) => {
      const moved = Object.hasOwn(overrides, model) ? overrides[model] : undefined;
      return [model, moved === "cvm" || moved === "open_source" ? moved : bucket];
    }),
  );
}
