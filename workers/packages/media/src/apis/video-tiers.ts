/**
 * The resolution tier of a video's pixel size: the one owner. What a request is held at, what its job settles at and what
 * a page estimates all follow from it. Nothing is imported, so that the web console and the standalone video adapters'
 * tests can read the same (integrations/video-adapters/core/decode.mjs keeps a copy, held equal by a test).
 */
export type VideoResolutionTier = "480p" | "540p" | "720p" | "768p" | "1080p" | "2k" | "4k";

/** The tiers that cost more, by the pixels of their 16:9 size. */
const TIER_AREAS: readonly (readonly [VideoResolutionTier, number])[] = [
  ["4k", 3840 * 2160],
  ["2k", 2560 * 1440],
  ["1080p", 1920 * 1080],
];
const TIER_EDGES: readonly (readonly [VideoResolutionTier, number])[] = [
  ["4k", 2160],
  ["2k", 1440],
  ["1080p", 1080],
  ["768p", 768],
  ["720p", 720],
  ["540p", 540],
  ["480p", 480],
];

/**
 * The tier of a `WIDTHxHEIGHT` size, rounded down: the highest whose short edge it reaches, or, from 1080p on, whose
 * 16:9 size it has the pixels of. A provider makes a tier in shapes of one area, and a wide one has a short edge of a
 * tier below: 2206x946 is 1080p, not 768p. Null below 480p and for anything that is no size.
 */
export function resolutionTierFromSize(size: string): VideoResolutionTier | null {
  const match = /^([1-9][0-9]{1,4})[xX]([1-9][0-9]{1,4})$/.exec(size);
  if (match === null) return null;
  const width = Number(match[1]);
  const height = Number(match[2]);
  const shortEdge = Math.min(width, height);
  for (const [tier, edge] of TIER_EDGES) {
    if (shortEdge >= edge || TIER_AREAS.some(([t, pixels]) => t === tier && width * height >= pixels)) return tier;
  }
  return null;
}
