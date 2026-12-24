/**
 * The unit-price selectors of an image request: the one owner, and what the entry's decoder (images.ts) holds and bills by.
 * No imports, so that whatever else counts an image's price, the web console too, can read the same.
 */

/** `valid_selector` (crates/gray-gateway/src/provider_offers.rs): `*`, or up to 64 characters of `:`-separated `[a-z0-9._-]+` segments. */
export function validSelector(selector: string): boolean {
  return selector === "*" || (selector.length > 0 && selector.length <= 64 && selector.split(":").every((s) => /^[a-z0-9._-]+$/.test(s)));
}

/**
 * The pixel-area tiers and the most pixels each holds: nine eighths of its square (1024x1024 for `1k`, up to 4096x4096
 * for `4k`). Providers sell a tier in many shapes of about one area, some above the square: 3072x384 (1K), 6144x768
 * (2K) and 12288x1536 (4K), the largest that Gemini's image models publish, are nine eighths exactly, and the 75 sizes
 * of MiniMax H3 Image fall in the tiers they are priced at (test/image-selectors.test.ts).
 */
export const IMAGE_AREA_TIERS = [
  ["1k", 1_179_648],
  ["1.5k", 2_654_208],
  ["2k", 4_718_592],
  ["3k", 10_616_832],
  ["4k", 18_874_368],
] as const;

/**
 * The tier of a `{width}x{height}` size: the smallest that holds its pixels, so a size between two tiers takes the
 * dearer one's price. None for a size above `4k`, which no tier's price covers, nor for a size that is not two whole
 * numbers of pixels (`auto`, `2k`).
 */
export function imageAreaTier(size: string): string | undefined {
  const sides = /^([1-9][0-9]{0,4})x([1-9][0-9]{0,4})$/.exec(size);
  if (sides === null) return undefined;
  const pixels = Number(sides[1]) * Number(sides[2]);
  return IMAGE_AREA_TIERS.find(([, most]) => pixels <= most)?.[0];
}

/**
 * `{size}:{quality}`, `{size}`, then the size's area tier the same way (`{tier}:{quality}`, `{tier}`), lowercased; invalid
 * selectors left out. An offer's price for the exact size comes before its tier's, and its `*` price is for the rest.
 */
export function selectors(size: string | undefined, quality: string | undefined): string[] {
  if (size === undefined) return [];
  const s = size.toLowerCase();
  const tier = imageAreaTier(s);
  const out = [s, ...(tier === undefined ? [] : [tier])].flatMap((name) => (quality === undefined ? [name] : [`${name}:${quality.toLowerCase()}`, name]));
  return out.filter((selector) => selector !== "*" && validSelector(selector));
}
