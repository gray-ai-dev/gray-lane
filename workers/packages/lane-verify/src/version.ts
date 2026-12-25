/**
 * Semantic version of `@gray/lane-verify` / `gray-lane-verify`, kept in sync with `VERSION`
 * (checked by `test/package-manifest.test.ts`). Pure TypeScript with no Node built-ins so
 * library code (`src/receipt.ts`) runs in Node, workerd, and browsers.
 */
declare const __GRAY_LANE_VERIFY_VERSION__: string | undefined;

export const PACKAGE_VERSION: string = typeof __GRAY_LANE_VERIFY_VERSION__ === "string" ? __GRAY_LANE_VERIFY_VERSION__ : "1.22.0";
