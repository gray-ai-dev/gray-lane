import "@gray/json/workerd";

/**
 * Installs the fused single-pass JSON body scanner (`workers/vendor/json-body-scan/json_body_scan.wasm`)
 * for the confidential lane isolate.
 *
 * Workerd refuses WebAssembly compilation from bytes at runtime, so `@gray/json/workerd` imports
 * the vendored module under wrangler's `CompiledWasm` rule and installs it once at isolate startup.
 * Importing this module in `entry.ts` (beside `policy-interpreter.ts`) ensures every lane bundle
 * carries the scanner and fails at build/load time if the `.wasm` asset is missing.
 */
export {};
