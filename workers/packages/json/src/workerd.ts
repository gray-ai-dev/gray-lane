/// <reference path="./wasm.d.ts" />
/**
 * `@gray/json` for a Worker: the same exports, with the single-pass JSON body scanner initialized
 * from the `json_body_scan.wasm` module wrangler compiled at upload (`CompiledWasm`). Workers
 * cannot compile WebAssembly from bytes at runtime, so a Worker that runs the fused body scanner
 * imports this subpath once at module initialization.
 */
import wasm from "../../../vendor/json-body-scan/json_body_scan.wasm";
import { initBodyScanner } from "./body-scan.ts";

initBodyScanner(wasm);

export * from "./index.ts";
export * from "./body-scan.ts";
