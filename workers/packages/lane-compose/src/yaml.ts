/**
 * The compose text as the `yaml` package reads it, with the strictness of deploy/tee/app-compose.mjs
 * (D58, D93, U-103): duplicate keys, parse errors and warnings are refused, and so are anchors, aliases,
 * merge keys, `%TAG` directives, custom tags and non-core YAML tags such as `!!set`, `!!omap`, `!!pairs`,
 * `!!merge`, `!!binary` and `!!timestamp`. Only the 7 YAML 1.2 Core Schema tags (`null`, `bool`, `int`,
 * `float`, `str`, `seq`, `map`) are allowed.
 */
import { isAlias, isPair, isScalar, parseDocument, visit } from "yaml";
import { YAML_CORE_SCHEMA_TAGS } from "./layout.ts";

/** A parsed YAML value: mappings as Maps (keys are not always strings), sequences as arrays. */
export type YamlValue = null | boolean | number | bigint | string | YamlValue[] | YamlMap;
export type YamlMap = Map<unknown, YamlValue>;

export type YamlResult =
  | { readonly ok: true; readonly value: YamlMap }
  | { readonly ok: false; readonly code: "docker_compose_file_invalid" | "yaml_syntax_forbidden" | "yaml_warning" };

/** YAML 1.2 Core Schema tags only (U-103): refuses `!!set` (which `yaml` decodes to a JS Set), `!!omap`, `!!pairs`, `!!merge`, `!!binary`, `!!timestamp`, etc. */
const ALLOWED_CORE_TAGS: ReadonlySet<string> = new Set(YAML_CORE_SCHEMA_TAGS);

export function isYamlMap(value: unknown): value is YamlMap {
  return value instanceof Map;
}

/** The first anchor, alias, merge key, `%TAG` directive, custom tag or non-core YAML tag in the document, or undefined. */
function forbiddenSyntax(document: ReturnType<typeof parseDocument>): string | undefined {
  const tagDirectives = document.directives?.tags;
  if (tagDirectives !== undefined && tagDirectives !== null) {
    for (const [handle, prefix] of Object.entries(tagDirectives)) {
      if (handle !== "!!" || prefix !== "tag:yaml.org,2002:") return "tag directive";
    }
  }
  let found: string | undefined;
  visit(document, (_key, node) => {
    if (isAlias(node)) found = "alias";
    else if (isPair(node)) {
      if (isScalar(node.key) && node.key.value === "<<") found = "merge key";
    } else if (node !== null && typeof node === "object" && "anchor" in node && typeof node.anchor === "string") {
      found = "anchor";
    } else if (node !== null && typeof node === "object" && "tag" in node && typeof node.tag === "string" && !ALLOWED_CORE_TAGS.has(node.tag)) {
      found = "forbidden tag";
    }
    return found === undefined ? undefined : visit.BREAK;
  });
  return found;
}

/** Defense-in-depth (U-103): ensure `toJS` produced only YAML 1.2 Core Schema primitives, arrays, and Maps. */
function hasNonCoreJsValue(root: unknown): boolean {
  const stack: unknown[] = [root];
  while (stack.length > 0) {
    const value = stack.pop();
    if (value === null || typeof value === "boolean" || typeof value === "number" || typeof value === "bigint" || typeof value === "string") continue;
    if (Array.isArray(value)) {
      for (const item of value) stack.push(item);
      continue;
    }
    if (value instanceof Map) {
      for (const [key, member] of value) {
        stack.push(key);
        stack.push(member);
      }
      continue;
    }
    return true;
  }
  return false;
}

export function parseComposeText(text: string): YamlResult {
  const document = parseDocument(text, { uniqueKeys: true, prettyErrors: false });
  if (document.errors.length > 0) return { ok: false, code: "docker_compose_file_invalid" };
  // A `%YAML 1.1` directive changes how this parser resolves scalars; compose-go does not follow it.
  if (document.directives?.yaml.explicit === true) return { ok: false, code: "yaml_syntax_forbidden" };
  if (forbiddenSyntax(document) !== undefined) return { ok: false, code: "yaml_syntax_forbidden" };
  if (document.warnings.length > 0) return { ok: false, code: "yaml_warning" };
  let value: unknown;
  try {
    value = document.toJS({ mapAsMap: true, maxAliasCount: 0 });
  } catch {
    return { ok: false, code: "docker_compose_file_invalid" };
  }
  if (hasNonCoreJsValue(value)) return { ok: false, code: "yaml_syntax_forbidden" };
  if (!isYamlMap(value)) return { ok: false, code: "docker_compose_file_invalid" };
  return { ok: true, value };
}
