import { type CanonicalRequest, normalizeGeminiSchema } from "@gray/protocol";
import { type CompileAllowance, RegexEngineUnavailable, compileAllowance } from "./engine.ts";
import { type SchemaValidator, schemaValidator } from "./schema.ts";
import { refuse } from "./violations.ts";

/**
 * A schema compile after admission (an answer calling a tool). Compiling a schema decides its patterns
 * in scratch instances, which cannot trap the engine; checking the schema against its meta-schema
 * matches the meta-schema's own patterns in the isolate's instance, which can (src/engine.ts). A trap
 * there, or the answer's compile allowance running out, after the upstream has answered, counts as the
 * schema not compiling, `trust_invalid_tool_schema`, instead of throwing.
 */
export function afterAdmission<T>(check: () => T | undefined): T | undefined {
  try {
    return check();
  } catch (error) {
    if (error instanceof RegexEngineUnavailable) return undefined;
    throw error;
  }
}

/**
 * The validators of a request's declared tools, each compiled when an answer first calls its tool and
 * kept for the rest of that answer (`ToolSchemas`). The declarations were checked whole beforehand,
 * each schema compiled and let go, so what an answer holds grows with the tools it calls (at most
 * `MAX_TOOLS`), not with the tools its request declared.
 */
export class ToolSchemas {
  private readonly compiled = new Map<string, SchemaValidator>();
  /** The answer's allowance for compiling patterns new to the isolate (src/engine.ts). */
  readonly allowance: CompileAllowance = compileAllowance();

  /** The validator of the declared tool `name`, or undefined when the request declared no such tool. */
  declared(request: CanonicalRequest, name: string): SchemaValidator | undefined {
    let validator = this.compiled.get(name);
    if (validator === undefined) {
      const tool = request.tools.find((t) => t.name === name);
      if (tool === undefined) return undefined;
      const schema = request.protocol === "gemini" ? normalizeGeminiSchema(tool.parameters) : tool.parameters;
      validator = afterAdmission(() => schemaValidator(schema));
      if (validator === undefined) refuse("trust_invalid_tool_schema");
      this.compiled.set(name, validator);
    }
    return validator;
  }
}
