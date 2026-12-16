/**
 * Amazon Bedrock's runtime API as a Direct API upstream (docs/design/lane-provider-routes.md section 4.1):
 * which base URLs name it, which `upstream_model` values a mapping on it may hold, and the one path with an encoded
 * slash the entry and gray-egress let through for it. This file imports nothing, so the console, the entry, the
 * frontend and egress's parity test read one copy (endpoint-route-target.ts and endpoint-route.ts re-export it).
 *
 * v1 knows `bedrock-runtime.<region>.amazonaws.com` in the commercial partition only. `bedrock-mantle` (outside model
 * invocation logging), `.amazonaws.com.cn` and the `-gov` regions (other ARN partitions and account systems) are left
 * out. The dialect is derived from the base URL when it is read: no client or provider names it, and nothing stores it.
 */

/**
 * The commercial (`aws` partition) regions a Bedrock base URL may name. A list of data, kept by hand: a region missing
 * here only keeps a provider from registering until it is added, and every name on it is under amazonaws.com. Egress
 * holds the same list (deploy/tee/egress/bedrock_routes.go `bedrockRegions`), and its test reads this one.
 */
export const BEDROCK_REGIONS: readonly string[] = Object.freeze([
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
  "ca-central-1",
  "sa-east-1",
  "eu-central-1",
  "eu-central-2",
  "eu-north-1",
  "eu-south-1",
  "eu-south-2",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "ap-south-1",
  "ap-south-2",
  "ap-southeast-1",
  "ap-southeast-2",
]);

/** The only upstream dialect v1 knows: Responses requests carried to Bedrock's Converse API. */
export type UpstreamDialect = "bedrock_converse";

/** What a Bedrock base URL names: the region of its runtime host. */
export interface BedrockHost {
  readonly region: string;
}

const RUNTIME_HOST = /^bedrock-runtime\.([a-z0-9-]+)\.amazonaws\.com$/;

/** The region of a Bedrock runtime host name (`bedrock-runtime.<region>.amazonaws.com`, region in BEDROCK_REGIONS), else null. */
export function bedrockRuntimeRegion(host: string): string | null {
  const match = RUNTIME_HOST.exec(host);
  if (match === null) return null;
  const region = match[1]!;
  return BEDROCK_REGIONS.includes(region) ? region : null;
}

/**
 * The Bedrock host `baseUrl` names, or null: exactly `https://bedrock-runtime.<region>.amazonaws.com`, a trailing `/`
 * allowed, port 443 or none, no userinfo, query, fragment or path, the host's region in BEDROCK_REGIONS. The URL is
 * read as WHATWG reads it (so the host is lower case and `:443` is dropped), the same reading endpointRouteTarget gives
 * it; a base URL with a path prefix is no Bedrock host.
 */
export function bedrockHost(baseUrl: string): BedrockHost | null {
  let url: URL;
  try {
    url = new URL(baseUrl);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" || url.port !== "" || url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") return null;
  // WHATWG keeps a lone `?` or `#` out of search and hash; the text says whether the URL had one.
  if (baseUrl.includes("?") || baseUrl.includes("#")) return null;
  if (url.pathname !== "/") return null;
  const region = bedrockRuntimeRegion(url.hostname);
  return region === null ? null : { region };
}

/** The dialect an endpoint's upstream speaks, from its base URL alone: `bedrock_converse` on a Bedrock host, else null. */
export function upstreamDialect(baseUrl: string): UpstreamDialect | null {
  return bedrockHost(baseUrl) === null ? null : "bedrock_converse";
}

/** The console's bound on an `upstream_model` (provider-setup spec.ts). */
const UPSTREAM_MODEL_MAX = 256;

const PROFILE_ARN = /^arn:aws:bedrock:([a-z0-9-]+):([0-9]{12}):application-inference-profile\/([A-Za-z0-9][A-Za-z0-9._-]*)$/;
const MODEL_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;

/** The forms an `upstream_model` may take on a Bedrock host. */
export type BedrockModelKind = "profile_arn" | "model_id";

/**
 * Which form `model` is on a Bedrock host in `region`, or null when it is neither:
 * - `profile_arn`: `arn:aws:bedrock:<region>:<12 digits>:application-inference-profile/<id>`, its region the host's;
 * - `model_id`: a model or system inference profile ID, a letter or digit then letters, digits and `.` `_` `:` `-`.
 * At most 256 characters. No form holds `%`, and only the ARN holds a `/` (exactly one).
 */
export function bedrockModelKind(model: string, region: string): BedrockModelKind | null {
  if (model.length === 0 || model.length > UPSTREAM_MODEL_MAX) return null;
  const arn = PROFILE_ARN.exec(model);
  if (arn !== null) return arn[1] === region ? "profile_arn" : null;
  if (model.startsWith("arn:")) return null;
  return MODEL_ID.test(model) ? "model_id" : null;
}

/**
 * `encodeURIComponent` of a value bedrockModelKind took: its only bytes outside the unreserved set are `:` and `/`.
 * The path segment the entry writes for a mapping's model; anything else in that place is no segment of it.
 */
export function bedrockModelSegment(model: string): string {
  return model.replaceAll(":", "%3A").replaceAll("/", "%2F");
}

const CONVERSE_PATH = /^\/model\/([^/]+)\/(?:converse|converse-stream)$/;

/**
 * The one path with an encoded separator an endpoint route may send (docs/design/lane-provider-routes.md section 4.1): on a row
 * whose host is a Bedrock runtime host and whose path prefix is `/`, `/model/<segment>/converse` or
 * `/model/<segment>/converse-stream`, where the segment decoded once is a profile ARN of the host's region and the
 * segment is exactly bedrockModelSegment of it. So the only `%2F` is the ARN's one, every `:` is `%3A`, and no other
 * escape (no `%5C`, no `%25`, no lower-case hex) is in it. Every other path holding `%2F` or `%5C` stays refused.
 * Go's twin is bedrockEncodedARNPath (deploy/tee/egress/bedrock_routes.go); both read the shared parity cases.
 */
export function bedrockEncodedArnPath(host: string, pathPrefix: string, path: string): boolean {
  if (pathPrefix !== "/") return false;
  const region = bedrockRuntimeRegion(host);
  if (region === null) return false;
  const match = CONVERSE_PATH.exec(path);
  if (match === null) return false;
  const segment = match[1]!;
  let model: string;
  try {
    model = decodeURIComponent(segment);
  } catch {
    return false;
  }
  return bedrockModelKind(model, region) === "profile_arn" && bedrockModelSegment(model) === segment;
}
