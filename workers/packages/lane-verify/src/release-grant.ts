/**
 * The release key grant: how the release key (the root) lets a second key sign the entry's release list for a while.
 *
 * The list carries the grant as its member `key_grant`. The root signs it over
 * `"gray-lane-release-key-grant/1\n" || JCS(grant without signature)`. It names the second key, a rising number, a start
 * and an end, the SHA-256 of everything in the list that the second key may not change, the releases that stood in the
 * list when it was made, and the shapes a new release's compose may have. A shape is the compose text with the digest of
 * Gray's own image set to zeros, so a new release differs from an allowed one in that digest and in nothing else.
 *
 * A granted list never counts by its own date: release-list.ts asks for a freshness document for its exact bytes.
 * Taking grants is the reader's choice (`grants` in its options), and only a reader of the entry's own list makes it.
 *
 * Pure code, no I/O. The order of the checks is part of the format: with two faults the first one is told.
 * test/release-delegation-cases.json holds the cases every reader of the format shares.
 */
import { ed25519Verify, jcsText, lowerHexBytes, sha256BareHex, utf8Bytes } from "@gray/attest";
import { get, isArray, isObject, parseStrict, type Json, type JsonObject } from "@gray/json";

export const RELEASE_KEY_GRANT_SCHEMA = "gray-lane-release-key-grant/1";
export const RELEASE_KEY_GRANT_MAX_LIFE_SECONDS = 31n * 86_400n;

/** Codes of a list signed under a grant that does not hold. */
export type ReleaseGrantRefusalCode =
  | "grant_malformed"
  | "grant_signature"
  | "grant_field"
  | "grant_key"
  | "grant_wrong_list"
  | "grant_environment"
  | "grant_too_long"
  | "grant_not_begun"
  | "grant_ended"
  | "grant_list_end"
  | "grant_replaced"
  | "grant_fixed_part"
  | "grant_release"
  | "grant_compose"
  | "grant_image_refused";

/** What a reader keeps of the newest list it accepted. Nothing is known where a member is null. */
export interface ReleaseListMemory {
  readonly issuedAt: bigint | null;
  readonly listSha256: string | null;
  readonly grantNumber: bigint | null;
  /** SHA-256 of what the root signed of the grant with that number (`grantBody`), so nobody else can change it. */
  readonly grantSha256: string | null;
  /** The highest `key_grant_minimum` seen: no grant below it counts again. */
  readonly grantMinimum: bigint | null;
}

export interface ReleaseGrantFacts {
  readonly environment: string;
  readonly number: bigint;
  readonly publicKey: string;
  readonly expiresAt: bigint;
  readonly sha256: string;
}

export type ReleaseGrantResult =
  | { readonly ok: true; readonly grant: ReleaseGrantFacts }
  | { readonly ok: false; readonly code: ReleaseGrantRefusalCode | "bad_signature"; readonly message: string };

export interface ReleaseGrantInput {
  /** The list as fetched, and as read from that text. */
  readonly text: string;
  readonly list: JsonObject;
  /** What the list's own signature covers, that signature, and the list's `issued_at`. */
  readonly signedBytes: Uint8Array;
  readonly signature: Uint8Array;
  readonly issuedAt: bigint;
  readonly rootKey: Uint8Array;
  readonly freshnessKey: Uint8Array | null;
  /** The environment the reader knows it reads, or null. */
  readonly environment: string | null;
  readonly now: bigint;
  readonly maxFuture: bigint;
  readonly remembered: ReleaseListMemory | null;
}

const HEX32 = /^[0-9a-f]{64}$/;
const HEX64 = /^[0-9a-f]{128}$/;
const KNOWN_FIELD = "lane_image";
const OWN_IMAGE = /(ghcr\.io\/gray-ai-dev\/gray-lane@sha256:)([0-9a-f]{64})(?![0-9a-f])/g;
/** Characters that end a line for a YAML reader, or are not seen: control characters but the line feed, U+2028/9, a BOM. */
const HIDDEN_CHARACTER = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u2028\u2029\ufeff]/;
const GRANT_MEMBERS = [
  "schema", "environment", "list", "number", "public_key", "not_before", "expires_at", "fixed_sha256", "may_differ",
  "compose_shapes", "current", "superseded", "retired_images", "revoked_images", "signature",
] as const;
/** The members of the list that the second key may write; all others are in `fixed_sha256`. */
const OPEN_MEMBERS: ReadonlySet<string> = new Set(["releases", "superseded", "issued_at", "expires_at", "key_grant", "signature"]);
const EXTRA_MEMBERS: ReadonlySet<string> = new Set(["receipt_events", "min_standard", "min_kit"]);
const RELEASE_MEMBERS: ReadonlySet<string> = new Set(["app_compose", "compose_hash", "git_commit", "git_tag", "superseded_at"]);

interface KnownRelease {
  readonly entrySha256: string;
  readonly supersededAt: bigint | null;
}

interface Grant extends ReleaseGrantFacts {
  readonly list: string;
  readonly notBefore: bigint;
  readonly fixedSha256: string;
  readonly fields: readonly string[];
  /** Shape to the JCS of the extra members a release of that shape has. */
  readonly shapes: ReadonlyMap<string, string>;
  readonly current: ReadonlyMap<string, KnownRelease>;
  readonly superseded: ReadonlyMap<string, KnownRelease>;
  readonly retiredImages: ReadonlySet<string>;
  readonly revokedImages: ReadonlySet<string>;
  readonly algo: Json | undefined;
  readonly signature: Json | undefined;
}

const sha256OfText = (text: string): string => sha256BareHex(utf8Bytes(text));

const without = (value: JsonObject, drop: ReadonlySet<string>): JsonObject =>
  Object.fromEntries(Object.entries(value).filter(([member]) => !drop.has(member)));

function hasExactly(value: Json | undefined, members: readonly string[]): value is JsonObject {
  return isObject(value) && Object.keys(value).length === members.length && members.every((member) => Object.hasOwn(value, member));
}

function whole(value: Json | undefined): bigint | null {
  return typeof value === "bigint" && value >= 0n && value <= BigInt(Number.MAX_SAFE_INTEGER) ? value : null;
}

const isHash = (value: Json | undefined): value is string => typeof value === "string" && HEX32.test(value);

function hashes(value: Json | undefined, most: number): ReadonlySet<string> | null {
  if (!isArray(value) || value.length > most || !value.every(isHash)) return null;
  const set = new Set(value as readonly string[]);
  return set.size === value.length ? set : null;
}

function knownReleases(value: Json | undefined, most: number, withTime: boolean): ReadonlyMap<string, KnownRelease> | null {
  if (!isArray(value) || value.length > most) return null;
  const known = new Map<string, KnownRelease>();
  for (const item of value) {
    if (!hasExactly(item, withTime ? ["compose_hash", "entry_sha256", "superseded_at"] : ["compose_hash", "entry_sha256"])) return null;
    const composeHash = get(item, "compose_hash");
    const entrySha256 = get(item, "entry_sha256");
    const supersededAt = withTime ? whole(get(item, "superseded_at")) : null;
    if (!isHash(composeHash) || !isHash(entrySha256) || (withTime && supersededAt === null) || known.has(composeHash)) return null;
    known.set(composeHash, { entrySha256, supersededAt });
  }
  return known;
}

function shapesOf(value: Json | undefined): ReadonlyMap<string, string> | null {
  if (!isArray(value) || value.length < 1 || value.length > 8) return null;
  const shapes = new Map<string, string>();
  for (const item of value) {
    if (!hasExactly(item, ["shape", "extra"])) return null;
    const shape = get(item, "shape");
    const extra = get(item, "extra");
    if (!isHash(shape) || shapes.has(shape) || !isObject(extra) || !Object.keys(extra).every((member) => EXTRA_MEMBERS.has(member))) return null;
    shapes.set(shape, jcsText(extra));
  }
  return shapes;
}

/** The fields' names. An unknown field may hold anything; the one known field has no other member. */
function fieldsOf(value: Json | undefined): readonly string[] | null {
  if (!isArray(value) || value.length === 0) return null;
  const fields: string[] = [];
  for (const item of value) {
    const field = get(item, "field");
    if (!isObject(item) || typeof field !== "string" || fields.includes(field)) return null;
    if (field === KNOWN_FIELD && !hasExactly(item, ["field"])) return null;
    fields.push(field);
  }
  return fields;
}

function parseGrant(value: Json | undefined): Grant | null {
  if (!hasExactly(value, GRANT_MEMBERS) || get(value, "schema") !== RELEASE_KEY_GRANT_SCHEMA) return null;
  const environment = get(value, "environment");
  const list = get(value, "list");
  const number = whole(get(value, "number"));
  const publicKey = get(value, "public_key");
  const notBefore = whole(get(value, "not_before"));
  const expiresAt = whole(get(value, "expires_at"));
  const fixedSha256 = get(value, "fixed_sha256");
  const fields = fieldsOf(get(value, "may_differ"));
  const shapes = shapesOf(get(value, "compose_shapes"));
  const current = knownReleases(get(value, "current"), 8, false);
  const superseded = knownReleases(get(value, "superseded"), 256, true);
  const retiredImages = hashes(get(value, "retired_images"), 2_048);
  const revokedImages = hashes(get(value, "revoked_images"), 512);
  const signature = get(value, "signature");
  if (typeof environment !== "string" || typeof list !== "string" || number === null || number === 0n) return null;
  if (!isHash(publicKey) || !isHash(fixedSha256) || notBefore === null || expiresAt === null || expiresAt <= notBefore) return null;
  if (fields === null || shapes === null || current === null || superseded === null || retiredImages === null || revokedImages === null) return null;
  if ([...current.keys()].some((hash) => superseded.has(hash)) || !hasExactly(signature, ["algo", "key_id", "signature"])) return null;
  const keyId = get(signature, "key_id");
  if (typeof keyId !== "string" || keyId.length === 0 || keyId.length > 128) return null;
  return {
    environment, list, number, publicKey, notBefore, expiresAt, fixedSha256, fields, shapes, current, superseded, retiredImages, revokedImages,
    sha256: sha256OfText(grantBody(value)),
    algo: get(signature, "algo"),
    signature: get(signature, "signature"),
  };
}

/** The JCS of the grant without `signature`. The members of `signature`, `key_id` too, are signed by nobody. */
const grantBody = (value: JsonObject): string => jcsText(without(value, new Set(["signature"])));

async function signedByRoot(value: JsonObject, grant: Grant, rootKey: Uint8Array): Promise<boolean> {
  if (grant.algo !== "ed25519" || typeof grant.signature !== "string" || !HEX64.test(grant.signature)) return false;
  const message = utf8Bytes(`${RELEASE_KEY_GRANT_SCHEMA}\n${grantBody(value)}`);
  return ed25519Verify(rootKey, message, lowerHexBytes(grant.signature) as Uint8Array);
}

/** SHA-256 of the compose text with each digest of Gray's own image as 64 zeros. All else counts byte for byte. */
export function releaseComposeShape(appCompose: string): string {
  return sha256OfText(appCompose.replace(OWN_IMAGE, `$1${"0".repeat(64)}`));
}

function ownImages(appCompose: string): readonly string[] {
  return [...appCompose.matchAll(OWN_IMAGE)].map((match) => match[2] as string);
}

/** Whether the compose file inside `app_compose` is free of characters that hide a line from a reader of this text. */
function readsAsSeen(appCompose: string): boolean {
  try {
    const file = get(parseStrict(appCompose), "docker_compose_file");
    return typeof file === "string" && !HIDDEN_CHARACTER.test(file);
  } catch {
    return false;
  }
}

type Refusal = { readonly code: ReleaseGrantRefusalCode; readonly message: string };

function releaseProblem(entry: Json, inReleases: boolean, grant: Grant, issuedAt: bigint): Refusal | null {
  const composeHash = get(entry, "compose_hash");
  if (!isObject(entry) || !isHash(composeHash)) return { code: "grant_release", message: "a release in the list has no compose hash" };
  const refuse = (code: ReleaseGrantRefusalCode, why: string): Refusal => ({ code, message: `release ${composeHash.slice(0, 12)}: ${why}` });
  const compose = get(entry, "app_compose");
  if (typeof compose !== "string") return refuse("grant_compose", "it carries no compose text");
  const images = ownImages(compose);
  if (images.some((image) => grant.revokedImages.has(image))) return refuse("grant_image_refused", "the release key has revoked its image");

  const supersededAt = whole(get(entry, "superseded_at"));
  const entrySha256 = sha256OfText(jcsText(without(entry, new Set(["superseded_at"]))));
  const superseded = grant.superseded.get(composeHash);
  if (superseded !== undefined) {
    const same = !inReleases && superseded.entrySha256 === entrySha256 && superseded.supersededAt === supersededAt && superseded.supersededAt! <= issuedAt;
    return same ? null : refuse("grant_release", "it was superseded when the grant was made and is not listed as it was then");
  }
  const timed = inReleases ? !Object.hasOwn(entry, "superseded_at") : supersededAt !== null && supersededAt >= grant.notBefore && supersededAt <= issuedAt;
  const current = grant.current.get(composeHash);
  if (current !== undefined && current.entrySha256 !== entrySha256) return refuse("grant_release", "it is not listed as it was when the grant was made");
  if (!timed) return refuse("grant_release", "its superseded_at is not one the grant allows");
  if (current !== undefined) return null;

  if (sha256OfText(compose) !== composeHash) return refuse("grant_compose", "its compose text does not have its compose hash");
  if (!readsAsSeen(compose)) return refuse("grant_compose", "its compose file holds a character that can hide a line");
  const extra = grant.shapes.get(releaseComposeShape(compose));
  if (extra === undefined || new Set(images).size !== 1) return refuse("grant_compose", "its compose differs from the allowed ones in more than Gray's image");
  if (typeof get(entry, "git_commit") !== "string" || typeof get(entry, "git_tag") !== "string") return refuse("grant_release", "it names no commit or no tag");
  if (jcsText(without(entry, RELEASE_MEMBERS)) !== extra) return refuse("grant_release", "it has a member the grant does not allow, or lacks one it asks for");
  if (grant.retiredImages.has(images[0] as string)) return refuse("grant_image_refused", "its image belongs to an earlier release");
  return null;
}

function releasesProblem(list: JsonObject, grant: Grant, issuedAt: bigint): Refusal | null {
  const releases = get(list, "releases");
  const superseded = get(list, "superseded") ?? [];
  if (!isArray(releases) || !isArray(superseded)) return { code: "grant_release", message: "the list's releases are not lists" };
  const all = [...releases, ...superseded];
  if (new Set(all.map((entry) => get(entry, "compose_hash"))).size !== all.length) return { code: "grant_release", message: "a compose hash is listed twice" };
  for (const [entries, inReleases] of [[releases, true], [superseded, false]] as const) {
    for (const entry of entries) {
      const problem = releaseProblem(entry, inReleases, grant, issuedAt);
      if (problem !== null) return problem;
    }
  }
  return null;
}

const namesStack = (list: JsonObject, member: string): boolean => {
  const entries = get(list, member);
  return isArray(entries) && entries.some((entry) => get(entry, "stack") !== undefined);
};

const greatest = (...values: readonly (bigint | null)[]): bigint => values.reduce<bigint>((most, value) => (value !== null && value > most ? value : most), 0n);

/** The list's `key_grant_minimum`: null when it has none, undefined when it is not a whole number. */
export function releaseGrantMinimum(list: JsonObject): bigint | null | undefined {
  const value = get(list, "key_grant_minimum");
  return value === undefined ? null : (whole(value) ?? undefined);
}

/**
 * Whether a list that the root did not sign is signed under a grant of the root. The caller has found the root's
 * signature wrong and the member `key_grant` present. Clock, end and memory are asked here; the freshness document is not.
 */
export async function checkReleaseKeyGrant(input: ReleaseGrantInput): Promise<ReleaseGrantResult> {
  const refuse = (code: ReleaseGrantRefusalCode | "bad_signature", message: string): ReleaseGrantResult => ({ ok: false, code, message });
  const { list, issuedAt, now, remembered } = input;
  try {
    parseStrict(input.text);
  } catch {
    return refuse("grant_malformed", "the list names a member twice");
  }
  const value = get(list, "key_grant");
  const grant = parseGrant(value);
  const minimum = releaseGrantMinimum(list);
  if (grant === null || minimum === undefined) return refuse("grant_malformed", "the list's key grant is not of its form");
  if (!(await signedByRoot(value as JsonObject, grant, input.rootKey))) return refuse("grant_signature", "the release key did not sign the list's key grant");
  const unknown = grant.fields.filter((field) => field !== KNOWN_FIELD);
  if (unknown.length > 0) return refuse("grant_field", "the key grant allows changes this version cannot check; update and check again");
  const secondKey = lowerHexBytes(grant.publicKey) as Uint8Array;
  const isSecond = (key: Uint8Array | null): boolean => key !== null && key.length === 32 && key.every((byte, index) => byte === secondKey[index]);
  if (isSecond(input.rootKey) || isSecond(input.freshnessKey)) return refuse("grant_key", "the key grant names the release key or the freshness key");
  if (grant.list !== "entry" || namesStack(list, "releases") || namesStack(list, "superseded")) return refuse("grant_wrong_list", "the key grant is not for this list");
  if (input.environment !== null && grant.environment !== input.environment) return refuse("grant_environment", "the key grant is for another environment");
  if (grant.expiresAt - grant.notBefore > RELEASE_KEY_GRANT_MAX_LIFE_SECONDS) return refuse("grant_too_long", "the key grant is valid for more than 31 days");
  if (!(await ed25519Verify(secondKey, input.signedBytes, input.signature))) return refuse("bad_signature", "the signature does not verify under the release key or the key it granted");

  if (now + input.maxFuture < grant.notBefore || issuedAt < grant.notBefore) return refuse("grant_not_begun", `the key grant begins at ${grant.notBefore}; now is ${now}`);
  if (now >= grant.expiresAt || issuedAt >= grant.expiresAt) return refuse("grant_ended", `the key grant ended at ${grant.expiresAt}; now is ${now}`);
  const listEnd = whole(get(list, "expires_at"));
  if (listEnd === null || listEnd > grant.expiresAt) return refuse("grant_list_end", "the list does not end with its key grant");
  if (grant.number < greatest(remembered?.grantNumber ?? null, remembered?.grantMinimum ?? null, minimum)) return refuse("grant_replaced", `key grant ${grant.number} has been replaced by a newer one`);
  if (grant.number === remembered?.grantNumber && grant.sha256 !== remembered.grantSha256) return refuse("grant_replaced", `key grant ${grant.number} is not the one seen before under that number`);
  if (sha256OfText(jcsText(without(list, OPEN_MEMBERS))) !== grant.fixedSha256) return refuse("grant_fixed_part", "the list differs from the key grant in a part only the release key may change");
  const problem = releasesProblem(list, grant, issuedAt);
  if (problem !== null) return refuse(problem.code, problem.message);
  return { ok: true, grant: { environment: grant.environment, number: grant.number, publicKey: grant.publicKey, expiresAt: grant.expiresAt, sha256: grant.sha256 } };
}

/** The newer of two memories, member by member. Order does not matter, so two processes may both write. */
export function mergeReleaseListMemory(left: ReleaseListMemory | null, right: ReleaseListMemory): ReleaseListMemory {
  if (left === null) return right;
  const list = (left.issuedAt ?? -1n) > (right.issuedAt ?? -1n) ? left : right;
  const grant = (left.grantNumber ?? -1n) > (right.grantNumber ?? -1n) ? left : right;
  const minimum = greatest(left.grantMinimum, right.grantMinimum);
  return {
    issuedAt: list.issuedAt,
    listSha256: list.listSha256,
    grantNumber: grant.grantNumber,
    grantSha256: grant.grantSha256,
    grantMinimum: minimum === 0n ? null : minimum,
  };
}
