/**
 * Pure Trust Authority published chain (`/.well-known/c8s/log`) verifier and `ta-manifest.json`
 * / `ta-images.json` parsers. Zero I/O, zero global clock, zero network.
 */
import { bytesToLowerHex, sha256BareHex, utf8Bytes } from "@gray/attest";
import { get, isObject, type Json } from "@gray/json";
import { sha256, sha384 } from "@noble/hashes/sha2.js";
import { parse as parseYaml } from "yaml";
import {
  concatBytes,
  decodeBase64Std,
  extractRawJsonMemberSlice,
  hexToBytes,
  parseStrictJsonCapped,
  readHex64,
  readHex96,
  readNonEmptyString,
  readSafeInt,
  readStrictObject,
  readString,
  readStringArray,
} from "./json.ts";
import { launchSeedHex } from "./rtmr3.ts";
import { C8S_LIMITS, fail, type C8sChainFloor, type C8sTaImagePin } from "./types.ts";
import {
  parseAllowlistDocument,
  parseEcPublicKeysPem,
  verifyEcdsaDerSignature,
  type ParsedEcPublicKey,
} from "./x509.ts";

const SIGN_DOMAIN = utf8Bytes("c8s-cds-chain-sign-v1\0");
const ENTRY_DOMAIN = utf8Bytes("c8s-cds-chain-entry-v1\0");
const LABEL_PATTERN = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
const IPV4_PATTERN = /^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const SEMVER_PATTERN =
  /^v(0|[1-9]\d*)(\.(0|[1-9]\d*)(\.(0|[1-9]\d*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?)?)?$/;
const BINDING_FIELDS = ["approver_key", "launch_file", "launch_file_digest", "launch_file_field"] as const;

export interface AcceptedTaBuild {
  readonly name: string;
  readonly mrtd: string;
  readonly rtmr1: string;
  readonly rtmr2: string;
  readonly launchFile: string;
  readonly launchFileSha384Hex: string;
  readonly rtmr3SeedHex: string;
}

export interface VerifiedGenesisEntry {
  readonly clusterId: string;
  readonly genesisHash: string;
  readonly caKeySpki: Uint8Array;
  readonly operatorKeys: readonly ParsedEcPublicKey[];
  readonly memberKeys: readonly ParsedEcPublicKey[];
  readonly memberPems: readonly string[];
  readonly endpointCount: number;
  readonly acceptedTaBuilds: readonly AcceptedTaBuild[];
}

export interface NodeImagePin {
  readonly name: string;
  readonly mrtd: string;
  readonly rtmr1: string;
  readonly rtmr2: string;
  readonly rtmr3SeedHex: string;
}

export interface VerifiedPublishedChain {
  readonly clusterId: string;
  readonly genesisHash: string;
  readonly hashes: readonly string[];
  readonly seq: number;
  readonly caKeySpki: Uint8Array;
  readonly acceptedTaBuilds: readonly AcceptedTaBuild[];
  /** The worker images in force, 1 to `C8S_LIMITS.MAX_NODE_IMAGES`, each with its own launch binding. */
  readonly nodeImages: readonly NodeImagePin[];
  readonly routeDigest: string;
  readonly routeManifestBytes: Uint8Array;
  readonly activeAllowlistBytes: Uint8Array;
  readonly activeAllowlistSha256: string;
  readonly activeAllowlistWorkloads: ReadonlySet<string>;
  /** Pages a read from genesis takes. */
  readonly servedPages: number;
  /** All canonical `sha256:<64 hex>` allowlist digests permitted on this chain (seed + every policy entry). */
  readonly pinnedPolicyDigests: ReadonlySet<string>;
}

/**
 * Derives a {@link C8sTaImagePin} from a Cosign-verified `ta-manifest.json` release asset.
 */
export function parseTaManifest(input: Uint8Array | string, name = "ta"): C8sTaImagePin {
  const { value } = parseStrictJsonCapped(input, C8S_LIMITS.MAX_TA_MANIFEST_BYTES, "ta-manifest");
  if (!isObject(value)) fail("trust_anchor_invalid", "ta-manifest: expected JSON object");
  const tdx = get(value, "tdx");
  if (tdx === undefined || !isObject(tdx)) {
    fail("trust_anchor_invalid", "ta-manifest: missing tdx measurements object");
  }
  const mrtd = readHex96AsTrustAnchor(get(tdx, "mrtd"), "ta-manifest.tdx.mrtd");
  const rtmr1 = readHex96AsTrustAnchor(get(tdx, "rtmr1"), "ta-manifest.tdx.rtmr1");
  const rtmr2 = readHex96AsTrustAnchor(get(tdx, "rtmr2"), "ta-manifest.tdx.rtmr2");
  return { name, mrtd, rtmr1, rtmr2 };
}

/**
 * Parses a C8s TDX measurements document (`ta-images.json`, schema versions 1-3) into {@link C8sTaImagePin} entries.
 */
export function parseTaImagesDocument(input: Uint8Array | string): C8sTaImagePin[] {
  const { value } = parseStrictJsonCapped(input, C8S_LIMITS.MAX_TA_IMAGES_BYTES, "ta-images");
  const pins = parseMeasurementsJson(value, "ta-images", "trust_anchor_invalid");
  const out: C8sTaImagePin[] = [];
  for (const p of pins) {
    if (p.approverKey !== undefined) {
      fail("trust_anchor_invalid", `ta-images entry "${p.name}" carries unsupported approver_key`);
    }
    if (p.rtmr1 === undefined || p.rtmr2 === undefined) {
      fail("trust_anchor_invalid", `ta-images entry "${p.name}" must pin both rtmr[1] and rtmr[2]`);
    }
    out.push({
      name: p.name,
      mrtd: p.mrtd,
      rtmr1: p.rtmr1,
      rtmr2: p.rtmr2,
      ...(p.launchFile !== undefined ? { launchFile: p.launchFile } : {}),
      ...(p.launchFileDigest !== undefined ? { launchFileDigest: p.launchFileDigest } : {}),
    });
  }
  return out;
}

interface RawMeasurementPin {
  readonly name: string;
  readonly mrtd: string;
  readonly rtmr1?: string;
  readonly rtmr2?: string;
  readonly approverKey?: string;
  readonly launchFile?: string;
  readonly launchFileDigest?: string;
}

function readHex96AsTrustAnchor(v: Json | undefined, label: string): string {
  if (typeof v !== "string" || !/^[0-9a-f]{96}$/.test(v)) {
    fail("trust_anchor_invalid", `${label}: expected 96 lowercase hex characters`);
  }
  return v;
}

function parseMeasurementsJson(
  value: Json,
  label: string,
  errorCode: "invalid_schema" | "trust_anchor_invalid" = "invalid_schema",
): RawMeasurementPin[] {
  const top = readStrictObject(value, label, ["schema_version", "tee", "measurements"]);
  const version = readString(get(top, "schema_version"), `${label}.schema_version`);
  if (version !== "1" && version !== "2" && version !== "3") {
    fail(errorCode, `${label}: unsupported schema_version "${version}"`);
  }
  if (readString(get(top, "tee"), `${label}.tee`) !== "tdx") {
    fail(errorCode, `${label}: only tee="tdx" is supported`);
  }
  const list = get(top, "measurements");
  if (!Array.isArray(list) || list.length === 0) {
    fail(errorCode, `${label}.measurements must be a non-empty array`);
  }
  const seenNames = new Set<string>();
  const out: RawMeasurementPin[] = [];
  for (let i = 0; i < list.length; i += 1) {
    const where = `${label}.measurements[${i}]`;
    const m = readStrictObject(list[i], where, ["name", "mrtd"], ["rtmr", ...BINDING_FIELDS]);
    const name = readString(get(m, "name"), `${where}.name`);
    if (name.trim().length === 0 || seenNames.has(name)) {
      fail(errorCode, `${where}.name must be non-empty and unique`);
    }
    seenNames.add(name);
    const mrtd = readHex96(get(m, "mrtd"), `${where}.mrtd`);
    let rtmr1: string | undefined;
    let rtmr2: string | undefined;
    const rtmrVal = get(m, "rtmr");
    if (rtmrVal !== undefined) {
      if (!Array.isArray(rtmrVal) || rtmrVal.length > 4) {
        fail(errorCode, `${where}.rtmr must be an array of at most 4 elements`);
      }
      for (let r = 0; r < rtmrVal.length; r += 1) {
        const elem = rtmrVal[r];
        if (elem === null) continue;
        if (r === 0) fail(errorCode, `${where}.rtmr[0] must be null`);
        if (r === 3) fail(errorCode, `${where}.rtmr[3] pinning is not supported`);
        const hex = elem === "" ? "0".repeat(96) : readHex96(elem, `${where}.rtmr[${r}]`);
        if (r === 1) rtmr1 = hex;
        else rtmr2 = hex;
      }
    }
    const presentBindings = BINDING_FIELDS.filter((b) => get(m, b) !== undefined);
    if (presentBindings.length > 1) {
      fail(errorCode, `${where}: at most one launch binding allowed`);
    }
    const binding = presentBindings[0];
    if (binding === "launch_file_field") {
      fail(errorCode, `${where}.launch_file_field is not supported`);
    }
    if (binding !== undefined && binding !== "approver_key" && version === "1") {
      fail(errorCode, `${where}.${binding} requires schema_version 2 or 3`);
    }
    let approverKey: string | undefined;
    let launchFile: string | undefined;
    let launchFileDigest: string | undefined;
    if (binding === "approver_key") approverKey = readNonEmptyString(get(m, binding), `${where}.${binding}`);
    else if (binding === "launch_file") launchFile = readNonEmptyString(get(m, binding), `${where}.${binding}`);
    else if (binding === "launch_file_digest") launchFileDigest = readHex96(get(m, binding), `${where}.${binding}`);
    out.push({ name, mrtd, rtmr1, rtmr2, approverKey, launchFile, launchFileDigest });
  }
  return out;
}

function seedOfPin(pin: RawMeasurementPin): string | null {
  if (pin.launchFileDigest !== undefined) return launchSeedHex(hexToBytes(pin.launchFileDigest));
  const anchor = pin.launchFile ?? pin.approverKey;
  return anchor === undefined ? null : launchSeedHex(sha384(utf8Bytes(anchor)));
}

export interface SignedLogEntry {
  readonly bodyBytes: Uint8Array;
  readonly sig: string;
}

export function parseSignedLogEntryObject(
  value: Json | undefined,
  label: string,
  maxBodyBytes: number = C8S_LIMITS.MAX_LOG_ENTRY_BYTES,
): SignedLogEntry {
  const entryObj = readStrictObject(value, label, ["body", "sig"]);
  const bodyB64 = readString(get(entryObj, "body"), `${label}.body`);
  const sig = readString(get(entryObj, "sig"), `${label}.sig`);
  const bodyBytes = decodeBase64Std(bodyB64, `${label}.body`);
  if (bodyBytes.length > maxBodyBytes) {
    fail("input_too_large", `log entry exceeds maximum ${maxBodyBytes} bytes`);
  }
  return { bodyBytes, sig };
}

async function verifiedByAnyKey(keys: readonly ParsedEcPublicKey[], entry: SignedLogEntry): Promise<boolean> {
  if (entry.sig.length > C8S_LIMITS.MAX_SIGNATURE_CHARS) return false;
  let der: Uint8Array;
  try {
    der = decodeBase64Std(entry.sig.trim(), "log entry sig");
  } catch {
    return false;
  }
  if (der.length === 0) return false;
  const msg = concatBytes(SIGN_DOMAIN, entry.bodyBytes);
  for (const key of keys) {
    try {
      if (await verifyEcdsaDerSignature(key, msg, der, "SHA-256", "log_signature_invalid")) {
        return true;
      }
    } catch {
      // Signature format or curve mismatch for this candidate key: try remaining keys.
    }
  }
  return false;
}

function validateEndpoints(endpoints: readonly string[]): void {
  if (endpoints.length !== 1 && endpoints.length !== 3 && endpoints.length !== 5) {
    fail("invalid_schema", `genesis must list 1, 3, or 5 endpoints, got ${endpoints.length}`);
  }
  const seen = new Set<string>();
  for (const ep of endpoints) {
    const m = /^([^:]*):([0-9]+)$/.exec(ep);
    if (m === null) fail("invalid_schema", `genesis endpoint "${ep}" is not <host>:<port>`);
    const host = m[1]!;
    const port = Number(m[2]!);
    const isDns = host.length > 0 && host.length <= 253 && host.split(".").every((lbl) => LABEL_PATTERN.test(lbl));
    if (!(IPV4_PATTERN.test(host) || isDns) || !Number.isInteger(port) || port < 1 || port > 65535) {
      fail("invalid_schema", `genesis endpoint "${ep}" invalid host or port`);
    }
    const norm = `${host}:${port}`;
    if (seen.has(norm)) fail("invalid_schema", `genesis endpoint "${ep}" listed twice`);
    seen.add(norm);
  }
}

function canonicalSecretPath(p: string): boolean {
  if (p === "/") return true;
  if (!p.startsWith("/") || /[%*]/.test(p)) return false;
  return p
    .split("/")
    .slice(1)
    .every((seg) => seg !== "" && seg !== "." && seg !== "..");
}

function parseAcceptedBuilds(value: Json | undefined, label: string): AcceptedTaBuild[] {
  if (!Array.isArray(value) || value.length === 0) {
    fail("invalid_schema", `${label}: accepted must be a non-empty array`);
  }
  const seenMeasurements = new Set<string>();
  const builds: AcceptedTaBuild[] = [];
  for (let i = 0; i < value.length; i += 1) {
    const obj = readStrictObject(value[i], `${label}.accepted[${i}]`, ["measurements", "version"]);
    const version = readString(get(obj, "version"), `${label}.accepted[${i}].version`);
    if (!SEMVER_PATTERN.test(version)) {
      fail("invalid_schema", `${label}.accepted[${i}].version "${version}" is not valid semver`);
    }
    const rawMeasurements = readString(get(obj, "measurements"), `${label}.accepted[${i}].measurements`);
    if (seenMeasurements.has(rawMeasurements)) {
      fail("invalid_schema", `${label}.accepted[${i}]: duplicate measurements entry`);
    }
    seenMeasurements.add(rawMeasurements);
    const parsedDoc = parseStrictJsonCapped(rawMeasurements, C8S_LIMITS.MAX_TA_IMAGES_BYTES, `${label}.accepted[${i}]`);
    const pins = parseMeasurementsJson(parsedDoc.value, `${label}.accepted[${i}]`);
    for (const pin of pins) {
      if (pin.rtmr1 === undefined || pin.rtmr2 === undefined || pin.launchFile === undefined) {
        fail("invalid_schema", `${label}.accepted[${i}] (${pin.name}): must pin rtmr1, rtmr2, and launch_file`);
      }
      if (builds.length > 0 && pin.launchFile !== builds[0]!.launchFile) {
        fail("invalid_schema", `${label}.accepted[${i}] (${pin.name}): launch_file differs from first accepted build`);
      }
      const lfDigest = sha384(utf8Bytes(pin.launchFile));
      builds.push({
        name: pin.name,
        mrtd: pin.mrtd,
        rtmr1: pin.rtmr1,
        rtmr2: pin.rtmr2,
        launchFile: pin.launchFile,
        launchFileSha384Hex: bytesToLowerHex(lfDigest),
        rtmr3SeedHex: launchSeedHex(lfDigest),
      });
    }
  }
  return builds;
}

function extractSeedAllowlist(launchFileYaml: string): {
  readonly bytes: Uint8Array;
  readonly sha256Hex: string;
  readonly workloadNames: ReadonlySet<string>;
} {
  let doc: unknown;
  try {
    doc = parseYaml(launchFileYaml);
  } catch {
    fail("invalid_schema", "Trust Authority launch_file is not valid YAML");
  }
  if (doc === null || typeof doc !== "object" || !("workloads" in doc)) {
    fail("invalid_schema", "Trust Authority launch_file missing workloads field");
  }
  const workloadsRaw = (doc as { readonly workloads?: unknown }).workloads;
  if (typeof workloadsRaw !== "string") {
    fail("invalid_schema", "Trust Authority launch_file.workloads must be a string");
  }
  return parseAllowlistDocument(workloadsRaw, "seed allowlist");
}

function validateChainFloor(floor: C8sChainFloor): void {
  if (
    !/^[0-9a-f]{64}$/.test(floor.genesis) ||
    !/^[0-9a-f]{64}$/.test(floor.hash) ||
    !Number.isSafeInteger(floor.seq) ||
    floor.seq < 0 ||
    (floor.seq === 0 && floor.hash !== floor.genesis)
  ) {
    fail("invalid_schema", "chainFloor must carry valid 64-hex genesis/hash and non-negative integer seq");
  }
}

/**
 * Verifies a parsed signed genesis entry (`entries[0]`) against caller-trusted operator keys.
 * Shared single source of truth for genesis signature, self-signature, cluster label, `ca_key`
 * SPKI, member keys, and `accepted` TA builds across {@link verifyPublishedChain} and
 * {@link verifyGenesisEntry} / checkpoint verification.
 */
export async function verifySignedGenesisEntry(
  entry: SignedLogEntry,
  trustedOperatorKeys: readonly ParsedEcPublicKey[],
  maxBodyBytes: number = C8S_LIMITS.MAX_LOG_ENTRY_BYTES,
): Promise<VerifiedGenesisEntry> {
  // Genesis MUST verify under caller's trusted operator keys before its body is trusted.
  if (!(await verifiedByAnyKey(trustedOperatorKeys, entry))) {
    fail("log_signature_invalid", "genesis entry is not signed by any trusted operator key");
  }

  const parsedBody = parseStrictJsonCapped(entry.bodyBytes, maxBodyBytes, "log entry 0");
  const bodyObj = readStrictObject(parsedBody.value, "log entry 0", [
    "v",
    "cluster",
    "seq",
    "prev",
    "type",
    "payload",
  ]);
  if (readSafeInt(get(bodyObj, "v"), "log entry 0.v", 1, 1) !== 1) {
    fail("invalid_schema", "log entry 0: version must be 1");
  }
  const entryCluster = readString(get(bodyObj, "cluster"), "log entry 0.cluster");
  const entrySeq = readSafeInt(get(bodyObj, "seq"), "log entry 0.seq", 0);
  const entryPrev = readHex64(get(bodyObj, "prev"), "log entry 0.prev");
  const entryType = readString(get(bodyObj, "type"), "log entry 0.type");
  const payloadVal = get(bodyObj, "payload");
  const genesisHash = bytesToLowerHex(sha256(concatBytes(ENTRY_DOMAIN, entry.bodyBytes)));

  if (entrySeq !== 0 || entryPrev !== "0".repeat(64) || entryType !== "genesis") {
    fail("log_equivocation", "first log entry must be genesis at seq 0 with zero prev hash");
  }
  if (!LABEL_PATTERN.test(entryCluster)) {
    fail("invalid_schema", `genesis cluster "${entryCluster}" is not a valid RFC1123 label`);
  }
  const pObj = readStrictObject(payloadVal, "genesis.payload", [
    "endpoints",
    "members",
    "operator_keys",
    "ca_key",
    "accepted",
  ]);
  const endpoints = readStringArray(get(pObj, "endpoints"), "genesis.payload.endpoints");
  const members = readStringArray(get(pObj, "members"), "genesis.payload.members");
  const opPem = readString(get(pObj, "operator_keys"), "genesis.payload.operator_keys");
  const caPem = readString(get(pObj, "ca_key"), "genesis.payload.ca_key");
  validateEndpoints(endpoints);
  if (members.length !== endpoints.length) {
    fail("invalid_schema", `genesis lists ${members.length} members for ${endpoints.length} endpoints`);
  }
  const operatorKeys = await parseEcPublicKeysPem(opPem, "log_signature_invalid", "genesis.operator_keys");
  if (!(await verifiedByAnyKey(operatorKeys, entry))) {
    fail("log_signature_invalid", "genesis is not self-signed by its declared operator_keys");
  }
  const caKeys = await parseEcPublicKeysPem(caPem, "invalid_schema", "genesis.ca_key");
  if (caKeys.length !== 1) {
    fail("invalid_schema", `genesis.ca_key must hold exactly 1 key, got ${caKeys.length}`);
  }
  const caKeySpki = caKeys[0]!.spki;
  const memberPems: string[] = [];
  const memberKeys: ParsedEcPublicKey[] = [];
  for (let slot = 0; slot < members.length; slot += 1) {
    const mPem = members[slot]!;
    if (memberPems.includes(mPem)) {
      fail("invalid_schema", `genesis member key at slot ${slot} duplicated`);
    }
    const parsedM = await parseEcPublicKeysPem(mPem, "invalid_schema", `genesis.members[${slot}]`);
    if (parsedM.length !== 1) fail("invalid_schema", `genesis.members[${slot}] must hold 1 key`);
    memberPems.push(mPem);
    memberKeys.push(parsedM[0]!);
  }
  const acceptedTaBuilds = parseAcceptedBuilds(get(pObj, "accepted"), "genesis.payload");
  return {
    clusterId: entryCluster,
    genesisHash,
    caKeySpki,
    operatorKeys,
    memberKeys,
    memberPems,
    endpointCount: endpoints.length,
    acceptedTaBuilds,
  };
}

/**
 * Pure verification of a standalone signed genesis log entry (`{ body, sig }`) against
 * caller-pinned `operatorKeysPem`.
 */
export async function verifyGenesisEntry(
  entryInput: Uint8Array | string,
  operatorKeysPem: string,
  maxBytes: number = C8S_LIMITS.MAX_LOG_ENTRY_BYTES,
): Promise<VerifiedGenesisEntry> {
  const pemByteLimit = C8S_LIMITS.MAX_OPERATOR_KEYS_BYTES;
  const rawPem = operatorKeysPem;
  if (rawPem.length > pemByteLimit || utf8Bytes(rawPem).length > pemByteLimit) {
    fail("input_too_large", "operatorKeysPem exceeds maximum allowed size");
  }
  const trustedOperatorKeys = await parseEcPublicKeysPem(
    operatorKeysPem,
    "trust_anchor_invalid",
    "trustAnchorSet.operatorKeysPem",
  );
  if (typeof entryInput === "string" && entryInput.length > maxBytes) {
    fail("input_too_large", `genesisEntry: exceeds maximum ${maxBytes} bytes`);
  }
  const { value } = parseStrictJsonCapped(entryInput, maxBytes, "genesisEntry");
  const bodyCap = Math.min(maxBytes, C8S_LIMITS.MAX_LOG_ENTRY_BYTES);
  const entry = parseSignedLogEntryObject(value, "genesisEntry", bodyCap);
  return verifySignedGenesisEntry(entry, trustedOperatorKeys, bodyCap);
}

/**
 * What the chain says up to its last verified entry. `extendPublishedChain` makes a new one for each page and leaves the
 * old one as it was, so a reader can keep the last good state and read on from it. It holds the digests of all entries
 * but only the allowlist and routes in force: its size follows the policy in force and not the length of the chain.
 */
export interface C8sChainState {
  readonly clusterId: string;
  /** Hash of every entry, by seq; the last one is the head. */
  readonly hashes: readonly string[];
  /** Entry 0 as canonical `{"body","sig"}` JSON, which the bridge verifies again. */
  readonly genesisEntryJson: string;
  /** Heads that pages declared and the walk has not reached yet: seq to hash. */
  readonly declaredHeads: ReadonlyMap<number, string>;
  readonly endpointCount: number;
  readonly memberPems: readonly string[];
  readonly memberKeys: readonly ParsedEcPublicKey[];
  readonly operatorKeys: readonly ParsedEcPublicKey[];
  readonly caKeySpki: Uint8Array;
  readonly acceptedTaBuilds: readonly AcceptedTaBuild[];
  readonly nodes: readonly NodeImagePin[] | null;
  readonly routeManifestBytes: Uint8Array | null;
  readonly activePolicyBytes: Uint8Array | null;
  readonly activePolicyWorkloads: ReadonlySet<string> | null;
  readonly policyDigests: ReadonlySet<string>;
  readonly secrets: ReadonlySet<string>;
  readonly served: ServedPages;
}

/**
 * The pages a front door cuts the chain into when it is read from genesis, with what is in the last of them. Counted from
 * the entries, so it is the same however the chain was read: a reader that reads on sees one short page each time.
 */
interface ServedPages {
  readonly pages: number;
  readonly entries: number;
  readonly bytes: number;
}

function withServedEntry(served: ServedPages, value: Json): ServedPages {
  const bytes = utf8Bytes(JSON.stringify(value)).length;
  return served.pages === 0 || served.entries === C8S_LIMITS.SERVED_PAGE_ENTRIES || served.bytes + bytes > C8S_LIMITS.SERVED_PAGE_BYTES
    ? { pages: served.pages + 1, entries: 1, bytes }
    : { pages: served.pages, entries: served.entries + 1, bytes: served.bytes + bytes };
}

/** The seq a reader asks for next: `GET /.well-known/c8s/log?from=<seq>`. */
export function nextLogSeq(state: C8sChainState | null): number {
  return state === null ? 0 : state.hashes.length;
}

async function parseTrustedOperatorKeys(operatorKeysPem: string): Promise<readonly ParsedEcPublicKey[]> {
  if (utf8Bytes(operatorKeysPem).length > C8S_LIMITS.MAX_OPERATOR_KEYS_BYTES) {
    fail("input_too_large", "operatorKeysPem exceeds maximum allowed size");
  }
  return parseEcPublicKeysPem(operatorKeysPem, "trust_anchor_invalid", "trustAnchorSet.operatorKeysPem");
}

/**
 * Verifies one log page as the continuation of `state` (null: the page starts at genesis) and answers the new state,
 * with `complete` once the page's declared head is reached.
 *
 * A page shows what is missing: an entry left out, repeated or out of order breaks the seq and `prev` of the next one; a
 * page that ends early leaves `complete` false, and an empty one below the declared head is refused. So is a head behind
 * what was verified before, and one that names another hash for the same seq.
 *
 * The declared head is not signed: a server that cuts the log and lowers the head to match gets `complete`. What refuses
 * that is the head inside the Trust Authority's quoted evidence (`verifyTaEvidence`), and the caller's floor.
 *
 * `label` begins every message about the page itself.
 */
export async function extendPublishedChain(
  state: C8sChainState | null,
  page: Uint8Array | string,
  operatorKeysPem: string,
  label = "logPages[0]",
): Promise<{ readonly state: C8sChainState; readonly complete: boolean }> {
  const { value } = parseStrictJsonCapped(page, C8S_LIMITS.MAX_LOG_PAGE_BYTES, label);
  const pageObj = readStrictObject(value, label, ["entries", "head"]);
  const entriesVal = get(pageObj, "entries");
  if (!Array.isArray(entriesVal)) fail("invalid_schema", `${label}.entries must be an array`);
  if (nextLogSeq(state) + entriesVal.length > C8S_LIMITS.MAX_LOG_ENTRIES) {
    fail("input_too_large", `total log entries exceed maximum ${C8S_LIMITS.MAX_LOG_ENTRIES}`);
  }
  const headObj = readStrictObject(get(pageObj, "head"), `${label}.head`, ["v", "cluster", "seq", "hash"]);
  if (readSafeInt(get(headObj, "v"), `${label}.head.v`, 1, 1) !== 1) {
    fail("invalid_schema", `${label}.head.v must be 1`);
  }
  const head = {
    cluster: readNonEmptyString(get(headObj, "cluster"), `${label}.head.cluster`),
    seq: readSafeInt(get(headObj, "seq"), `${label}.head.seq`, 0),
    hash: readHex64(get(headObj, "hash"), `${label}.head.hash`),
  };

  let rest: readonly Json[] = entriesVal;
  let from = state;
  if (from === null) {
    if (entriesVal.length === 0) fail("invalid_schema", `${label}: log contains zero entries`);
    from = await startChain(entriesVal[0]!, await parseTrustedOperatorKeys(operatorKeysPem), label);
    rest = entriesVal.slice(1);
  }
  if (head.cluster !== from.clusterId) {
    fail("log_equivocation", `${label}.head names cluster "${head.cluster}", not "${from.clusterId}"`);
  }

  const next = await applyEntries(from, rest, label, from === state ? 0 : 1);
  const headSeq = next.hashes.length - 1;
  if (head.seq < headSeq) {
    fail("log_equivocation", `${label}: declared log head ${head.seq} is behind verified seq ${headSeq}`);
  }
  // A head stays declared until the walk reaches it; a later page may name a later one, never an earlier one.
  const declaredHeads = new Map(next.declaredHeads);
  for (const seq of declaredHeads.keys()) {
    if (head.seq < seq) fail("log_equivocation", `${label}: declared log head went back from ${seq} to ${head.seq}`);
  }
  const before = declaredHeads.get(head.seq);
  if (before !== undefined && before !== head.hash) {
    fail("log_equivocation", `${label}: two hashes declared for log head ${head.seq}`);
  }
  declaredHeads.set(head.seq, head.hash);
  for (const [seq, hash] of declaredHeads) {
    if (seq > headSeq) continue;
    if (next.hashes[seq] !== hash) {
      fail("log_equivocation", `declared log head (${seq}, ${hash}) does not match verified chain (${seq}, ${next.hashes[seq]})`);
    }
    declaredHeads.delete(seq);
  }
  const complete = head.seq === headSeq;
  if (!complete && entriesVal.length === 0) {
    fail("log_equivocation", `${label} is empty at seq ${headSeq + 1}, below declared log head ${head.seq}`);
  }
  return { state: { ...next, declaredHeads }, complete };
}

async function startChain(
  value: Json,
  trustedOperatorKeys: readonly ParsedEcPublicKey[],
  label: string,
): Promise<C8sChainState> {
  const entry = parseSignedLogEntryObject(value, `${label}.entries[0]`, C8S_LIMITS.MAX_LOG_ENTRY_BYTES);
  const genesis = await verifySignedGenesisEntry(entry, trustedOperatorKeys);
  return {
    clusterId: genesis.clusterId,
    hashes: [genesis.genesisHash],
    genesisEntryJson: JSON.stringify({
      body: readString(get(value as { readonly [k: string]: Json }, "body"), `${label}.entries[0].body`),
      sig: entry.sig,
    }),
    declaredHeads: new Map(),
    endpointCount: genesis.endpointCount,
    memberPems: genesis.memberPems,
    memberKeys: genesis.memberKeys,
    operatorKeys: genesis.operatorKeys,
    caKeySpki: genesis.caKeySpki,
    acceptedTaBuilds: genesis.acceptedTaBuilds,
    nodes: null,
    routeManifestBytes: null,
    activePolicyBytes: null,
    activePolicyWorkloads: null,
    policyDigests: new Set(),
    secrets: new Set(),
    served: withServedEntry({ pages: 0, entries: 0, bytes: 0 }, value),
  };
}

/** Applies the entries after `state`'s head. One entry's bytes are decoded at a time. */
async function applyEntries(
  state: C8sChainState,
  values: readonly Json[],
  label: string,
  offset: number,
): Promise<C8sChainState> {
  const { clusterId, endpointCount } = state;
  const hashes = [...state.hashes];
  const memberPems = [...state.memberPems];
  const memberKeys = [...state.memberKeys];
  let operatorKeys = state.operatorKeys;
  let acceptedTaBuilds = state.acceptedTaBuilds;
  let nodes = state.nodes;
  let routeManifestBytes = state.routeManifestBytes;
  let activePolicyBytes = state.activePolicyBytes;
  let activePolicyWorkloads = state.activePolicyWorkloads;
  const policyDigests = new Set(state.policyDigests);
  const secrets = new Set(state.secrets);
  let served = state.served;

  for (let i = 0; i < values.length; i += 1) {
    const idx = hashes.length;
    const entry = parseSignedLogEntryObject(values[i], `${label}.entries[${i + offset}]`, C8S_LIMITS.MAX_LOG_ENTRY_BYTES);
    served = withServedEntry(served, values[i]!);
    const byOperator = await verifiedByAnyKey(operatorKeys, entry);
    if (!byOperator && !(await verifiedByAnyKey(memberKeys, entry))) {
      fail("log_signature_invalid", `log entry ${idx}: signature does not verify against operator or member keys`);
    }

    const parsedBody = parseStrictJsonCapped(entry.bodyBytes, C8S_LIMITS.MAX_LOG_ENTRY_BYTES, `log entry ${idx}`);
    const bodyObj = readStrictObject(parsedBody.value, `log entry ${idx}`, [
      "v",
      "cluster",
      "seq",
      "prev",
      "type",
      "payload",
    ]);
    if (readSafeInt(get(bodyObj, "v"), `log entry ${idx}.v`, 1, 1) !== 1) {
      fail("invalid_schema", `log entry ${idx}: version must be 1`);
    }
    const entryCluster = readString(get(bodyObj, "cluster"), `log entry ${idx}.cluster`);
    const entrySeq = readSafeInt(get(bodyObj, "seq"), `log entry ${idx}.seq`, 0);
    const entryPrev = readHex64(get(bodyObj, "prev"), `log entry ${idx}.prev`);
    const entryType = readString(get(bodyObj, "type"), `log entry ${idx}.type`);
    const payloadVal = get(bodyObj, "payload");
    const entryHash = bytesToLowerHex(sha256(concatBytes(ENTRY_DOMAIN, entry.bodyBytes)));

    if (entryCluster !== clusterId) {
      fail("log_equivocation", `log entry ${idx}: cluster "${entryCluster}" != "${clusterId}"`);
    }
    const prevHash = hashes[idx - 1]!;
    if (entrySeq !== idx || entryPrev !== prevHash) {
      fail("log_equivocation", `log entry ${idx}: seq=${entrySeq} or prev=${entryPrev} diverges from head ${idx - 1} (${prevHash})`);
    }
    if (!byOperator && entryType !== "member") {
      fail("log_signature_invalid", `log entry ${idx} (${entryType}): requires operator signature`);
    }
    hashes.push(entryHash);

    switch (entryType) {
      case "operator-keys": {
        const pObj = readStrictObject(payloadVal, `entry ${idx}.payload`, ["keys"]);
        operatorKeys = await parseEcPublicKeysPem(
          readString(get(pObj, "keys"), `entry ${idx}.payload.keys`),
          "log_signature_invalid",
          `entry ${idx}.operator-keys`,
        );
        break;
      }
      case "member": {
        const pObj = readStrictObject(payloadVal, `entry ${idx}.payload`, ["slot", "key"]);
        const slot = readSafeInt(get(pObj, "slot"), `entry ${idx}.payload.slot`, 0, endpointCount - 1);
        const keyPem = readString(get(pObj, "key"), `entry ${idx}.payload.key`);
        const parsedM = await parseEcPublicKeysPem(keyPem, "invalid_schema", `entry ${idx}.member.key`);
        if (parsedM.length !== 1) fail("invalid_schema", `entry ${idx}.member.key must hold 1 key`);
        const dup = memberPems.findIndex((k, i) => i !== slot && k === keyPem);
        if (dup >= 0) fail("invalid_schema", `entry ${idx}: member key already holds slot ${dup}`);
        memberPems[slot] = keyPem;
        memberKeys[slot] = parsedM[0]!;
        break;
      }
      case "policy": {
        const pObj = readStrictObject(payloadVal, `entry ${idx}.payload`, ["allowlist"]);
        if (!isObject(get(pObj, "allowlist"))) {
          fail("invalid_schema", `entry ${idx}.payload.allowlist must be a JSON object`);
        }
        const rawSlice = extractRawJsonMemberSlice(parsedBody.text, ["payload", "allowlist"]);
        if (rawSlice === null) {
          fail("invalid_schema", `entry ${idx}: failed to slice raw allowlist bytes`);
        }
        const parsedAl = parseAllowlistDocument(rawSlice, `entry ${idx}.payload.allowlist`);
        policyDigests.add(`sha256:${parsedAl.sha256Hex}`);
        activePolicyBytes = parsedAl.bytes;
        activePolicyWorkloads = parsedAl.workloadNames;
        break;
      }
      case "routes": {
        const pObj = readStrictObject(payloadVal, `entry ${idx}.payload`, ["manifest", "token"]);
        readString(get(pObj, "token"), `entry ${idx}.payload.token`);
        const manifestBytes = decodeBase64Std(
          readString(get(pObj, "manifest"), `entry ${idx}.payload.manifest`),
          `entry ${idx}.payload.manifest`,
        );
        if (manifestBytes.length === 0 || manifestBytes.length > C8S_LIMITS.MAX_ROUTES_BYTES) {
          fail("invalid_schema", `entry ${idx}: routes manifest byte length invalid`);
        }
        routeManifestBytes = manifestBytes;
        break;
      }
      case "accepted": {
        const pObj = readStrictObject(payloadVal, `entry ${idx}.payload`, ["accepted"]);
        acceptedTaBuilds = parseAcceptedBuilds(get(pObj, "accepted"), `entry ${idx}.payload`);
        break;
      }
      case "nodes": {
        const pObj = readStrictObject(payloadVal, `entry ${idx}.payload`, ["nodes"]);
        const nodesDoc = parseStrictJsonCapped(
          readString(get(pObj, "nodes"), `entry ${idx}.payload.nodes`),
          C8S_LIMITS.MAX_TA_IMAGES_BYTES,
          `entry ${idx}.payload.nodes`,
        );
        const rawPins = parseMeasurementsJson(nodesDoc.value, `entry ${idx}.payload.nodes`);
        const resolvedNodes: NodeImagePin[] = [];
        for (const p of rawPins) {
          const seed = seedOfPin(p);
          if (p.rtmr1 === undefined || p.rtmr2 === undefined || seed === null) {
            fail("invalid_schema", `entry ${idx}.nodes (${p.name}): must pin rtmr1, rtmr2, and launch binding`);
          }
          resolvedNodes.push({
            name: p.name,
            mrtd: p.mrtd,
            rtmr1: p.rtmr1,
            rtmr2: p.rtmr2,
            rtmr3SeedHex: seed,
          });
        }
        nodes = resolvedNodes;
        break;
      }
      case "secret": {
        const pObj = readStrictObject(payloadVal, `entry ${idx}.payload`, ["path"], ["sealed"]);
        const path = readString(get(pObj, "path"), `entry ${idx}.payload.path`);
        if (!canonicalSecretPath(path)) {
          fail("invalid_schema", `entry ${idx}: secret path "${path}" is not canonical`);
        }
        const sealedVal = get(pObj, "sealed");
        const isDelete = sealedVal === undefined || sealedVal === null;
        if (!isDelete) readHex64(sealedVal, `entry ${idx}.payload.sealed`);
        if (isDelete) {
          if (!secrets.has(path)) fail("invalid_schema", `entry ${idx}: deletes non-existent secret "${path}"`);
          secrets.delete(path);
        } else {
          secrets.add(path);
        }
        break;
      }
      default:
        fail("invalid_schema", `log entry ${idx}: unknown entry type "${entryType}"`);
    }
  }

  return {
    ...state,
    hashes,
    memberPems,
    memberKeys,
    operatorKeys,
    acceptedTaBuilds,
    nodes,
    routeManifestBytes,
    activePolicyBytes,
    activePolicyWorkloads,
    policyDigests,
    secrets,
    served,
  };
}

/** What a completely read chain has in force, held against an optional anti-equivocation `chainFloor`. */
export function publishedChainInForce(state: C8sChainState, chainFloor?: C8sChainFloor): VerifiedPublishedChain {
  const { hashes, nodes, routeManifestBytes, acceptedTaBuilds } = state;
  const headSeq = hashes.length - 1;
  for (const seq of state.declaredHeads.keys()) {
    fail("log_equivocation", `log ends at seq ${headSeq}, below declared log head ${seq}`);
  }
  if (chainFloor !== undefined) {
    validateChainFloor(chainFloor);
    if (hashes[0] !== chainFloor.genesis) {
      fail("log_equivocation", `chain genesis ${hashes[0]} does not match floor genesis ${chainFloor.genesis}`);
    }
    if (headSeq < chainFloor.seq) {
      fail("log_equivocation", `chain head seq ${headSeq} regressed behind floor seq ${chainFloor.seq}`);
    }
    if (hashes[chainFloor.seq] !== chainFloor.hash) {
      fail(
        "log_equivocation",
        `chain equivocated at seq ${chainFloor.seq}: got ${hashes[chainFloor.seq]}, floor had ${chainFloor.hash}`,
      );
    }
  }

  if (nodes === null || nodes.length === 0 || nodes.length > C8S_LIMITS.MAX_NODE_IMAGES) {
    fail(
      "invalid_schema",
      `log entry nodes: chain must pin 1 to ${C8S_LIMITS.MAX_NODE_IMAGES} node images, found ${nodes === null ? 0 : nodes.length}`,
    );
  }
  if (routeManifestBytes === null) {
    fail("invalid_schema", "chain contains no routes entry");
  }
  if (acceptedTaBuilds.length === 0) {
    fail("invalid_schema", "chain missing accepted TA builds");
  }

  const seedAllowlist = extractSeedAllowlist(acceptedTaBuilds[0]!.launchFile);
  const pinnedPolicyDigests = new Set(state.policyDigests);
  pinnedPolicyDigests.add(`sha256:${seedAllowlist.sha256Hex}`);
  const activeBytes = state.activePolicyBytes ?? seedAllowlist.bytes;

  return {
    clusterId: state.clusterId,
    genesisHash: hashes[0]!,
    hashes,
    seq: headSeq,
    caKeySpki: state.caKeySpki,
    acceptedTaBuilds,
    nodeImages: nodes,
    routeDigest: sha256BareHex(routeManifestBytes),
    routeManifestBytes,
    activeAllowlistBytes: activeBytes,
    activeAllowlistSha256: sha256BareHex(activeBytes),
    activeAllowlistWorkloads: state.activePolicyWorkloads ?? seedAllowlist.workloadNames,
    pinnedPolicyDigests,
    servedPages: state.served.pages,
  };
}

/** Verifies a whole chain given as its pages in order, from genesis to the declared head. */
export async function verifyPublishedChain(
  logPages: readonly (Uint8Array | string)[],
  operatorKeysPem: string,
  chainFloor?: C8sChainFloor,
): Promise<VerifiedPublishedChain> {
  await parseTrustedOperatorKeys(operatorKeysPem);
  if (logPages.length > C8S_LIMITS.MAX_LOG_PAGES) {
    fail("input_too_large", `logPages count ${logPages.length} exceeds maximum ${C8S_LIMITS.MAX_LOG_PAGES}`);
  }
  let state: C8sChainState | null = null;
  for (let p = 0; p < logPages.length; p += 1) {
    ({ state } = await extendPublishedChain(state, logPages[p]!, operatorKeysPem, `logPages[${p}]`));
  }
  if (state === null) fail("invalid_schema", "logPages must contain at least one page starting at genesis");
  return publishedChainInForce(state, chainFloor);
}
