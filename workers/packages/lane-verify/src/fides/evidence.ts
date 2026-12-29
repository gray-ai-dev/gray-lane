/** Reading `fides-evidence/2`, and the hashes that tie its parts to the TDX quote. */
import { bytesToLowerHex, jcsBytes, sha256BareHex } from "@gray/attest";
import { get, isObject, type Json } from "@gray/json";
import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import {
  concatBytes,
  decodeBase64Std,
  hexToBytes,
  parseStrictJsonCapped,
  readHex64,
  readHex96,
  readNonEmptyString,
  readSafeInt,
  readStrictObject,
  readString,
} from "../c8s/json.ts";
import type { NvidiaCcDevice } from "../nvidia-cc/index.ts";
import { GPU_NODE, readTime } from "./allowlist.ts";
import { fail, FIDES_LIMITS, type FidesServedUnit } from "./types.ts";

const CONFIG_EVENT = "fides.config/1";

export interface FidesEvidence {
  readonly sha256: string;
  readonly spkiSha256: string;
  readonly nonce: string;
  readonly quote: Uint8Array;
  /** The digests of the RTMR3 events, with their types. */
  readonly rtmr3Events: readonly { readonly type: string; readonly digest: string }[];
  readonly configBytes: Uint8Array;
  readonly groups: readonly (readonly NvidiaCcDevice[])[];
}

function array(value: Json | undefined, label: string, max: number): readonly Json[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > max) fail("invalid_schema", `${label}: expected 1..${max} items`);
  return value;
}

export function parseEvidence(body: Uint8Array | string): FidesEvidence {
  const { bytes, value: root } = parseStrictJsonCapped(body, FIDES_LIMITS.MAX_EVIDENCE_BYTES, "evidence");
  readStrictObject(root, "evidence", ["v", "subject", "nonce", "issued_at", "tee", "accelerators", "config"]);
  // `issued_at` is signed by nothing: only its form is checked, and age is counted from the caller's challenge.
  readTime(get(root, "issued_at"), "evidence.issued_at");
  if (get(root, "v") !== "fides-evidence/2") fail("invalid_schema", 'evidence.v: expected "fides-evidence/2"');
  const subject = readStrictObject(get(root, "subject"), "evidence.subject", ["spki_sha256"]);
  const tee = readStrictObject(get(root, "tee"), "evidence.tee", ["platform", "quote", "event_log"], ["collateral"]);
  if (get(tee, "platform") !== "intel-tdx") fail("invalid_schema", "evidence.tee.platform: only intel-tdx is supported");
  const config = readStrictObject(get(root, "config"), "evidence.config", ["kind", "canonical"]);
  if (get(config, "kind") !== GPU_NODE) fail("invalid_schema", `evidence.config.kind: expected "${GPU_NODE}"`);

  const events = array(get(tee, "event_log"), "evidence.tee.event_log", FIDES_LIMITS.MAX_EVENTS).map((raw, i) => {
    const at = `evidence.tee.event_log[${i}]`;
    const event = readStrictObject(raw, at, ["rtmr", "type", "digest"]);
    return {
      rtmr: readSafeInt(get(event, "rtmr"), `${at}.rtmr`, 0, 3),
      type: readString(get(event, "type"), `${at}.type`),
      digest: readHex96(get(event, "digest"), `${at}.digest`),
    };
  });

  const groups = array(get(root, "accelerators"), "evidence.accelerators", 8).map((raw, g) => {
    const at = `evidence.accelerators[${g}]`;
    // `arch` and `in_tee_gate` are the node's own statements, signed by nothing, and are not used.
    const group = readStrictObject(raw, at, ["platform", "devices"], ["arch", "in_tee_gate"]);
    if (get(group, "platform") !== "nvidia-cc") fail("invalid_schema", `${at}.platform: only nvidia-cc is supported`);
    return array(get(group, "devices"), `${at}.devices`, 16).map((item, d): NvidiaCcDevice => {
      const label = `${at}.devices[${d}]`;
      const device = readStrictObject(item, label, ["index", "evidence", "cert_chain"]);
      return {
        evidence: decodeBase64Std(readNonEmptyString(get(device, "evidence"), `${label}.evidence`), `${label}.evidence`),
        certChainPem: new TextDecoder("latin1").decode(
          decodeBase64Std(readNonEmptyString(get(device, "cert_chain"), `${label}.cert_chain`), `${label}.cert_chain`),
        ),
      };
    });
  });

  return {
    sha256: sha256BareHex(bytes),
    spkiSha256: readHex64(get(subject, "spki_sha256"), "evidence.subject.spki_sha256"),
    nonce: readHex64(get(root, "nonce"), "evidence.nonce"),
    quote: decodeBase64Std(readNonEmptyString(get(tee, "quote"), "evidence.tee.quote"), "evidence.tee.quote"),
    rtmr3Events: events.filter((event) => event.rtmr === 3),
    configBytes: decodeBase64Std(readNonEmptyString(get(config, "canonical"), "evidence.config.canonical"), "evidence.config.canonical"),
    groups,
  };
}

/** `fides-ratls/2`: the 64 bytes the quote must carry for this TLS key, nonce and GPU evidence. */
export function expectedReportData(spkiSha256: string, nonce: string, groups: readonly (readonly NvidiaCcDevice[])[]): Uint8Array {
  return sha512(jcsBytes({
    v: "fides-ratls/2",
    spki_sha256: spkiSha256,
    nonce,
    accelerators: groups.map((devices) => devices.map((device) => sha256BareHex(device.evidence))),
  }));
}

/** The nonce each GPU signs: SHA-256 of the TLS key's hash and the challenge. */
export function deviceNonce(spkiSha256: string, nonce: string): Uint8Array {
  return sha256(concatBytes(hexToBytes(spkiSha256), hexToBytes(nonce)));
}

/** Requires the configuration to be RTMR3's one event, and returns the RTMR3 that gives. */
export function replayConfigRtmr3(evidence: FidesEvidence): string {
  const digest = sha384(evidence.configBytes);
  const [event] = evidence.rtmr3Events;
  if (evidence.rtmr3Events.length !== 1 || event!.type !== CONFIG_EVENT || event!.digest !== bytesToLowerHex(digest)) {
    fail("config_not_measured", "RTMR3's one event is not the measurement of this configuration");
  }
  return bytesToLowerHex(sha384(concatBytes(new Uint8Array(48), digest)));
}

export interface FidesNodeConfig {
  readonly executor: string;
  readonly units: readonly FidesServedUnit[];
}

/** Reads what the measured configuration promises. The allowlist decides whether the configuration is approved. */
export function parseConfig(bytes: Uint8Array): FidesNodeConfig {
  const { value: root } = parseStrictJsonCapped(bytes, FIDES_LIMITS.MAX_CONFIG_BYTES, "config");
  if (get(root, "kind") !== GPU_NODE) fail("config_policy_violation", `config.kind: expected "${GPU_NODE}"`);
  const gateway = get(root, "gateway") ?? null;
  if (get(gateway, "ticket_mode") !== "required") fail("config_policy_violation", "the node serves requests without a gateway ticket");
  const routes = get(get(root, "attestation") ?? null, "may_route_to");
  if (!Array.isArray(routes) || routes.length !== 0) fail("config_policy_violation", "the node may forward requests to other nodes");

  const models = get(root, "models") ?? null;
  const units = get(models, "units");
  const names = get(models, "names");
  if (units === undefined || !isObject(units) || Object.keys(units).length === 0 || names === undefined || !isObject(names)) {
    fail("invalid_schema", "config.models: expected units and names");
  }
  const unitOf = new Map(Object.keys(names).map((name) => [name, get(get(names, name) ?? null, "unit")]));
  for (const [name, unit] of unitOf) {
    if (typeof unit !== "string" || get(units, unit) === undefined) fail("invalid_schema", `config.models.names.${name}: names no unit`);
  }
  return {
    executor: readNonEmptyString(get(gateway, "executor"), "config.gateway.executor"),
    units: Object.keys(units).map((unit): FidesServedUnit => {
      const at = `config.models.units.${unit}`;
      const body = get(units, unit) ?? null;
      const weights = get(body, "weights") ?? null;
      return {
        unit,
        names: [...unitOf].filter(([, target]) => target === unit).map(([name]) => name),
        model: readNonEmptyString(get(body, "model"), `${at}.model`),
        revision: readNonEmptyString(get(body, "revision"), `${at}.revision`),
        weightsManifestSha256: readHex64(get(weights, "manifest_sha256"), `${at}.weights.manifest_sha256`),
        verityRootHash: readHex64(get(weights, "verity_roothash"), `${at}.weights.verity_roothash`),
        image: readNonEmptyString(get(body, "image"), `${at}.image`),
      };
    }),
  };
}
