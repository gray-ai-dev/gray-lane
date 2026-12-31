/**
 * OpenSSH signatures (`ssh-keygen -Y sign`, PROTOCOL.sshsig) by a pinned key: Ed25519, and the two FIDO2 kinds
 * (PROTOCOL.u2f), which must also carry the user-presence flag.
 */
import { ed25519Verify, utf8Bytes } from "@gray/attest";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { concatBytes, constantTimeEqual, decodeBase64Std } from "../c8s/json.ts";
import { C8sFail } from "../c8s/types.ts";
import { fail, FIDES_LIMITS, type FidesFailureCode } from "./types.ts";

const MAGIC = utf8Bytes("SSHSIG");
const ED25519 = "ssh-ed25519";
const SK_ED25519 = "sk-ssh-ed25519@openssh.com";
const SK_ECDSA = "sk-ecdsa-sha2-nistp256@openssh.com";
const USER_PRESENT = 0x01;

export interface SshPublicKey {
  readonly type: typeof ED25519 | typeof SK_ED25519 | typeof SK_ECDSA;
  /** The whole wire-format key: what a signature must embed. */
  readonly blob: Uint8Array;
  /** Ed25519: 32 bytes. ECDSA: the 65-byte uncompressed point. */
  readonly key: Uint8Array;
  /** FIDO2 keys only: the relying party ("ssh:..."). */
  readonly application: Uint8Array | null;
  readonly fingerprint: string;
}

/** Reads SSH wire format: every read is bounds-checked, and `done` requires the end. */
class Reader {
  private at = 0;
  private readonly bytes: Uint8Array;
  private readonly code: FidesFailureCode;
  private readonly label: string;
  constructor(bytes: Uint8Array, code: FidesFailureCode, label: string) {
    this.bytes = bytes;
    this.code = code;
    this.label = label;
  }
  take(count: number): Uint8Array {
    if (this.at + count > this.bytes.length) fail(this.code, `${this.label}: truncated`);
    this.at += count;
    return this.bytes.subarray(this.at - count, this.at);
  }
  u32(): number {
    const b = this.take(4);
    return b[0]! * 0x1000000 + ((b[1]! << 16) | (b[2]! << 8) | b[3]!);
  }
  string(): Uint8Array {
    return this.take(this.u32());
  }
  text(): string {
    return new TextDecoder("latin1").decode(this.string());
  }
  done(): void {
    if (this.at !== this.bytes.length) fail(this.code, `${this.label}: trailing bytes`);
  }
}

function sshString(bytes: Uint8Array): Uint8Array {
  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, bytes.length, false);
  return concatBytes(length, bytes);
}

function base64(source: string, code: FidesFailureCode, label: string): Uint8Array {
  try {
    return decodeBase64Std(source, label);
  } catch (error) {
    if (error instanceof C8sFail) fail(code, error.message);
    throw error;
  }
}

/** Parses one OpenSSH public key line (`<type> <base64> [comment]`). */
export function parseSshPublicKey(line: string): SshPublicKey {
  const code = "trust_anchor_invalid";
  const [type, encoded] = line.trim().split(/\s+/);
  if (encoded === undefined || (type !== ED25519 && type !== SK_ED25519 && type !== SK_ECDSA)) {
    fail(code, `owner key: unsupported type "${type}"`);
  }
  const blob = base64(encoded, code, "owner key");
  const reader = new Reader(blob, code, "owner key");
  if (reader.text() !== type) fail(code, "owner key: the line and the key name different types");
  if (type === SK_ECDSA && reader.text() !== "nistp256") fail(code, "owner key: unsupported curve");
  const key = reader.string();
  if (type === SK_ECDSA ? key.length !== 65 || key[0] !== 0x04 : key.length !== 32) fail(code, "owner key: wrong key length");
  const application = type === ED25519 ? null : reader.string();
  reader.done();
  const digest = btoa(String.fromCharCode(...sha256(blob))).replace(/=+$/, "");
  return { type, blob, key, application, fingerprint: `SHA256:${digest}` };
}

async function verifyEcdsaP256(point: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
  const code = "allowlist_signature_invalid";
  const reader = new Reader(signature, code, "allowlist signature");
  const raw = new Uint8Array(64);
  for (const offset of [0, 32]) {
    let part = reader.string();
    if (part.length > 1 && part[0] === 0) part = part.subarray(1);
    if (part.length === 0 || part.length > 32) fail(code, "allowlist signature: invalid ECDSA integer");
    raw.set(part, offset + 32 - part.length);
  }
  reader.done();
  const key = await crypto.subtle.importKey("raw", point, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, raw, message);
}

/**
 * Verifies an armored SSHSIG over `message` in `namespace`, hashed with SHA-512, by one of `owners`.
 * Returns the key that signed.
 */
export async function verifySshSignature(
  armored: string,
  message: Uint8Array,
  namespace: string,
  owners: readonly SshPublicKey[],
): Promise<SshPublicKey> {
  const code = "allowlist_signature_invalid";
  if (armored.length > FIDES_LIMITS.MAX_SIGNATURE_CHARS) fail("input_too_large", "allowlist signature too large");
  const match = /^-----BEGIN SSH SIGNATURE-----\n([A-Za-z0-9+/=\n]+)\n-----END SSH SIGNATURE-----\n?$/.exec(armored);
  if (match === null) fail(code, "allowlist signature: not an armored SSH signature");
  const blob = new Reader(base64(match[1]!, code, "allowlist signature"), code, "allowlist signature");
  if (!constantTimeEqual(blob.take(6), MAGIC) || blob.u32() !== 1) fail(code, "allowlist signature: not SSHSIG version 1");
  const embedded = blob.string();
  const signedNamespace = blob.text();
  const reserved = blob.string();
  const hash = blob.text();
  const signature = new Reader(blob.string(), code, "allowlist signature");
  blob.done();

  const owner = owners.find((candidate) => constantTimeEqual(candidate.blob, embedded));
  if (owner === undefined) fail(code, "allowlist signature: not by a pinned owner key");
  if (signedNamespace !== namespace) fail(code, `allowlist signature: made for namespace "${signedNamespace}"`);
  if (reserved.length !== 0) fail(code, "allowlist signature: reserved field is set");
  if (hash !== "sha512") fail(code, `allowlist signature: unsupported hash "${hash}"`);

  const signed = concatBytes(MAGIC, sshString(utf8Bytes(namespace)), sshString(reserved), sshString(utf8Bytes(hash)), sshString(sha512(message)));
  if (signature.text() !== owner.type) fail(code, "allowlist signature: its type is not the key's");
  const raw = signature.string();
  let valid: boolean;
  if (owner.application === null) {
    signature.done();
    valid = raw.length === 64 && (await ed25519Verify(owner.key, signed, raw));
  } else {
    // A FIDO2 authenticator signs SHA-256(application) || flags || counter || SHA-256(message).
    const tail = signature.take(5);
    signature.done();
    if ((tail[0]! & USER_PRESENT) === 0) fail(code, "allowlist signature: the key's owner was not present");
    const assertion = concatBytes(sha256(owner.application), tail, sha256(signed));
    valid = owner.type === SK_ECDSA
      ? await verifyEcdsaP256(owner.key, assertion, raw)
      : raw.length === 64 && (await ed25519Verify(owner.key, assertion, raw));
  }
  if (!valid) fail(code, "allowlist signature: invalid");
  return owner;
}
