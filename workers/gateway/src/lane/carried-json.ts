/**
 * What @gray/protocol's readers of reasoning carriers (translate/carrier.ts `Carrier.decode`, `Carrier.decodeBytes`,
 * `splitId`) would parse, for the gateway to count before they run. It spells the same markers as they do;
 * test/lane/json-text-forms.test.ts holds the two together, by their source and by running them.
 */

/** `<id>__gts_<base64url>`, `<id>__gtr_<base64url>`: a tool call id with a signature. */
export const SIGNATURE_MARKERS: readonly string[] = ["__gts_", "__gtr_"];
/** `__grr_<base64url(carrier)>`, after either: a tool call id with a turn's reasoning. */
export const REASONING_MARKER = "__grr_";
/** `gr1.<origin>.<base64url(JSON)>`. */
export const CARRIER_PREFIX = "gr1.";
/** Every carrier in base64 begins so: "gr1" is three whole bytes. */
const CARRIER_BASE64 = "Z3Ix";

/** The bytes of base64 or base64url `text`, one character each; undefined when it is neither. */
function decoded(text: string): string | undefined {
  try {
    return atob(text.replaceAll("-", "+").replaceAll("_", "/"));
  } catch {
    return undefined;
  }
}

/**
 * The JSON of every carrier a reader of `text` may parse, not parsed, one character for each byte: of `text` itself, of it
 * in base64, and, for a tool call id, of what its suffixes hold, each read alone and before the reasoning suffix. It never
 * misses one these read; it may name one they pass over.
 */
export function carriedJson(text: string, id: boolean): string[] {
  const found: string[] = [];
  const read = (held: string | undefined): void => {
    const carrier = held?.startsWith(CARRIER_BASE64) === true ? decoded(held) : held;
    if (carrier?.startsWith(CARRIER_PREFIX) !== true) return;
    const json = decoded(carrier.slice(carrier.indexOf(".", CARRIER_PREFIX.length) + 1));
    if (json !== undefined) found.push(json);
  };
  read(text);
  if (!id) return found;
  const r = text.indexOf(REASONING_MARKER);
  if (r >= 0) read(decoded(text.slice(r + REASONING_MARKER.length)));
  for (const rest of r >= 0 ? [text, text.slice(0, r)] : [text]) {
    for (const marker of SIGNATURE_MARKERS) {
      const at = rest.indexOf(marker);
      if (at >= 0) read(decoded(rest.slice(at + marker.length)));
    }
  }
  return found;
}
