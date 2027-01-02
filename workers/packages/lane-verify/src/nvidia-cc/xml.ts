/**
 * The XML subset NVIDIA's signed reference manifests are written in, and its Canonical XML 1.1 form.
 *
 * Elements, attributes, namespace declarations and plain text only. A document type, processing instruction, comment,
 * CDATA section, entity or character reference, carriage return, or non-ASCII name fails: within what is left,
 * canonicalization is sorting, namespace pruning and expanding empty elements, and the text that is digested is the
 * text that is read. The maintained XML signature libraries need Node's crypto and a DOM, which workerd lacks.
 */
import { fail } from "./types.ts";

const CODE = "rim_invalid";
const NAME = /[A-Za-z_][A-Za-z0-9_.-]*(?::[A-Za-z_][A-Za-z0-9_.-]*)?/y;
const MAX_DEPTH = 16;

export interface XmlAttribute {
  readonly name: string;
  readonly uri: string;
  readonly local: string;
  readonly value: string;
}

export interface XmlElement {
  readonly name: string;
  readonly uri: string;
  readonly local: string;
  readonly attributes: readonly XmlAttribute[];
  /** Every prefix in scope here ("" is the default namespace). */
  readonly scope: ReadonlyMap<string, string>;
  readonly children: readonly (XmlElement | string)[];
}

export function parseXml(source: string): XmlElement {
  let at = 0;
  const bad = (what: string): never => fail(CODE, `reference manifest XML: ${what} at ${at}`);
  if (/[\r&\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffe\uffff]/.test(source)) bad("unsupported character or reference");

  const name = (): string => {
    NAME.lastIndex = at;
    const match = NAME.exec(source);
    if (match === null) return bad("expected a name");
    at += match[0].length;
    return match[0];
  };
  const space = (): boolean => {
    const from = at;
    while (source[at] === " " || source[at] === "\n" || source[at] === "\t") at += 1;
    return at > from;
  };
  const expect = (token: string): void => {
    if (!source.startsWith(token, at)) bad(`expected "${token}"`);
    at += token.length;
  };
  const resolve = (scope: ReadonlyMap<string, string>, qname: string, isAttribute: boolean): { uri: string; local: string } => {
    const colon = qname.indexOf(":");
    if (colon < 0) return { uri: isAttribute ? "" : scope.get("") ?? "", local: qname };
    const uri = scope.get(qname.slice(0, colon));
    if (uri === undefined) return bad(`undeclared prefix in "${qname}"`);
    return { uri, local: qname.slice(colon + 1) };
  };

  const element = (parent: ReadonlyMap<string, string>, depth: number): XmlElement => {
    if (depth > MAX_DEPTH) bad("too deep");
    expect("<");
    const tag = name();
    const scope = new Map(parent);
    const declared = new Set<string>();
    const raw: { name: string; value: string }[] = [];
    for (;;) {
      const spaced = space();
      if (source[at] === ">" || source[at] === "/") break;
      if (!spaced) bad("expected white space before an attribute");
      const attribute = name();
      expect("=");
      expect('"');
      const end = source.indexOf('"', at);
      if (end < 0) bad("unterminated attribute");
      const value = source.slice(at, end);
      if (/[<\n\t]/.test(value)) bad("unsupported character in an attribute");
      at = end + 1;
      if (attribute === "xmlns" || attribute.startsWith("xmlns:")) {
        const prefix = attribute === "xmlns" ? "" : attribute.slice(6);
        if (value === "" || prefix === "xml" || prefix === "xmlns" || declared.has(prefix)) bad("unsupported namespace declaration");
        declared.add(prefix);
        scope.set(prefix, value);
      } else {
        raw.push({ name: attribute, value });
      }
    }
    const attributes = raw.map(({ name: qname, value }) => ({ name: qname, value, ...resolve(scope, qname, true) }));
    if (new Set(attributes.map((a) => `${a.uri} ${a.local}`)).size !== attributes.length) bad("duplicate attribute");
    const node = { name: tag, ...resolve(scope, tag, false), attributes, scope };
    if (source[at] === "/") {
      expect("/>");
      return { ...node, children: [] };
    }
    expect(">");
    const children: (XmlElement | string)[] = [];
    for (;;) {
      const next = source.indexOf("<", at);
      if (next < 0) bad("unterminated element");
      if (next > at) {
        const content = source.slice(at, next);
        if (content.includes(">")) bad("unsupported character in text");
        children.push(content);
        at = next;
      }
      if (source[at + 1] === "/") {
        expect(`</${tag}`);
        space();
        expect(">");
        return { ...node, children };
      }
      children.push(element(scope, depth + 1));
    }
  };

  space();
  const root = element(new Map(), 0);
  space();
  if (at !== source.length) bad("content after the document element");
  return root;
}

const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * Canonical XML 1.1 of `element`, leaving out the child `omit` (the enveloped signature). An element canonicalized on
 * its own (SignedInfo) carries every namespace in its scope, as inclusive canonicalization requires.
 */
export function canonicalize(element: XmlElement, omit?: XmlElement): string {
  const out: string[] = [];
  const write = (node: XmlElement, rendered: ReadonlyMap<string, string>): void => {
    const namespaces = [...node.scope].filter(([prefix, uri]) => rendered.get(prefix) !== uri).sort((a, b) => byCodeUnit(a[0], b[0]));
    const attributes = [...node.attributes].sort((a, b) => byCodeUnit(a.uri, b.uri) || byCodeUnit(a.local, b.local));
    out.push("<", node.name);
    for (const [prefix, uri] of namespaces) out.push(prefix === "" ? " xmlns" : ` xmlns:${prefix}`, '="', uri, '"');
    for (const attribute of attributes) out.push(" ", attribute.name, '="', attribute.value, '"');
    out.push(">");
    for (const child of node.children) {
      if (child === omit) continue;
      if (typeof child === "string") out.push(child);
      else write(child, node.scope);
    }
    out.push("</", node.name, ">");
  };
  write(element, new Map());
  return out.join("");
}

/** The element children of `parent`; text between them must be white space. */
export function elementsOf(parent: XmlElement): XmlElement[] {
  return parent.children.filter((child): child is XmlElement => {
    if (typeof child !== "string") return true;
    if (child.trim() !== "") fail(CODE, `reference manifest XML: unexpected text in ${parent.name}`);
    return false;
  });
}

/** The one element child of `parent` named `{uri}local`. */
export function only(parent: XmlElement, uri: string, local: string): XmlElement {
  const found = elementsOf(parent).filter((child) => child.uri === uri && child.local === local);
  if (found.length !== 1) fail(CODE, `reference manifest XML: expected one ${local} in ${parent.name}, found ${found.length}`);
  return found[0]!;
}

export function attribute(element: XmlElement, local: string, uri = ""): string {
  const found = element.attributes.find((a) => a.local === local && a.uri === uri);
  if (found === undefined) return fail(CODE, `reference manifest XML: ${element.name} has no ${local}`);
  return found.value;
}

export function textOf(element: XmlElement): string {
  if (element.children.length !== 1 || typeof element.children[0] !== "string") {
    return fail(CODE, `reference manifest XML: ${element.name} is not plain text`);
  }
  return element.children[0];
}
