/**
 * The content store over an R2 bucket: the one the gateway writes request content with, and the one the console's and
 * the content Worker's tests write their fixtures with (moved here from the gateway's src/content.ts on 2026-12-14 so
 * those tests no longer import the gateway's sources, and with them about 90 gateway files into their CI inputs).
 */
import type { ContentStore } from "./writer.ts";

/** The part of an R2 bucket the store uses. */
export interface R2ContentBucket {
  head(key: string): Promise<R2Object | null>;
  put(key: string, value: ReadableStream, options?: R2PutOptions): Promise<R2Object | null>;
  delete(keys: string | string[]): Promise<void>;
}

/**
 * R2 as the writer needs it (content.md 3.3): each object written once, create-only (an
 * `If-None-Match: *` condition, which R2 checks atomically: the second write of a key gets null), with
 * its SHA-256 (R2 refuses bytes that do not match) and the digest in its metadata, as a
 * FixedLengthStream of the sealed chunks, never joined into one buffer. A null answer is told apart by
 * the object's metadata: the same digest is an earlier attempt that did write.
 */
export function r2ContentStore(bucket: R2ContentBucket): ContentStore {
  return {
    async put(key, parts, length, sha256) {
      const { readable, writable } = new FixedLengthStream(length);
      const writer = writable.getWriter();
      const pumping = (async () => {
        for (const p of parts) await writer.write(p);
        await writer.close();
      })();
      pumping.catch(() => {});
      let written: R2Object | null;
      try {
        written = await bucket.put(key, readable, {
          onlyIf: new Headers({ "if-none-match": "*" }),
          sha256,
          customMetadata: { sha256 },
          httpMetadata: { contentType: "application/octet-stream" },
        });
      } catch (error) {
        writer.abort(error).catch(() => {});
        throw error;
      }
      await pumping.catch(() => {});
      if (written !== null) return "stored";
      const head = await bucket.head(key);
      return head?.customMetadata?.sha256 === sha256 ? "same" : "conflict";
    },
    async delete(keys) {
      // R2 deletes at most 1,000 keys a call (developers.cloudflare.com/r2/api/workers/workers-api-reference/).
      for (let at = 0; at < keys.length; at += 1000) await bucket.delete(keys.slice(at, at + 1000));
    },
  };
}
