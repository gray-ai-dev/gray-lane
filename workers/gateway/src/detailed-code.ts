/**
 * The detailed code of an error answer, for its request record (Brief 11). A customer is told the public code
 * (@gray/errors `publicCode`, in the body `render()` writes); Gray records the detailed one. A record that reads its code
 * from the answer (public-record.ts `errorCodeOf`) would read the public code, so the route that renders the answer
 * remembers the detailed code here, by the Response object, in this isolate only: it is never a header or body byte.
 */
const DETAILED = new WeakMap<Response, string>();

/** `response`, remembered as the answer to an error whose detailed code is `code`. */
export function withDetailedCode(response: Response, code: string): Response {
  DETAILED.set(response, code);
  return response;
}

/** The detailed code `withDetailedCode` remembered for `response`, if any. */
export function detailedCodeOf(response: Response): string | undefined {
  return DETAILED.get(response);
}
