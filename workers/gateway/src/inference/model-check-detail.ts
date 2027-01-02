/**
 * The detailed code of a failed model check, for the console's verification (Brief 11, ruled 2026-12-14). A
 * customer is told the public code (@gray/errors `publicCode`); the console's stack verification needs the detailed one
 * to tell a partner's fault from Gray's. It leaves Gray only for a model check (`run.caller.modelCheck`, set in intake
 * only after a signed ticket passed its check, never from a request's own strings): as a response header on an answer
 * that is not streamed, and as the stream error event's `metadata.detailed_code`. This module is the only writer of
 * either; the error-categories ratchet fails any other file of the gateway or its packages that names them.
 */

/** The response header naming a model check's detailed code (packages/verifier reads it). */
export const MODEL_CHECK_ERROR_CODE_HEADER = "x-gray-model-check-error-code";

interface Checked {
  readonly caller: { readonly modelCheck: boolean };
}

/** Sets the detailed `code` on a model check's error answer `headers`; nothing for any other request. */
export function attachModelCheckErrorCode(run: Checked, headers: Headers, code: string): void {
  if (run.caller.modelCheck) headers.set(MODEL_CHECK_ERROR_CODE_HEADER, code);
}

/**
 * The status an entry's error answer goes out with. A model check comes from a Worker, and what a Worker fetches passes
 * Cloudflare's edge, which puts a page of its own in place of a 502, headers and all: on 2026-12-30 a supplier's
 * failure came back as 16 bytes that named nobody, and counted as Gray's own. So a check is told 503, which passes; its
 * detailed code and the request's record say what it was. A customer reaches the entry itself and gets the status as it is.
 * A 504 is replaced too and stays as it is: it says the upstream may still be at work, so a check is not sent again
 * (packages/verifier `servedNothing`), which 503 would have it do. No check was answered one in the two weeks before.
 */
export function entryErrorStatus(run: Checked & { readonly lane: unknown }, status: number): number {
  return run.lane !== null && run.caller.modelCheck && status === 502 ? 503 : status;
}

/** The metadata a model check's stream error event carries for the detailed `code`; undefined for any other request. */
export function modelCheckFrameMetadata(run: Checked, code: string): Readonly<Record<string, string>> | undefined {
  return run.caller.modelCheck ? { detailed_code: code } : undefined;
}
