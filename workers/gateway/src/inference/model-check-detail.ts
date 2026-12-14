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

/** The metadata a model check's stream error event carries for the detailed `code`; undefined for any other request. */
export function modelCheckFrameMetadata(run: Checked, code: string): Readonly<Record<string, string>> | undefined {
  return run.caller.modelCheck ? { detailed_code: code } : undefined;
}
