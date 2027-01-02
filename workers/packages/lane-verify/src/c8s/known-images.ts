/**
 * Worker images of signed C8s releases, by their TDX measurements.
 *
 * This list accepts and refuses nothing. The operator's signature on the chain decides which images run; the list says
 * which of them are images somebody at Gray has compared with a signed release. A pin that is not here is reported
 * (`C8sNodeImageFact.release` is null), and the entry raises an alert about it once.
 *
 * To add a release: verify the Sigstore bundle of its guest statement, signed by
 * the publisher's own release workflow (docs/design/attested-upstream-rollout.md section 4.4 names it), check that the statement's digest of
 * `worker-tdx-manifest.json` is the file's SHA-256, and copy the file's `tdx` measurements.
 */
export interface C8sKnownNodeImage {
  readonly release: string;
  readonly mrtd: string;
  readonly rtmr1: string;
  readonly rtmr2: string;
}

export const C8S_KNOWN_NODE_IMAGES: readonly C8sKnownNodeImage[] = Object.freeze([
  {
    release: "v0.144.0",
    mrtd: "9309eaae9c151e766de0f97b1d1aaeb76b8c8c366080803943fb566521c8f0cf00a142d8b7b0683ed1d42c5a27198ba1",
    rtmr1: "4298aadd1a2e30d9241588dd774fd86b35c0083317e9cd75aed597111b9c0340ff0e6bc9738d40c93345895ad5e0e4e6",
    rtmr2: "492b6686b1c798f469c4b8fc1f26ae8eca68907149ef9799d92a681c3b0dd5c6338a4039a0b1a2fd531a33427077f4f9",
  },
  {
    release: "v0.145.0",
    mrtd: "9309eaae9c151e766de0f97b1d1aaeb76b8c8c366080803943fb566521c8f0cf00a142d8b7b0683ed1d42c5a27198ba1",
    rtmr1: "ff4dde0a4fab60085e7cef23a966c1a7620a923c859c95f9cb3ae96b36bf6ef9bb248b76b779d95b2b7b79afbd978aaa",
    rtmr2: "0ccac37761148827d36a65518eb4bedc87830ac328a9c47146f1b8be3f53a5b32b61abb701dc00193bee4027892076d2",
  },
]);

/** The signed release whose worker image has exactly these measurements, or null. */
export function knownNodeImageRelease(image: { readonly mrtd: string; readonly rtmr1: string; readonly rtmr2: string }): string | null {
  const known = C8S_KNOWN_NODE_IMAGES.find(
    (k) => k.mrtd === image.mrtd && k.rtmr1 === image.rtmr1 && k.rtmr2 === image.rtmr2,
  );
  return known?.release ?? null;
}
