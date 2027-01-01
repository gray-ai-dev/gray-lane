import type { PeerReleaseList } from "@gray/lane-verify";

/**
 * The release list a registry verified last, so that one copy is read and verified once. `BridgePeerVerifier.list` gives the same object until
 * it has read the list again, so the copy is known by identity: another object is another copy, whatever its text.
 *
 * A verification counts from the second it was made to the second the list itself stops counting (`currentUntil`, its
 * expiry or its freshness document's). Past that, before it (a clock set back) or with another copy the list is verified
 * anew. Only a verification that passed is kept.
 */
export class VerifiedList {
  #list: PeerReleaseList | null = null;
  #from = 0;
  #until = 0;

  holds(list: PeerReleaseList, nowSec: number): boolean {
    return this.#list === list && nowSec >= this.#from && nowSec < this.#until;
  }

  keep(list: PeerReleaseList, nowSec: number, currentUntil: bigint | null): void {
    this.#list = currentUntil === null ? null : list;
    this.#from = nowSec;
    this.#until = currentUntil === null ? 0 : Number(currentUntil);
  }
}
