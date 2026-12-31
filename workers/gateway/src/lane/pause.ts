import type { StreamTimers } from "../client.ts";

/**
 * Sleeps for `ms` on the injected request timers when present (or platform `setTimeout`), waking early with `false` if
 * `signal` aborts. Shared by video-store and continuation retry loops so fake-clock tests stay deterministic.
 */
export function pauseMs(timers: Pick<StreamTimers, "setTimeout" | "clearTimeout"> | undefined, ms: number, signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) return Promise.resolve(false);
  if (ms <= 0) return Promise.resolve(true);
  return new Promise<boolean>((resolve) => {
    let handle: unknown = null;
    const onAbort = (): void => {
      if (handle !== null) {
        if (timers !== undefined) timers.clearTimeout(handle);
        else clearTimeout(handle as ReturnType<typeof setTimeout>);
      }
      resolve(false);
    };
    const done = (): void => {
      signal?.removeEventListener("abort", onAbort);
      resolve(true);
    };
    if (signal !== undefined) signal.addEventListener("abort", onAbort, { once: true });
    handle = timers !== undefined ? timers.setTimeout(done, ms) : setTimeout(done, ms);
  });
}
