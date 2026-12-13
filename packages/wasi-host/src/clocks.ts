/** Maximum safe 32-bit signed int delay accepted by Node.js / browser `setTimeout` (~24.85 days). */
export const MAX_TIMEOUT_MS = 2_147_483_647;

const NS_PER_MS = 1_000_000n;

export type DisposablePromise<T> = Promise<T> & {
  [Symbol.dispose](): void;
};

/** Attach a `[Symbol.dispose]()` cleanup hook to any Promise for jco WASI 0.3 subtask cancellation. */
export function makeDisposablePromise<T>(promise: Promise<T>, onDispose: () => void): DisposablePromise<T> {
  let called = false;
  return Object.assign(promise, {
    [Symbol.dispose]() {
      if (called) return;
      called = true;
      onDispose();
    },
  });
}

export interface ManagedMonotonicClock {
  now(): bigint;
  getResolution(): bigint;
  waitUntil(targetNs: bigint): void | DisposablePromise<void>;
  waitFor(durationNs: bigint): void | DisposablePromise<void>;
  dispose(): void;
  [Symbol.dispose](): void;
  readonly activeTimerCount: number;
}

interface ActiveTimerEntry {
  timer: ReturnType<typeof setTimeout>;
  cancel: () => void;
}

function nsToTimeoutMs(ns: bigint): bigint {
  return (ns + 999_999n) / NS_PER_MS;
}

/**
 * Per-execution managed `wasi:clocks/monotonic-clock@0.3.0` implementation:
 * - Clamps each `setTimeout` chunk to 2^31-1 ms (preventing 32-bit overflow busy loops)
 * - Returns `DisposablePromise<void>` with `[Symbol.dispose]()` so jco's
 *   `subtask.setHostPendingResult()` cancels timers immediately on subtask cancellation
 * - Tracks all active timers for deterministic teardown on execution abort/timeout/exit
 */
export function createManagedMonotonicClock(signal?: AbortSignal): ManagedMonotonicClock {
  const activeTimers = new Set<ActiveTimerEntry>();
  let disposed = false;

  const now = (): bigint => process.hrtime.bigint();
  const getResolution = (): bigint => 1n;

  const dispose = (): void => {
    if (disposed) return;
    disposed = true;
    for (const entry of [...activeTimers]) {
      entry.cancel();
    }
    activeTimers.clear();
  };

  if (signal) {
    if (signal.aborted) {
      disposed = true;
    } else {
      signal.addEventListener('abort', dispose, { once: true });
    }
  }

  function waitUntilPending(targetNs: bigint, initialDiffNs: bigint): DisposablePromise<void> {
    let cancelled = false;
    let currentEntry: ActiveTimerEntry | null = null;

    const cancelThisWait = () => {
      if (cancelled) return;
      cancelled = true;
      const entry = currentEntry;
      currentEntry = null;
      entry?.cancel();
    };

    const promise = (async () => {
      let diffNs = initialDiffNs;
      while (diffNs > 0n && !cancelled && !disposed && !signal?.aborted) {
        const ms = nsToTimeoutMs(diffNs);
        const chunkMs = Number(ms > BigInt(MAX_TIMEOUT_MS) ? BigInt(MAX_TIMEOUT_MS) : ms);
        const completed = await new Promise<boolean>((resolve) => {
          const entry: ActiveTimerEntry = {
            timer: setTimeout(() => {
              activeTimers.delete(entry);
              if (currentEntry === entry) currentEntry = null;
              resolve(true);
            }, chunkMs),
            cancel: () => {
              clearTimeout(entry.timer);
              activeTimers.delete(entry);
              if (currentEntry === entry) currentEntry = null;
              resolve(false);
            },
          };
          currentEntry = entry;
          activeTimers.add(entry);
        });
        if (!completed || cancelled || disposed || signal?.aborted) return;
        diffNs = targetNs - now();
      }
    })();

    return makeDisposablePromise(promise, cancelThisWait);
  }

  const waitUntil = (targetNs: bigint): void | DisposablePromise<void> => {
    const diffNs = targetNs - now();
    if (diffNs <= 0n || disposed || signal?.aborted) return;
    return waitUntilPending(targetNs, diffNs);
  };

  const waitFor = (durationNs: bigint): void | DisposablePromise<void> => {
    if (durationNs <= 0n || disposed || signal?.aborted) return;
    return waitUntil(now() + durationNs);
  };

  return {
    now,
    getResolution,
    waitUntil,
    waitFor,
    dispose,
    [Symbol.dispose]() {
      dispose();
    },
    get activeTimerCount() {
      return activeTimers.size;
    },
  };
}
