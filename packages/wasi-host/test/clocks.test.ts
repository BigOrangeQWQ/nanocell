import { describe, expect, it } from 'vitest';
import { SqliteVfs } from '@nanocell/vfs';
import { createManagedMonotonicClock } from '../src/index.js';

describe('ManagedMonotonicClock & Symbol.dispose integration', () => {
  it('disposes a 1-hour waitFor timer immediately via Promise[Symbol.dispose]() (jco subtask cancellation)', async () => {
    const clock = createManagedMonotonicClock();
    const waitPromise = clock.waitFor(3600n * 1_000_000_000n);
    expect(waitPromise).toBeDefined();
    expect(clock.activeTimerCount).toBe(1);

    // Invoke Symbol.dispose directly on the returned Promise (exact protocol jco calls)
    waitPromise![Symbol.dispose]();
    await waitPromise;

    expect(clock.activeTimerCount).toBe(0);
    clock.dispose();
  });

  it('clamps >24.85-day waits safely without 32-bit TimeoutOverflowWarning and disposes cleanly', async () => {
    const warnings: string[] = [];
    const onWarning = (w: Error) => warnings.push(`${w.name}: ${w.message}`);
    process.on('warning', onWarning);

    try {
      const clock = createManagedMonotonicClock();
      // 30 days in nanoseconds (> 2^31 - 1 ms)
      const thirtyDaysNs = 30n * 24n * 3600n * 1_000_000_000n;
      const waitPromise = clock.waitFor(thirtyDaysNs);
      expect(waitPromise).toBeDefined();
      expect(clock.activeTimerCount).toBe(1);

      // Yield a tick to confirm no TimeoutOverflowWarning or 1ms spin occurs
      await new Promise((r) => setTimeout(r, 15));
      expect(clock.activeTimerCount).toBe(1);
      expect(warnings.filter((w) => w.includes('TimeoutOverflowWarning'))).toEqual([]);

      clock[Symbol.dispose]();
      await waitPromise;
      expect(clock.activeTimerCount).toBe(0);
    } finally {
      process.off('warning', onWarning);
    }
  });

  it('supports native TS `using` syntax for Vfs and ManagedMonotonicClock', () => {
    let clockRef: ReturnType<typeof createManagedMonotonicClock> | null = null;
    {
      using vfs = new SqliteVfs();
      using clock = createManagedMonotonicClock();
      clockRef = clock;

      vfs.writeFile('/hello.txt', 'disposable');
      expect(vfs.readTextFile('/hello.txt')).toBe('disposable');
      void clock.waitFor(3600n * 1_000_000_000n);
      expect(clock.activeTimerCount).toBe(1);
    }
    // Leaving block automatically triggered [Symbol.dispose]() on both clock and vfs!
    expect(clockRef!.activeTimerCount).toBe(0);
  });
});
