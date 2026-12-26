import * as crypto from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import type { BlockDevice } from '@nanocell/unkernel';

export class DiskLockedError extends Error {
  readonly diskPath: string;
  readonly lockPath: string;
  readonly ownerPid?: number;

  constructor(diskPath: string, lockPath: string, ownerPid?: number) {
    super(
      ownerPid !== undefined
        ? `Persistent OS Sandbox disk ${diskPath} is already in use by PID ${ownerPid} (${lockPath})`
        : `Persistent OS Sandbox disk ${diskPath} is already in use (${lockPath})`
    );
    this.name = 'DiskLockedError';
    this.diskPath = diskPath;
    this.lockPath = lockPath;
    this.ownerPid = ownerPid;
  }
}

export interface DiskLockHandle {
  readonly diskPath: string;
  readonly lockPath: string;
  release(): Promise<void>;
}

interface LockPayload {
  pid: number;
  token: string;
  createdAt: number;
}

const inProcessLocks = new Set<string>();
const STALE_UNREADABLE_MS = 5_000;

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    // EPERM means the process exists but belongs to another user; ESRCH means dead.
    return code === 'EPERM';
  }
}

async function tryCleanStaleLock(
  lockPath: string,
  resolvedDiskPath: string
): Promise<{ cleaned: boolean; ownerPid?: number }> {
  let raw: string;
  try {
    raw = await fs.readFile(lockPath, 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return { cleaned: true };
    }
    return { cleaned: false };
  }

  let payload: Partial<LockPayload> | null = null;
  try {
    payload = JSON.parse(raw) as Partial<LockPayload>;
  } catch {
    // Another process might have just opened the lock file before finishing write().
    // Only treat an unreadable lock file as stale if its mtime is older than STALE_UNREADABLE_MS.
    try {
      const st = await fs.stat(lockPath);
      if (Date.now() - st.mtimeMs < STALE_UNREADABLE_MS) {
        return { cleaned: false };
      }
    } catch {
      return { cleaned: true };
    }
    await fs.unlink(lockPath).catch(() => {});
    return { cleaned: true };
  }

  const pid = typeof payload?.pid === 'number' ? payload.pid : undefined;
  if (pid === process.pid) {
    if (inProcessLocks.has(resolvedDiskPath)) {
      return { cleaned: false, ownerPid: pid };
    }
    // Same PID (e.g. PID reuse in container after crash) with no in-process owner: stale.
    await fs.unlink(lockPath).catch(() => {});
    return { cleaned: true };
  }

  if (pid !== undefined && isProcessAlive(pid)) {
    return { cleaned: false, ownerPid: pid };
  }

  // Owner process is gone; clean up stale lock file.
  await fs.unlink(lockPath).catch(() => {});
  return { cleaned: true };
}

/**
 * Acquire an exclusive cross-process + in-process lock for `diskPath` (`<diskPath>.lock`).
 * Prevents two concurrent Nanocell sandboxes/processes from mounting the same ext4 data disk
 * read-write simultaneously and corrupting its filesystem metadata.
 */
export async function acquireDiskLock(diskPath: string): Promise<DiskLockHandle> {
  const resolved = path.resolve(diskPath);
  const lockPath = `${resolved}.lock`;

  if (inProcessLocks.has(resolved)) {
    throw new DiskLockedError(resolved, lockPath, process.pid);
  }

  const token = crypto.randomBytes(12).toString('hex');
  const content = JSON.stringify({ pid: process.pid, token, createdAt: Date.now() } satisfies LockPayload);

  inProcessLocks.add(resolved);
  try {
    for (let attempt = 0; attempt < 2; attempt++) {
      let fh: fs.FileHandle | null = null;
      try {
        fh = await fs.open(lockPath, 'wx');
        await fh.writeFile(content, 'utf8');
        await fh.close();
        fh = null;

        let released = false;
        return {
          diskPath: resolved,
          lockPath,
          async release(): Promise<void> {
            if (released) return;
            released = true;
            inProcessLocks.delete(resolved);
            try {
              const current = await fs.readFile(lockPath, 'utf8');
              const parsed = JSON.parse(current) as Partial<LockPayload>;
              if (parsed.token === token) {
                await fs.unlink(lockPath).catch(() => {});
              }
            } catch {
              // Lock file already removed or inaccessible.
            }
          },
        };
      } catch (err) {
        await fh?.close().catch(() => {});
        if ((err as NodeJS.ErrnoException).code !== 'EEXIST') {
          throw err;
        }
        const stale = await tryCleanStaleLock(lockPath, resolved);
        if (!stale.cleaned) {
          throw new DiskLockedError(resolved, lockPath, stale.ownerPid);
        }
      }
    }
    throw new DiskLockedError(resolved, lockPath);
  } catch (err) {
    inProcessLocks.delete(resolved);
    throw err;
  }
}

/**
 * Wraps a `BlockDevice` (such as `unkernel`'s legacy `FileDisk`, whose `close()` is non-idempotent)
 * so calling `close()` multiple times is guaranteed to be a safe no-op and releases `lock` once.
 */
export function wrapIdempotentDiskClose<T extends BlockDevice>(
  disk: T,
  lock?: DiskLockHandle | null
): T & { close(): Promise<void> } {
  let closed = false;
  const origClose = (disk as unknown as { close?: () => void | Promise<void> }).close?.bind(disk);
  const wrapped = Object.create(disk) as T & { close(): Promise<void> };
  wrapped.close = async () => {
    if (closed) return;
    closed = true;
    try {
      await origClose?.();
    } finally {
      await lock?.release().catch(() => {});
    }
  };
  return wrapped;
}
