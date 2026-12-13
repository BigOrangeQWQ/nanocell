import { FSError } from '@bytecodealliance/preview3-shim/filesystem';
import { VfsError, type VfsErrorCode } from '@nanocell/vfs';

export type WasiErrorTag =
  | 'access'
  | 'already'
  | 'bad-descriptor'
  | 'busy'
  | 'deadlock'
  | 'quota'
  | 'exist'
  | 'file-too-large'
  | 'illegal-byte-sequence'
  | 'in-progress'
  | 'interrupted'
  | 'invalid'
  | 'io'
  | 'is-directory'
  | 'loop'
  | 'too-many-links'
  | 'message-size'
  | 'name-too-long'
  | 'no-device'
  | 'no-entry'
  | 'no-lock'
  | 'insufficient-memory'
  | 'insufficient-space'
  | 'not-directory'
  | 'not-empty'
  | 'not-recoverable'
  | 'unsupported'
  | 'no-tty'
  | 'no-such-device'
  | 'overflow'
  | 'not-permitted'
  | 'pipe'
  | 'read-only'
  | 'invalid-seek'
  | 'text-file-busy'
  | 'cross-device';

export const VFS_TO_WASI_ERROR: Record<VfsErrorCode, WasiErrorTag> = {
  ENOENT: 'no-entry',
  EEXIST: 'exist',
  EISDIR: 'is-directory',
  ENOTDIR: 'not-directory',
  ENOTEMPTY: 'not-empty',
  EINVAL: 'invalid',
  EACCES: 'access',
  ENOSPC: 'insufficient-space',
  ELOOP: 'loop',
  EROFS: 'read-only',
  ENAMETOOLONG: 'name-too-long',
  EFBIG: 'file-too-large',
};

export function toWasiErrorTag(err: unknown): WasiErrorTag {
  if (err instanceof VfsError) {
    return VFS_TO_WASI_ERROR[err.code] ?? 'io';
  }
  if (err instanceof FSError && typeof err.payload?.tag === 'string') {
    return err.payload.tag as WasiErrorTag;
  }
  return 'io';
}

/**
 * Map internal VFS/Policy errors strictly into standard WASI `FSError` tags
 * without leaking host paths or internal stack traces into the guest.
 */
export function throwWasiFsError(err: unknown): never {
  if (err instanceof FSError) throw err;
  const tag = toWasiErrorTag(err);
  throw new FSError(tag, `wasi filesystem error: ${tag}`);
}

export class HostExitSignal extends Error {
  readonly exitCode: number;
  constructor(exitCode: number) {
    super(`component exited with code ${exitCode}`);
    this.name = 'HostExitSignal';
    this.exitCode = exitCode;
  }
}

export class HostTimeoutError extends Error {
  readonly timeoutMs: number;
  constructor(timeoutMs: number) {
    super(`WASI host execution timed out after ${timeoutMs}ms`);
    this.name = 'HostTimeoutError';
    this.timeoutMs = timeoutMs;
  }
}

export class HostAbortedError extends Error {
  constructor(reason?: unknown) {
    super(reason ? `WASI host execution aborted: ${String(reason)}` : 'WASI host execution aborted');
    this.name = 'HostAbortedError';
  }
}
