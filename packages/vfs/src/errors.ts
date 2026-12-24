export type VfsErrorCode =
  | 'ENOENT'
  | 'EEXIST'
  | 'EISDIR'
  | 'ENOTDIR'
  | 'ENOTEMPTY'
  | 'EINVAL'
  | 'EACCES'
  | 'ENOSPC'
  | 'ELOOP'
  | 'EROFS'
  | 'ENAMETOOLONG'
  | 'EFBIG'
  | 'EBADF';

export class VfsError extends Error {
  readonly code: VfsErrorCode;
  readonly path?: string;
  readonly syscall?: string;

  constructor(code: VfsErrorCode, message: string, opts?: { path?: string; syscall?: string }) {
    const suffix = opts?.path ? `: '${opts.path}'` : '';
    const op = opts?.syscall ? `${opts.syscall} ` : '';
    super(`${code}: ${op}${message}${suffix}`);
    this.name = 'VfsError';
    this.code = code;
    this.path = opts?.path;
    this.syscall = opts?.syscall;
  }
}

export function isVfsError(err: unknown, code?: VfsErrorCode): err is VfsError {
  if (!(err instanceof VfsError)) return false;
  return code ? err.code === code : true;
}
