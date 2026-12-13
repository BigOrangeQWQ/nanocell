import { VfsError } from './errors.js';

export const MAX_NAME_BYTES = 255;
export const MAX_PATH_DEPTH = 128;

const textEncoder = new TextEncoder();

/**
 * Normalize an arbitrary POSIX path into a canonical absolute path rooted at `/`.
 * Rejects NUL bytes, overly long path segments (>255 bytes), excessive depth,
 * and prevents escaping above `/`.
 */
export function normalizePath(input: string): string {
  if (typeof input !== 'string' || input.length === 0) {
    throw new VfsError('EINVAL', 'path must be a non-empty string');
  }
  if (input.includes('\0')) {
    throw new VfsError('EINVAL', 'path must not contain NUL bytes', { path: input });
  }

  const rawParts = input.split('/');
  const stack: string[] = [];

  for (const part of rawParts) {
    if (part === '' || part === '.') continue;
    if (part === '..') {
      stack.pop();
      continue;
    }
    if (textEncoder.encode(part).byteLength > MAX_NAME_BYTES) {
      throw new VfsError('ENAMETOOLONG', `path component exceeds ${MAX_NAME_BYTES} bytes`, { path: input });
    }
    stack.push(part);
    if (stack.length > MAX_PATH_DEPTH) {
      throw new VfsError('ENAMETOOLONG', `path depth exceeds ${MAX_PATH_DEPTH}`, { path: input });
    }
  }

  return '/' + stack.join('/');
}

export function splitPath(input: string): string[] {
  const norm = normalizePath(input);
  if (norm === '/') return [];
  return norm.slice(1).split('/');
}

export function dirname(input: string): string {
  const norm = normalizePath(input);
  if (norm === '/') return '/';
  const idx = norm.lastIndexOf('/');
  return idx <= 0 ? '/' : norm.slice(0, idx);
}

export function basename(input: string): string {
  const norm = normalizePath(input);
  if (norm === '/') return '/';
  const idx = norm.lastIndexOf('/');
  return norm.slice(idx + 1);
}

export function joinPath(...parts: string[]): string {
  return normalizePath(parts.filter((p) => p.length > 0).join('/'));
}

/**
 * Resolve a symlink target relative to the directory containing the symlink.
 */
export function resolveSymlinkTarget(linkPath: string, target: string): string {
  if (target.startsWith('/')) {
    return normalizePath(target);
  }
  return joinPath(dirname(linkPath), target);
}

/**
 * Check if `candidate` is equal to or strictly inside `prefix`.
 */
export function isSubpathOrEqual(candidate: string, prefix: string): boolean {
  const normCandidate = normalizePath(candidate);
  const normPrefix = normalizePath(prefix);
  if (normPrefix === '/') return true;
  return normCandidate === normPrefix || normCandidate.startsWith(normPrefix + '/');
}
