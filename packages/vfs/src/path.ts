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

/**
 * Returns true if a normalized guest path lies inside the reserved `/host` mount namespace
 * (e.g. `/host`, `/host/mnt/c`, `/host/Users/...`).
 */
export function isHostNamespacePath(normPath: string): boolean {
  return normPath === '/host' || normPath.startsWith('/host/');
}

const WINDOWS_FORBIDDEN_CHARS = new Set(['<', '>', ':', '"', '\\', '|', '?', '*']);
const WINDOWS_RESERVED_NAMES = new Set([
  'CON',
  'PRN',
  'AUX',
  'NUL',
  'COM1',
  'COM2',
  'COM3',
  'COM4',
  'COM5',
  'COM6',
  'COM7',
  'COM8',
  'COM9',
  'LPT1',
  'LPT2',
  'LPT3',
  'LPT4',
  'LPT5',
  'LPT6',
  'LPT7',
  'LPT8',
  'LPT9',
]);

/**
 * Validate every segment of a normalized POSIX path against Windows/NTFS filename rules.
 *
 * - Internal and leading spaces (e.g. `"xx yy"`, `"Program Files"`) are valid and allowed.
 * - Rejects `< > : " \ | ? *`, ASCII control chars `0x00..=0x1F`, trailing space/dot,
 *   and Win32 reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`,
 *   with or without an extension).
 */
export function validateWindowsPath(normPath: string, syscall?: string): void {
  for (const seg of splitPath(normPath)) {
    for (let i = 0; i < seg.length; i++) {
      const ch = seg[i]!;
      const code = seg.charCodeAt(i);
      if (code <= 0x1f || WINDOWS_FORBIDDEN_CHARS.has(ch)) {
        throw new VfsError(
          'EINVAL',
          `invalid Windows filename segment '${seg}': forbidden character '${ch}'`,
          { path: normPath, syscall }
        );
      }
    }
    if (seg.endsWith(' ') || seg.endsWith('.')) {
      throw new VfsError(
        'EINVAL',
        `invalid Windows filename segment '${seg}': cannot end with a space or period`,
        { path: normPath, syscall }
      );
    }
    const dotIdx = seg.indexOf('.');
    const stem = (dotIdx >= 0 ? seg.slice(0, dotIdx) : seg).toUpperCase();
    if (WINDOWS_RESERVED_NAMES.has(stem)) {
      throw new VfsError(
        'EINVAL',
        `invalid Windows filename segment '${seg}': reserved Windows device name`,
        { path: normPath, syscall }
      );
    }
  }
}

const WINDOWS_DRIVE_RE = /^([a-zA-Z]):(?:[\\/](.*))?$/;

/**
 * Map a host absolute path onto the sandbox `/host` mount namespace:
 * - Windows drive root `C:\` -> `/host/mnt/c`
 * - Windows path `C:\Users\alice\repo` -> `/host/mnt/c/Users/alice/repo`
 * - Unix root `/` -> `/host`
 * - Unix path `/Users/alice/repo` -> `/host/Users/alice/repo`
 */
export function toHostGuestPath(hostPath: string): string {
  const trimmed = hostPath.trim();
  const winMatch = WINDOWS_DRIVE_RE.exec(trimmed);
  if (winMatch) {
    const drive = winMatch[1]!.toLowerCase();
    const rest = (winMatch[2] ?? '').replace(/\\/g, '/');
    return rest.length > 0 ? normalizePath(`/host/mnt/${drive}/${rest}`) : `/host/mnt/${drive}`;
  }
  const posix = normalizePath(trimmed.replace(/\\/g, '/'));
  return posix === '/' ? '/host' : normalizePath(`/host${posix}`);
}
