import * as fs from 'node:fs';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { Context } from '@deepseek-ai/cordis';
import {
  FileSystem,
  FsError,
  FsTargetKey,
  FsVersion,
  type FsDeleteOutcome,
  type FsDirEntry,
  type FsEditOutcome,
  type FsEditRequest,
  type FsErrorCode,
  type FsInfo,
  type FsMoveOutcome,
  type FsPathInfo,
  type FsTarget,
  type FsWriteBytesOutcome,
  type FsWriteIntent,
  type FsWriteOutcome,
} from '@deepseek-ai/dsh-fs';
import { applyHunks, type PatchHunk } from '@deepseek-ai/dsh-fs-patch';
import type { SandboxExecutionPolicy, SandboxMode } from '@deepseek-ai/dsh-sandbox';
import {
  VfsError,
  joinPath,
  normalizePath,
  type Vfs,
  type VfsStat,
} from '@nanocell/core';
import { isSubpathOrEqual, toPosixHostPath, type HarnessCell } from '@nanocell/harness-runtime';

function canonicalizeHostPosix(rawPath: string): string {
  const resolved = path.resolve(rawPath);
  try {
    return toPosixHostPath(fs.realpathSync(resolved));
  } catch {
    // Walk up to the deepest existing ancestor so non-existent paths under symlinked
    // host roots (e.g. macOS `/var/...` -> `/private/var/...`) still match canonical mounts.
    let cursor = resolved;
    const tail: string[] = [];
    while (true) {
      const parent = path.dirname(cursor);
      if (parent === cursor) return toPosixHostPath(resolved);
      tail.push(path.basename(cursor));
      cursor = parent;
      try {
        const real = fs.realpathSync(cursor);
        return toPosixHostPath(path.join(real, ...tail.reverse()));
      } catch {
        // continue walking up
      }
    }
  }
}

const BINARY_SAMPLE_BYTES = 8192;
const STREAM_CHUNK_BYTES = 64 * 1024;

function throwIfAborted(signal: AbortSignal | undefined, verb: string): void {
  if (signal?.aborted) {
    throw new FsError(`${verb} aborted`, 'FS_ABORTED');
  }
}

function makeVersion(st: VfsStat): FsVersion {
  return FsVersion(`${st.ino}:${st.size}:${st.mtimeMs}:${st.rev}`);
}

function mapInfoType(t: VfsStat['type']): FsInfo['type'] {
  if (t === 'file') return 'file';
  if (t === 'dir') return 'directory';
  return 'other';
}

function mapPathInfoType(t: VfsStat['type']): FsPathInfo['type'] {
  if (t === 'file') return 'file';
  if (t === 'dir') return 'directory';
  if (t === 'symlink') return 'symlink';
  return 'other';
}

function hasNulByte(bytes: Uint8Array, limit = BINARY_SAMPLE_BYTES): boolean {
  const end = Math.min(bytes.byteLength, limit);
  for (let i = 0; i < end; i++) {
    if (bytes[i] === 0) return true;
  }
  return false;
}

function decodeUtf8Text(bytes: Uint8Array, displayPath: string): string {
  if (hasNulByte(bytes)) {
    throw new FsError(`cannot read "${displayPath}": binary file (contains NUL byte)`, 'FS_NOT_TEXT');
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch (err) {
    throw new FsError(`cannot read "${displayPath}": invalid UTF-8 text`, 'FS_NOT_TEXT', {
      cause: err,
    });
  }
}

function tryDecodeBoundedLfBasis(bytes: Uint8Array, maxBytes: number): string | null {
  if (bytes.byteLength >= maxBytes) return null;
  if (hasNulByte(bytes)) return null;
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return normalizeLf(text);
  } catch {
    return null;
  }
}

function normalizeLf(text: string): string {
  return text.replace(/\r\n/g, '\n');
}

function detectCrlf(text: string): boolean {
  return text.includes('\r\n');
}

function restoreLineEndings(lfText: string, crlf: boolean): string {
  return crlf ? lfText.replace(/\n/g, '\r\n') : lfText;
}

function mapVfsError(operation: string, displayPath: string, err: unknown, isWrite = false): FsError {
  if (err instanceof FsError) return err;
  if (err instanceof VfsError) {
    const prefix = `cannot ${operation} "${displayPath}"`;
    switch (err.code) {
      case 'ENOENT':
      case 'ENOTDIR':
        return new FsError(`${prefix}: not found`, 'FS_NOT_FOUND', { cause: err });
      case 'EISDIR':
        return new FsError(`${prefix}: not a regular file`, 'FS_NOT_REGULAR_FILE', { cause: err });
      case 'EROFS':
        return new FsError(`${prefix}: file access denied by sandbox policy`, 'FS_SANDBOX_DENIED', {
          cause: err,
        });
      case 'EACCES':
        return new FsError(
          `${prefix}: ${isWrite ? 'file access denied by sandbox policy' : 'permission denied'}`,
          isWrite ? 'FS_SANDBOX_DENIED' : 'FS_PERMISSION_DENIED',
          { cause: err }
        );
      case 'EEXIST':
        return new FsError(`${prefix}: already exists`, 'FS_ALREADY_EXISTS', { cause: err });
      case 'EFBIG':
      case 'ENOSPC':
        return new FsError(`${prefix}: ${err.message}`, 'FS_TOO_LARGE', { cause: err });
      default:
        return new FsError(`${prefix}: ${err.message}`, 'FS_IO_ERROR', { cause: err });
    }
  }
  const msg = err instanceof Error ? err.message : String(err);
  return new FsError(`cannot ${operation} "${displayPath}": ${msg}`, 'FS_IO_ERROR', {
    cause: err instanceof Error ? err : undefined,
  });
}

function parseTargetKey(target: FsTarget): { cellId: string; guestPath: string } {
  const raw = String(target.targetKey);
  const sepIdx = raw.indexOf(':');
  if (sepIdx <= 0) {
    throw new FsError(`invalid Nanocell FsTargetKey: "${raw}"`, 'FS_IO_ERROR');
  }
  return {
    cellId: raw.slice(0, sepIdx),
    guestPath: normalizePath(raw.slice(sepIdx + 1)),
  };
}

function formatTargetKey(cellId: string, guestPath: string): FsTargetKey {
  return FsTargetKey(`${cellId}:${normalizePath(guestPath)}`);
}

/**
 * DeepSeek Harness `ctx.fs` provider backed by Nanocell's transactional SQLite/Overlay VFS.
 *
 * Shares the exact same {@link HarnessCell} and 3-layer + `/tmp` mount layout with
 * {@link NanocellShellExecutor} (`ctx.shell`), guaranteeing atomic consistency between
 * model file tools (`read`/`write`/`edit`/`apply_patch`) and shell commands (`bash`).
 */
export class NanocellFileSystem extends FileSystem {
  static readonly inject = ['nanocell'] as const;

  private readonly locks = new Map<string, Promise<void>>();

  constructor(ctx: Context) {
    super(ctx);
  }

  override get sandboxMode(): SandboxMode | undefined {
    return this.ctx.nanocell.defaultMode;
  }

  async resolve(
    rawPath: string,
    opts?: { cwd?: string; signal?: AbortSignal }
  ): Promise<FsTarget> {
    throwIfAborted(opts?.signal, 'resolve');
    const { id: cellId, cell } = this.selectCellForCwd(opts?.cwd, rawPath);
    if (path.isAbsolute(rawPath) && this.ctx.nanocell.isSpillStorePath(rawPath)) {
      this.ctx.nanocell.ensureSpillStoreMounted(cell);
    }
    const guestPath = cell.paths.toGuestPath(rawPath, opts?.cwd);

    // Canonicalize deepest existing ancestor via VFS realpath so symlink aliases
    // (`<hostCwd>/a.ts`, `/host/<hostCwd>/a.ts`, `~/workspace/a.ts`) share identical targetKeys.
    const canonicalGuest = this.canonicalizeInsideVfs(cell, guestPath);

    return {
      targetKey: formatTargetKey(cellId, canonicalGuest),
      displayPath: canonicalGuest,
    };
  }

  processPath(target: FsTarget): string {
    const { cell, guestPath } = this.resolveTargetCell(target);
    const hostPath = cell.paths.toHostPath(guestPath);
    if (hostPath !== undefined) {
      return hostPath;
    }
    if (process.platform === 'win32') {
      const winMnt = /^\/mnt\/([a-zA-Z])(?:\/(.*))?$/.exec(guestPath);
      if (winMnt) {
        const drive = winMnt[1]!.toUpperCase();
        const rest = winMnt[2] ?? '';
        return rest ? `${drive}:\\${rest.replace(/\//g, '\\')}` : `${drive}:\\`;
      }
    }
    return guestPath;
  }

  override processPathFromHostPath(hostPath: string): string | undefined {
    // Check already-active cells first
    for (const { cell } of this.ctx.nanocell.listCells()) {
      const mapped = cell.paths.fromHostPath(hostPath);
      if (mapped !== undefined) {
        return cell.paths.toHostPath(mapped) ?? mapped;
      }
    }
    // Fall back to default cell
    const { cell } = this.ctx.nanocell.acquireCell();
    const mapped = cell.paths.fromHostPath(hostPath);
    return mapped !== undefined ? (cell.paths.toHostPath(mapped) ?? mapped) : undefined;
  }

  fileUrl(target: FsTarget): string {
    return pathToFileURL(this.processPath(target)).href;
  }

  contains(parent: FsTarget, child: FsTarget): boolean {
    const p = parseTargetKey(parent);
    const c = parseTargetKey(child);
    if (p.cellId !== c.cellId) return false;
    return isSubpathOrEqual(c.guestPath, p.guestPath);
  }

  async stat(target: FsTarget, signal?: AbortSignal): Promise<FsInfo | undefined> {
    throwIfAborted(signal, 'stat');
    const { cell, guestPath } = this.resolveTargetCell(target);
    const view = this.readView(cell);
    try {
      const st = view.vfs.stat(guestPath);
      return {
        version: makeVersion(st),
        type: mapInfoType(st.type),
        ...(st.type === 'file' ? { size: st.size } : {}),
      };
    } catch (err) {
      if (err instanceof VfsError && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
        return undefined;
      }
      throw mapVfsError('stat', target.displayPath, err);
    }
  }

  async lstat(
    rawPath: string,
    opts?: { cwd?: string },
    signal?: AbortSignal
  ): Promise<FsPathInfo | undefined> {
    throwIfAborted(signal, 'lstat');
    const { cell } = this.selectCellForCwd(opts?.cwd, rawPath);
    if (path.isAbsolute(rawPath) && this.ctx.nanocell.isSpillStorePath(rawPath)) {
      this.ctx.nanocell.ensureSpillStoreMounted(cell);
    }
    const guestPath = cell.paths.toGuestPath(rawPath, opts?.cwd, { followLast: false });
    const view = this.readView(cell);
    try {
      const st = view.vfs.lstat(guestPath);
      return {
        version: makeVersion(st),
        type: mapPathInfoType(st.type),
        ...(st.type === 'file' ? { size: st.size } : {}),
      };
    } catch (err) {
      if (err instanceof VfsError && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
        return undefined;
      }
      throw mapVfsError('lstat', rawPath, err);
    }
  }

  async readText(target: FsTarget, signal?: AbortSignal): Promise<string> {
    throwIfAborted(signal, 'read');
    const { cell, guestPath } = this.resolveTargetCell(target);
    const view = await this.ensureReadView(cell, guestPath, target.displayPath, signal);
    this.assertRegularFileForRead(view.vfs, guestPath, target.displayPath);
    let bytes: Uint8Array;
    try {
      bytes = view.vfs.readFile(guestPath);
    } catch (err) {
      throw mapVfsError('read', target.displayPath, err);
    }
    return decodeUtf8Text(bytes, target.displayPath);
  }

  async streamText(target: FsTarget, signal?: AbortSignal): Promise<AsyncIterable<string>> {
    throwIfAborted(signal, 'read');
    const { cell, guestPath } = this.resolveTargetCell(target);
    const view = await this.ensureReadView(cell, guestPath, target.displayPath, signal);
    const st = this.assertRegularFileForRead(view.vfs, guestPath, target.displayPath);
    const displayPath = target.displayPath;
    const totalSize = st.size;

    async function* generate(): AsyncGenerator<string> {
      const decoder = new TextDecoder('utf-8', { fatal: true });
      let offset = 0;
      while (offset < totalSize) {
        throwIfAborted(signal, 'read');
        let chunk: Uint8Array;
        try {
          chunk = view.vfs.readAt(guestPath, offset, STREAM_CHUNK_BYTES);
        } catch (err) {
          throw mapVfsError('read', displayPath, err);
        }
        if (chunk.byteLength === 0) break;

        if (offset < BINARY_SAMPLE_BYTES) {
          const checkLen = Math.min(chunk.byteLength, BINARY_SAMPLE_BYTES - offset);
          if (hasNulByte(chunk, checkLen)) {
            throw new FsError(
              `cannot read "${displayPath}": binary file (contains NUL byte)`,
              'FS_NOT_TEXT'
            );
          }
        }

        offset += chunk.byteLength;
        try {
          const text = decoder.decode(chunk, { stream: true });
          if (text.length > 0) yield text;
        } catch (err) {
          throw new FsError(`cannot read "${displayPath}": invalid UTF-8 text`, 'FS_NOT_TEXT', {
            cause: err,
          });
        }
      }

      throwIfAborted(signal, 'read');
      try {
        const tail = decoder.decode();
        if (tail.length > 0) yield tail;
      } catch (err) {
        throw new FsError(`cannot read "${displayPath}": invalid UTF-8 text`, 'FS_NOT_TEXT', {
          cause: err,
        });
      }
    }

    return generate();
  }

  async readBytes(
    target: FsTarget,
    signal: AbortSignal | undefined,
    maxBytes: number
  ): Promise<Uint8Array> {
    throwIfAborted(signal, 'read');
    const { cell, guestPath } = this.resolveTargetCell(target);
    const view = await this.ensureReadView(cell, guestPath, target.displayPath, signal);
    const st = this.assertRegularFileForRead(view.vfs, guestPath, target.displayPath);
    if (st.size > maxBytes) {
      throw new FsError(
        `cannot read "${target.displayPath}": file size ${st.size} exceeds maxBytes ${maxBytes}`,
        'FS_TOO_LARGE'
      );
    }
    let bytes: Uint8Array;
    try {
      bytes = view.vfs.readFile(guestPath);
    } catch (err) {
      throw mapVfsError('read', target.displayPath, err);
    }
    if (bytes.byteLength > maxBytes) {
      throw new FsError(
        `cannot read "${target.displayPath}": file size ${bytes.byteLength} exceeds maxBytes ${maxBytes}`,
        'FS_TOO_LARGE'
      );
    }
    return bytes;
  }

  async readByteRange(
    target: FsTarget,
    range: { offset: number; length: number },
    signal?: AbortSignal
  ): Promise<Uint8Array> {
    throwIfAborted(signal, 'read');
    const { cell, guestPath } = this.resolveTargetCell(target);
    const view = await this.ensureReadView(cell, guestPath, target.displayPath, signal);
    this.assertRegularFileForRead(view.vfs, guestPath, target.displayPath);
    if (range.length <= 0) {
      return new Uint8Array(0);
    }
    try {
      return view.vfs.readAt(guestPath, range.offset, range.length);
    } catch (err) {
      throw mapVfsError('read', target.displayPath, err);
    }
  }

  async listDir(target: FsTarget, signal?: AbortSignal): Promise<FsDirEntry[]> {
    throwIfAborted(signal, 'list');
    const { cellId, cell, guestPath } = this.resolveTargetCell(target);
    const view = this.readView(cell);

    let dirStat: VfsStat;
    try {
      dirStat = view.vfs.stat(guestPath);
    } catch (err) {
      throw mapVfsError('list', target.displayPath, err);
    }
    if (dirStat.type !== 'dir') {
      throw new FsError(`cannot list "${target.displayPath}": not a directory`, 'FS_NOT_DIRECTORY');
    }

    let entries;
    try {
      entries = view.vfs.readdir(guestPath);
    } catch (err) {
      throw mapVfsError('list', target.displayPath, err);
    }

    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    const result: FsDirEntry[] = [];
    for (const entry of entries) {
      throwIfAborted(signal, 'list');
      const childPath = joinPath(guestPath, entry.name);
      const canonicalChild = this.canonicalizeInsideVfs(cell, childPath);
      const childTarget: FsTarget = {
        targetKey: formatTargetKey(cellId, canonicalChild),
        displayPath: canonicalChild,
      };

      try {
        const childStat = view.vfs.stat(childPath);
        result.push({
          name: entry.name,
          type: mapInfoType(childStat.type),
          target: childTarget,
          version: makeVersion(childStat),
          ...(childStat.type === 'file' ? { size: childStat.size } : {}),
        });
      } catch {
        result.push({
          name: entry.name,
          type: 'other',
          target: childTarget,
        });
      }
    }
    return result;
  }

  async writeText(
    target: FsTarget,
    content: string,
    expected?: FsWriteIntent,
    signal?: AbortSignal,
    sandboxPolicy?: SandboxExecutionPolicy
  ): Promise<FsWriteOutcome> {
    return this.withLock(String(target.targetKey), async () => {
      throwIfAborted(signal, 'write');
      const { cell, guestPath } = this.resolveTargetCell(target);
      const policy = sandboxPolicy ?? this.ctx.nanocell.resolvePolicyForCell(cell);
      const view = await this.ensureMutationView(
        cell,
        policy,
        guestPath,
        target.displayPath,
        'write',
        signal
      );

      const existing = this.tryStat(view.vfs, guestPath);
      this.assertWriteIntent(existing, expected, target.displayPath);

      let before: string | null = null;
      if (existing && existing.type === 'file') {
        try {
          const prevBytes = view.vfs.readFile(guestPath);
          before = tryDecodeBoundedLfBasis(prevBytes, this.ctx.nanocell.config.diffBasisMaxBytes);
        } catch {
          before = null;
        }
      }

      throwIfAborted(signal, 'write');
      try {
        view.vfs.writeFile(guestPath, content, { recursive: true });
      } catch (err) {
        throw mapVfsError('write', target.displayPath, err, true);
      }

      cell.syncWritableMountsIfAuto();
      const afterStat = view.vfs.stat(guestPath);
      return {
        operation: existing ? 'update' : 'create',
        version: makeVersion(afterStat),
        before,
        after: normalizeLf(content),
      };
    });
  }

  override async writeBytes(
    target: FsTarget,
    data: Uint8Array,
    expected?: FsWriteIntent,
    signal?: AbortSignal,
    sandboxPolicy?: SandboxExecutionPolicy
  ): Promise<FsWriteBytesOutcome> {
    return this.withLock(String(target.targetKey), async () => {
      throwIfAborted(signal, 'write');
      const { cell, guestPath } = this.resolveTargetCell(target);
      const policy = sandboxPolicy ?? this.ctx.nanocell.resolvePolicyForCell(cell);
      const view = await this.ensureMutationView(
        cell,
        policy,
        guestPath,
        target.displayPath,
        'write',
        signal
      );

      const existing = this.tryStat(view.vfs, guestPath);
      this.assertWriteIntent(existing, expected, target.displayPath);

      throwIfAborted(signal, 'write');
      try {
        view.vfs.writeFile(guestPath, data, { recursive: true });
      } catch (err) {
        throw mapVfsError('write', target.displayPath, err, true);
      }

      cell.syncWritableMountsIfAuto();
      const afterStat = view.vfs.stat(guestPath);
      return {
        operation: existing ? 'update' : 'create',
        version: makeVersion(afterStat),
      };
    });
  }

  async editText(
    target: FsTarget,
    edit: FsEditRequest,
    expected?: { version: FsVersion },
    signal?: AbortSignal,
    sandboxPolicy?: SandboxExecutionPolicy
  ): Promise<FsEditOutcome> {
    return this.withLock(String(target.targetKey), async () => {
      throwIfAborted(signal, 'edit');
      const { cell, guestPath } = this.resolveTargetCell(target);
      const policy = sandboxPolicy ?? this.ctx.nanocell.resolvePolicyForCell(cell);
      const view = await this.ensureMutationView(
        cell,
        policy,
        guestPath,
        target.displayPath,
        'edit',
        signal
      );

      const st = this.assertExistingFileForGuardedMutation(
        view.vfs,
        guestPath,
        target.displayPath,
        expected,
        'edit'
      );

      let rawText: string;
      try {
        rawText = decodeUtf8Text(view.vfs.readFile(guestPath), target.displayPath);
      } catch (err) {
        throw mapVfsError('edit', target.displayPath, err);
      }

      const crlf = detectCrlf(rawText);
      const before = normalizeLf(rawText);
      const oldNorm = normalizeLf(edit.oldString);
      const newNorm = normalizeLf(edit.newString);

      if (oldNorm.length === 0) {
        throw new FsError(`cannot edit "${target.displayPath}": oldString must not be empty`, 'FS_EDIT_NOT_FOUND');
      }

      let count = 0;
      let searchFrom = 0;
      while (true) {
        const idx = before.indexOf(oldNorm, searchFrom);
        if (idx === -1) break;
        count++;
        searchFrom = idx + oldNorm.length;
      }

      if (count === 0) {
        throw new FsError(`cannot edit "${target.displayPath}": oldString not found`, 'FS_EDIT_NOT_FOUND');
      }
      if (!edit.replaceAll && count > 1) {
        throw new FsError(
          `cannot edit "${target.displayPath}": oldString matched ${count} times (set replaceAll or provide more context)`,
          'FS_AMBIGUOUS_EDIT'
        );
      }

      const after = edit.replaceAll
        ? before.split(oldNorm).join(newNorm)
        : before.replace(oldNorm, () => newNorm);

      throwIfAborted(signal, 'edit');
      try {
        view.vfs.writeFile(guestPath, restoreLineEndings(after, crlf), { mode: st.mode });
      } catch (err) {
        throw mapVfsError('edit', target.displayPath, err, true);
      }

      cell.syncWritableMountsIfAuto();
      const afterStat = view.vfs.stat(guestPath);
      return {
        version: makeVersion(afterStat),
        before,
        after,
      };
    });
  }

  async patchText(
    target: FsTarget,
    hunks: readonly PatchHunk[],
    expected?: { version: FsVersion },
    signal?: AbortSignal,
    sandboxPolicy?: SandboxExecutionPolicy
  ): Promise<FsEditOutcome> {
    return this.withLock(String(target.targetKey), async () => {
      throwIfAborted(signal, 'patch');
      const { cell, guestPath } = this.resolveTargetCell(target);
      const policy = sandboxPolicy ?? this.ctx.nanocell.resolvePolicyForCell(cell);
      const view = await this.ensureMutationView(
        cell,
        policy,
        guestPath,
        target.displayPath,
        'patch',
        signal
      );

      const st = this.assertExistingFileForGuardedMutation(
        view.vfs,
        guestPath,
        target.displayPath,
        expected,
        'patch'
      );

      let rawText: string;
      try {
        rawText = decodeUtf8Text(view.vfs.readFile(guestPath), target.displayPath);
      } catch (err) {
        throw mapVfsError('patch', target.displayPath, err);
      }

      const crlf = detectCrlf(rawText);
      const before = normalizeLf(rawText);
      const applied = applyHunks(before, hunks);
      if (!applied.ok) {
        throw new FsError(
          `cannot patch "${target.displayPath}": hunk at line ${applied.failure.hunkLineNumber} failed to match (${applied.failure.stage})`,
          'FS_PATCH_MISMATCH'
        );
      }

      throwIfAborted(signal, 'patch');
      try {
        view.vfs.writeFile(guestPath, restoreLineEndings(applied.after, crlf), { mode: st.mode });
      } catch (err) {
        throw mapVfsError('patch', target.displayPath, err, true);
      }

      cell.syncWritableMountsIfAuto();
      const afterStat = view.vfs.stat(guestPath);
      return {
        version: makeVersion(afterStat),
        before,
        after: applied.after,
      };
    });
  }

  async deleteFile(
    target: FsTarget,
    expected?: { version: FsVersion },
    signal?: AbortSignal,
    sandboxPolicy?: SandboxExecutionPolicy
  ): Promise<FsDeleteOutcome> {
    return this.withLock(String(target.targetKey), async () => {
      throwIfAborted(signal, 'delete');
      const { cell, guestPath } = this.resolveTargetCell(target);
      const policy = sandboxPolicy ?? this.ctx.nanocell.resolvePolicyForCell(cell);
      const view = await this.ensureMutationView(
        cell,
        policy,
        guestPath,
        target.displayPath,
        'delete',
        signal
      );

      this.assertExistingFileForGuardedMutation(
        view.vfs,
        guestPath,
        target.displayPath,
        expected,
        'delete'
      );

      let before: string | null = null;
      try {
        const prevBytes = view.vfs.readFile(guestPath);
        before = tryDecodeBoundedLfBasis(prevBytes, this.ctx.nanocell.config.diffBasisMaxBytes);
      } catch {
        before = null;
      }

      throwIfAborted(signal, 'delete');
      try {
        view.vfs.unlink(guestPath);
      } catch (err) {
        throw mapVfsError('delete', target.displayPath, err, true);
      }

      cell.syncWritableMountsIfAuto();
      return { before };
    });
  }

  async moveFile(
    source: FsTarget,
    destination: FsTarget,
    options: {
      hunks?: readonly PatchHunk[];
      expectedSource?: { version: FsVersion };
      expectedDestination?: FsWriteIntent;
    },
    signal?: AbortSignal,
    sandboxPolicy?: SandboxExecutionPolicy
  ): Promise<FsMoveOutcome> {
    if (source.targetKey === destination.targetKey) {
      throw new FsError(`cannot move "${source.displayPath}" to itself`, 'FS_SAME_TARGET');
    }

    return this.withLocks([String(source.targetKey), String(destination.targetKey)], async () => {
      throwIfAborted(signal, 'move');
      const srcResolved = this.resolveTargetCell(source);
      const dstResolved = this.resolveTargetCell(destination);
      const policy = sandboxPolicy ?? this.ctx.nanocell.resolvePolicyForCell(dstResolved.cell);

      const srcView = await this.ensureMutationView(
        srcResolved.cell,
        policy,
        srcResolved.guestPath,
        source.displayPath,
        'move',
        signal
      );
      const dstView = await this.ensureMutationView(
        dstResolved.cell,
        policy,
        dstResolved.guestPath,
        destination.displayPath,
        'move',
        signal
      );

      // Pure zero-I/O check on both source and destination write permissions BEFORE mutating anything
      if (!this.ctx.nanocell.canWritePath(srcResolved.cell, policy, srcResolved.guestPath)) {
        throw new FsError(
          `cannot move "${source.displayPath}": file access denied under ${policy.mode} mode`,
          'FS_SANDBOX_DENIED'
        );
      }
      if (!this.ctx.nanocell.canWritePath(dstResolved.cell, policy, dstResolved.guestPath)) {
        throw new FsError(
          `cannot move "${destination.displayPath}": file access denied under ${policy.mode} mode`,
          'FS_SANDBOX_DENIED'
        );
      }

      const srcStat = this.assertExistingFileForGuardedMutation(
        srcView.vfs,
        srcResolved.guestPath,
        source.displayPath,
        options.expectedSource,
        'move'
      );

      const dstExisting = this.tryStat(dstView.vfs, dstResolved.guestPath);
      this.assertWriteIntent(dstExisting, options.expectedDestination, destination.displayPath);

      let srcBytes: Uint8Array;
      try {
        srcBytes = srcView.vfs.readFile(srcResolved.guestPath);
      } catch (err) {
        throw mapVfsError('move', source.displayPath, err);
      }

      const rawText = decodeUtf8Text(srcBytes, source.displayPath);
      const crlf = detectCrlf(rawText);
      const sourceLf = normalizeLf(rawText);
      const sourceBefore =
        srcBytes.byteLength < this.ctx.nanocell.config.diffBasisMaxBytes ? sourceLf : null;

      let destLf = sourceLf;
      if (options.hunks && options.hunks.length > 0) {
        const applied = applyHunks(sourceLf, options.hunks);
        if (!applied.ok) {
          throw new FsError(
            `cannot move "${source.displayPath}": hunk at line ${applied.failure.hunkLineNumber} failed to match (${applied.failure.stage})`,
            'FS_PATCH_MISMATCH'
          );
        }
        destLf = applied.after;
      }

      let destBefore: string | null = null;
      if (dstExisting && dstExisting.type === 'file') {
        try {
          const prevBytes = dstView.vfs.readFile(dstResolved.guestPath);
          destBefore = tryDecodeBoundedLfBasis(
            prevBytes,
            this.ctx.nanocell.config.diffBasisMaxBytes
          );
        } catch {
          destBefore = null;
        }
      }

      throwIfAborted(signal, 'move');
      try {
        dstView.vfs.writeFile(dstResolved.guestPath, restoreLineEndings(destLf, crlf), {
          recursive: true,
          mode: srcStat.mode,
        });
      } catch (err) {
        throw mapVfsError('move', destination.displayPath, err, true);
      }

      dstResolved.cell.syncWritableMountsIfAuto();
      const dstAfterStat = dstView.vfs.stat(dstResolved.guestPath);
      const destOutcome: FsWriteOutcome = {
        operation: dstExisting ? 'update' : 'create',
        version: makeVersion(dstAfterStat),
        before: destBefore,
        after: destLf,
      };

      try {
        srcView.vfs.unlink(srcResolved.guestPath);
        srcResolved.cell.syncWritableMountsIfAuto();
        return {
          sourceBefore,
          destination: destOutcome,
          sourceDeleted: true,
        };
      } catch (err) {
        const mapped = mapVfsError('delete', source.displayPath, err, true);
        return {
          sourceBefore,
          destination: destOutcome,
          sourceDeleted: false,
          sourceFailure: {
            code: mapped.code as FsErrorCode,
            message: mapped.message,
          },
        };
      }
    });
  }

  // ==================== Internal Helpers ====================

  private selectCellForCwd(cwd?: string, rawPath?: string): { id: string; cell: HarnessCell } {
    const lookupCandidates: string[] = [];
    if (cwd && path.isAbsolute(cwd)) {
      lookupCandidates.push(cwd);
    }
    if (rawPath && path.isAbsolute(rawPath) && rawPath !== cwd) {
      lookupCandidates.push(rawPath);
    }

    for (const lookupHost of lookupCandidates) {
      const matched = this.findBestCellForHostPath(lookupHost);
      if (matched) {
        return matched;
      }
    }

    if (cwd && path.isAbsolute(cwd)) {
      // When browseHostRoot is enabled, keep arbitrary non-session host paths on the default cell
      // under the browse-only `/host` root instead of promoting them into an approval-exempt workspace.
      if (this.ctx.nanocell.config.browseHostRoot) {
        return this.ctx.nanocell.acquireCell();
      }
      // Otherwise, if `cwd` is an existing host directory (e.g., another session's workspace), acquire its cell
      if (fs.existsSync(cwd) && fs.statSync(cwd).isDirectory()) {
        const basePolicy = this.ctx.nanocell.resolveExecutionPolicy();
        return this.ctx.nanocell.acquireCell({
          ...basePolicy,
          workspaceRoot: cwd,
        });
      }
    }
    return this.ctx.nanocell.acquireCell();
  }

  /**
   * Pick the cell whose non-`host-root` mount (or registered live DSH session workspace)
   * is the most specific (longest-prefix) match for `lookupHost`.
   *
   * This prevents an earlier ancestor cell (such as a default cell mounted at `$HOME`)
   * from shadowing a nested session workspace (such as `$HOME/projects/repo`), and ensures
   * a live session's workspace cell is materialized on first `ctx.fs` call even when
   * `browseHostRoot` is enabled.
   */
  private findBestCellForHostPath(
    lookupHost: string
  ): { id: string; cell: HarnessCell } | undefined {
    const lookupPosix = canonicalizeHostPosix(lookupHost);

    let bestActive:
      | { entry: { id: string; cell: HarnessCell }; prefixLen: number; isWorkspace: boolean }
      | undefined;

    for (const entry of this.ctx.nanocell.listCells()) {
      for (const m of entry.cell.layout.list()) {
        if (m.kind === 'host-root' || !m.hostDir) continue;
        const mountPosix = toPosixHostPath(m.hostDir);
        if (!isSubpathOrEqual(lookupPosix, mountPosix)) continue;
        const prefixLen = mountPosix.length;
        const isWorkspace = m.kind === 'workspace';
        if (
          !bestActive ||
          prefixLen > bestActive.prefixLen ||
          (prefixLen === bestActive.prefixLen && isWorkspace && !bestActive.isWorkspace)
        ) {
          bestActive = { entry, prefixLen, isWorkspace };
        }
      }
    }

    const bestSession = this.ctx.nanocell.resolveSessionPolicyForPath(lookupHost);
    if (bestSession) {
      if (!bestActive || bestSession.workspacePosix.length >= bestActive.prefixLen) {
        return this.ctx.nanocell.acquireCell(bestSession.policy);
      }
    }

    return bestActive?.entry;
  }

  private resolveTargetCell(target: FsTarget): {
    cellId: string;
    cell: HarnessCell;
    guestPath: string;
  } {
    const { cellId, guestPath } = parseTargetKey(target);
    const cell = this.ctx.nanocell.getCellById(cellId);
    if (!cell) {
      throw new FsError(
        `Nanocell target "${target.displayPath}" belongs to a disposed or unknown sandbox cell`,
        'FS_IO_ERROR'
      );
    }
    return { cellId, cell, guestPath };
  }

  private readView(cell: HarnessCell) {
    const policy = this.ctx.nanocell.resolvePolicyForCell(cell);
    return this.ctx.nanocell.viewForPolicy(cell, policy);
  }

  /**
   * Determine whether `guestPath` lies under the browse-only `/host` root (outside the
   * approval-exempt workspace, `/tmp`, `~/.dsh`, and static `extraMounts`).
   */
  private isHostApprovalPath(
    cell: HarnessCell,
    guestPath: string,
    policy?: SandboxExecutionPolicy
  ): string | undefined {
    if (!cell.layout.hasHostRoot()) return undefined;
    if (!isSubpathOrEqual(guestPath, cell.layout.hostPrefix)) return undefined;
    // Exclude workspace, /tmp, ~/.dsh, policy additional roots (multi-dir workspaces), and static extraMounts
    if (isSubpathOrEqual(guestPath, cell.workspaceGuestPath)) return undefined;
    if (isSubpathOrEqual(guestPath, cell.tmpGuestPath)) return undefined;
    if (cell.dshHomeGuestPath && isSubpathOrEqual(guestPath, cell.dshHomeGuestPath)) return undefined;
    const hostPath = cell.paths.toHostPath(guestPath);
    if (!hostPath) return undefined;
    const hostPosix = canonicalizeHostPosix(hostPath);
    if (isSubpathOrEqual(hostPosix, canonicalizeHostPosix(cell.workspaceHostDir))) {
      return undefined;
    }
    if (this.ctx.nanocell.isPolicyAdditionalRoot(policy, hostPath)) {
      return undefined;
    }
    if (this.ctx.nanocell.isSpillStorePath(hostPath)) {
      return undefined;
    }
    const dshHomeHostDir = cell.layout.getByKind('dsh-home')[0]?.hostDir;
    if (dshHomeHostDir && isSubpathOrEqual(hostPosix, canonicalizeHostPosix(dshHomeHostDir))) {
      return undefined;
    }
    // Exclude static extraMounts configured in plugin config (non-host-root)
    for (const staticExtra of this.ctx.nanocell.config.extraMounts) {
      const staticPosix = canonicalizeHostPosix(staticExtra.hostDir);
      if (isSubpathOrEqual(hostPosix, staticPosix)) {
        return undefined;
      }
    }
    return hostPath;
  }

  private async ensureReadView(
    cell: HarnessCell,
    guestPath: string,
    displayPath: string,
    signal?: AbortSignal
  ) {
    const policy = this.ctx.nanocell.resolvePolicyForCell(cell);
    const access = this.ctx.nanocell.resolvePathAccess(cell, policy, guestPath);
    if (access === 'list') {
      const hostPath = this.isHostApprovalPath(cell, guestPath, policy) ?? displayPath;
      if (!this.ctx.nanocell.config.autoPromptOnAccess) {
        this.ctx.nanocell.recordDeniedHostAccess({
          hostPath,
          access: 'read',
          reason: `Read host file "${hostPath}"`,
          source: 'fs',
          policy,
        });
        throw new FsError(
          `cannot read "${displayPath}": host read access requires approval — call nanocell_request_host_access(path="${hostPath}", access="read", reason="...")`,
          'FS_SANDBOX_DENIED'
        );
      }
      const res = await this.ctx.nanocell.requestHostAccess({
        hostPath,
        access: 'read',
        reason: `Read host file "${hostPath}"`,
        source: 'fs',
        policy,
        signal,
      });
      if (!res.granted) {
        throw new FsError(
          `cannot read "${displayPath}": host read access denied for "${res.grantDir}"`,
          'FS_SANDBOX_DENIED'
        );
      }
    }
    return this.ctx.nanocell.viewForPolicy(cell, policy);
  }

  private async ensureMutationView(
    cell: HarnessCell,
    policy: SandboxExecutionPolicy,
    guestPath: string,
    displayPath: string,
    verb: string,
    signal?: AbortSignal
  ) {
    if (policy.mode === 'read-only') {
      throw new FsError(
        `cannot ${verb} "${displayPath}": file access denied under read-only mode`,
        'FS_SANDBOX_DENIED'
      );
    }

    const access = this.ctx.nanocell.resolvePathAccess(cell, policy, guestPath);
    if (access === 'deny') {
      throw new FsError(
        `cannot ${verb} "${displayPath}": file access denied by sandbox policy`,
        'FS_SANDBOX_DENIED'
      );
    }
    if (access !== 'rw') {
      const hostPath = this.isHostApprovalPath(cell, guestPath, policy);
      if (hostPath !== undefined) {
        if (!this.ctx.nanocell.config.autoPromptOnAccess) {
          this.ctx.nanocell.recordDeniedHostAccess({
            hostPath,
            access: 'write',
            reason: `Modify host path "${hostPath}" (${verb})`,
            source: 'fs',
            policy,
          });
          throw new FsError(
            `cannot ${verb} "${displayPath}": host write access requires approval — call nanocell_request_host_access(path="${hostPath}", access="write", reason="...")`,
            'FS_SANDBOX_DENIED'
          );
        }
        const res = await this.ctx.nanocell.requestHostAccess({
          hostPath,
          access: 'write',
          reason: `Modify host path "${hostPath}" (${verb})`,
          source: 'fs',
          policy,
          signal,
        });
        if (!res.granted) {
          throw new FsError(
            `cannot ${verb} "${displayPath}": host write access denied for "${res.grantDir}"`,
            'FS_SANDBOX_DENIED'
          );
        }
      }
    }

    return this.ctx.nanocell.viewForPolicy(cell, policy);
  }

  private tryStat(vfs: Vfs, guestPath: string): VfsStat | undefined {
    try {
      return vfs.stat(guestPath);
    } catch (err) {
      if (err instanceof VfsError && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
        return undefined;
      }
      throw err;
    }
  }

  private assertRegularFileForRead(vfs: Vfs, guestPath: string, displayPath: string): VfsStat {
    let st: VfsStat;
    try {
      st = vfs.stat(guestPath);
    } catch (err) {
      throw mapVfsError('read', displayPath, err);
    }
    if (st.type !== 'file') {
      throw new FsError(`cannot read "${displayPath}": not a regular file`, 'FS_NOT_REGULAR_FILE');
    }
    return st;
  }

  private assertWriteIntent(
    existing: VfsStat | undefined,
    expected: FsWriteIntent | undefined,
    displayPath: string
  ): void {
    if (existing && existing.type !== 'file') {
      throw new FsError(`cannot write "${displayPath}": not a regular file`, 'FS_NOT_REGULAR_FILE');
    }
    if (!expected) return;
    if (expected.kind === 'createIfAbsent') {
      if (existing) {
        throw new FsError(
          `cannot create "${displayPath}": file already exists and was not observed`,
          'FS_NOT_OBSERVED'
        );
      }
      return;
    }
    // replaceIfVersion
    if (!existing || makeVersion(existing) !== expected.version) {
      throw new FsError(
        `cannot write "${displayPath}": file changed since last observation`,
        'FS_STALE_VERSION'
      );
    }
  }

  private assertExistingFileForGuardedMutation(
    vfs: Vfs,
    guestPath: string,
    displayPath: string,
    expected: { version: FsVersion } | undefined,
    verb: string
  ): VfsStat {
    const st = this.tryStat(vfs, guestPath);
    if (!st) {
      if (expected) {
        throw new FsError(
          `cannot ${verb} "${displayPath}": file no longer exists`,
          'FS_STALE_VERSION'
        );
      }
      throw new FsError(`cannot ${verb} "${displayPath}": not found`, 'FS_NOT_FOUND');
    }
    if (st.type !== 'file') {
      throw new FsError(
        `cannot ${verb} "${displayPath}": not a regular file`,
        'FS_NOT_REGULAR_FILE'
      );
    }
    if (expected && makeVersion(st) !== expected.version) {
      throw new FsError(
        `cannot ${verb} "${displayPath}": file changed since last observation`,
        'FS_STALE_VERSION'
      );
    }
    return st;
  }

  private canonicalizeInsideVfs(cell: HarnessCell, guestPath: string): string {
    const norm = cell.paths.canonicalizeGuestPath(guestPath);
    const vfs = cell.cell.vfs;
    // Walk up until we find an existing ancestor so `realpath` resolves in-repo symlinks too
    let cursor = norm;
    const missingTail: string[] = [];
    while (true) {
      try {
        const real = vfs.realpath(cursor);
        const joined = missingTail.length > 0 ? joinPath(real, ...missingTail.reverse()) : real;
        return cell.paths.canonicalizeGuestPath(joined);
      } catch {
        if (cursor === '/') return norm;
        const idx = cursor.lastIndexOf('/');
        missingTail.push(cursor.slice(idx + 1));
        cursor = idx <= 0 ? '/' : cursor.slice(0, idx);
      }
    }
  }

  private withLock<T>(key: string, op: () => Promise<T>): Promise<T> {
    return this.withLocks([key], op);
  }

  private withLocks<T>(keys: string[], op: () => Promise<T>): Promise<T> {
    const ordered = [...new Set(keys)].sort();
    const acquire = async (index: number): Promise<T> => {
      const key = ordered[index];
      if (key === undefined) return op();
      const prev = this.locks.get(key) ?? Promise.resolve();
      const run = prev.then(() => acquire(index + 1));
      const tail = run.then(
        () => undefined,
        () => undefined
      );
      this.locks.set(key, tail);
      try {
        return await run;
      } finally {
        if (this.locks.get(key) === tail) {
          this.locks.delete(key);
        }
      }
    };
    return acquire(0);
  }
}
