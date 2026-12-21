import { joinPath, normalizePath, type Vfs } from '@nanocell/vfs';
import type {
  NanocellFs,
  NanocellFsOps,
  NanocellSeedFilesOptions,
  SeedFilesMap,
} from './types.js';

export function resolveGuestPath(workDir: string, p: string): string {
  return p.startsWith('/') ? normalizePath(p) : joinPath(workDir, p);
}

/**
 * Bulk-write initial files into a sandbox VFS (creating parent directories automatically).
 * Relative keys resolve against `opts.baseDir ?? workDir`; absolute keys start at `'/'`.
 */
export function seedVfsFiles(
  rawVfs: Vfs,
  policyVfs: Vfs,
  workDir: string,
  files: SeedFilesMap,
  opts?: NanocellSeedFilesOptions
): void {
  const baseDir = normalizePath(opts?.baseDir ?? workDir);
  const targetVfs = opts?.privileged === false ? policyVfs : rawVfs;
  for (const [rawPath, entry] of Object.entries(files)) {
    const targetPath = resolveGuestPath(baseDir, rawPath);
    if (typeof entry === 'string' || entry instanceof Uint8Array) {
      targetVfs.writeFile(targetPath, entry, { recursive: true });
    } else {
      targetVfs.writeFile(targetPath, entry.content, {
        recursive: true,
        mode: entry.mode,
      });
    }
  }
}

export function buildFsOps(
  workDir: string,
  pickVfs: (privileged?: boolean) => Vfs,
  onSeedFiles: (files: SeedFilesMap, opts?: NanocellSeedFilesOptions) => void
): NanocellFsOps {
  const resolve = (p: string): string => resolveGuestPath(workDir, p);
  return {
    readFile: (filePath, fsOpts) =>
      pickVfs(fsOpts?.privileged).readFile(resolve(filePath)),
    readTextFile: (filePath, fsOpts) =>
      pickVfs(fsOpts?.privileged).readTextFile(resolve(filePath)),
    writeFile: (filePath, data, fsOpts) =>
      pickVfs(fsOpts?.privileged).writeFile(resolve(filePath), data, {
        recursive: fsOpts?.recursive,
        mode: fsOpts?.mode,
      }),
    appendFile: (filePath, data, fsOpts) =>
      pickVfs(fsOpts?.privileged).appendFile(resolve(filePath), data),
    listDir: (dirPath, fsOpts) =>
      pickVfs(fsOpts?.privileged).readdir(resolve(dirPath ?? workDir)),
    stat: (filePath, fsOpts) =>
      pickVfs(fsOpts?.privileged).stat(resolve(filePath)),
    lstat: (filePath, fsOpts) =>
      pickVfs(fsOpts?.privileged).lstat(resolve(filePath)),
    exists: (filePath, fsOpts) =>
      pickVfs(fsOpts?.privileged).exists(resolve(filePath)),
    mkdir: (dirPath, fsOpts) =>
      pickVfs(fsOpts?.privileged).mkdir(resolve(dirPath), {
        recursive: fsOpts?.recursive,
        mode: fsOpts?.mode,
      }),
    rm: (filePath, fsOpts) =>
      pickVfs(fsOpts?.privileged).rm(resolve(filePath), {
        recursive: fsOpts?.recursive,
        force: fsOpts?.force,
      }),
    rename: (oldPath, newPath, fsOpts) =>
      pickVfs(fsOpts?.privileged).rename(resolve(oldPath), resolve(newPath)),
    copyFile: (src, dst, fsOpts) =>
      pickVfs(fsOpts?.privileged).copyFile(resolve(src), resolve(dst)),
    chmod: (filePath, mode, fsOpts) =>
      pickVfs(fsOpts?.privileged).chmod(resolve(filePath), mode),
    symlink: (target, linkPath, fsOpts) =>
      pickVfs(fsOpts?.privileged).symlink(target, resolve(linkPath)),
    readlink: (filePath, fsOpts) =>
      pickVfs(fsOpts?.privileged).readlink(resolve(filePath)),
    realpath: (filePath, fsOpts) =>
      pickVfs(fsOpts?.privileged).realpath(resolve(filePath)),
    seedFiles: (files, seedOpts) => {
      onSeedFiles(files, seedOpts);
    },
  };
}

export function createNanocellFs(
  workDir: string,
  rawVfs: Vfs,
  policyVfs: Vfs,
  onSeedFiles: (files: SeedFilesMap, opts?: NanocellSeedFilesOptions) => void
): NanocellFs {
  const createView = (defaultPrivileged: boolean): NanocellFsOps =>
    buildFsOps(
      workDir,
      (privileged?: boolean): Vfs =>
        (privileged ?? defaultPrivileged) ? rawVfs : policyVfs,
      onSeedFiles
    );

  return {
    ...createView(false),
    privileged: createView(true),
  };
}
