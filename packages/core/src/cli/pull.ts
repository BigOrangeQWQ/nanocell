import * as fs from 'node:fs';
import * as path from 'node:path';
import { isHostNamespacePath, joinPath, normalizePath } from '@nanocell/vfs';
import type { Nanocell, NanocellConfigFile, PersistedMount } from '../index.js';
import type { ParsedCli } from './args.js';
import { isBrokenPipeError, openPersistedSandbox } from './helpers.js';

function extractGuestPath(
  cell: Nanocell,
  rawGuestPath: string,
  rawHostDest: string | undefined,
  privileged: boolean
): { guestPath: string; hostDest: string; files: number; dirs: number; bytes: number } {
  const normGuest = rawGuestPath.startsWith('/')
    ? normalizePath(rawGuestPath)
    : joinPath(cell.workDir, rawGuestPath);
  const rootStat = cell.fs.stat(normGuest, { privileged });

  let files = 0;
  let dirs = 0;
  let bytes = 0;

  const copyFileOut = (vfsFilePath: string, hostFilePath: string, mode: number): void => {
    fs.mkdirSync(path.dirname(hostFilePath), { recursive: true });
    const data = cell.fs.readFile(vfsFilePath, { privileged });
    fs.writeFileSync(hostFilePath, data);
    if (process.platform !== 'win32' && (mode & 0o777) !== 0) {
      try {
        fs.chmodSync(hostFilePath, mode & 0o777);
      } catch {
        // ignore chmod errors on host FS
      }
    }
    files += 1;
    bytes += data.byteLength;
  };

  if (rootStat.type === 'file') {
    const baseName = path.basename(normGuest);
    let destFile: string;
    if (!rawHostDest) {
      destFile = path.resolve(baseName);
    } else {
      const resolved = path.resolve(rawHostDest);
      destFile =
        fs.existsSync(resolved) && fs.statSync(resolved).isDirectory()
          ? path.join(resolved, baseName)
          : resolved;
    }
    copyFileOut(normGuest, destFile, rootStat.mode);
    return { guestPath: normGuest, hostDest: destFile, files, dirs, bytes };
  }

  if (rootStat.type === 'dir') {
    const defaultDirName = normGuest === '/' ? 'sandbox-root' : path.basename(normGuest);
    const destRoot = path.resolve(rawHostDest ?? defaultDirName);
    fs.mkdirSync(destRoot, { recursive: true });
    dirs += 1;

    const walk = (vfsDir: string, hostDir: string): void => {
      for (const entry of cell.fs.listDir(vfsDir, { privileged })) {
        const childVfs = joinPath(vfsDir, entry.name);
        const childHost = path.join(hostDir, entry.name);
        const lst = cell.fs.lstat(childVfs, { privileged });
        if (lst.type === 'dir') {
          fs.mkdirSync(childHost, { recursive: true });
          dirs += 1;
          walk(childVfs, childHost);
        } else if (lst.type === 'file') {
          copyFileOut(childVfs, childHost, lst.mode);
        } else if (lst.type === 'symlink') {
          try {
            const targetStat = cell.fs.stat(childVfs, { privileged });
            if (targetStat.type === 'file') {
              copyFileOut(childVfs, childHost, targetStat.mode);
            }
          } catch {
            // Skip dangling or policy-denied symlinks
          }
        }
      }
    };

    walk(normGuest, destRoot);
    return { guestPath: normGuest, hostDest: destRoot, files, dirs, bytes };
  }

  throw new Error(`Unsupported file type '${rootStat.type}' at '${normGuest}'`);
}

function selectCowMounts(
  mounts: PersistedMount[],
  guestPathArg: string | undefined,
  sandboxName: string
): PersistedMount[] {
  if (guestPathArg) {
    const norm = normalizePath(guestPathArg);
    const match = mounts.find((m) => m.guestPath === norm);
    if (!match) {
      throw new Error(`No mount found at '${norm}' in sandbox '${sandboxName}'`);
    }
    if (match.mode !== 'cow') {
      throw new Error(`Mount '${norm}' is read-only (mode: ro); no CoW changes to diff or commit`);
    }
    return [match];
  }

  const cowMounts = mounts.filter((m) => m.mode === 'cow' && !isHostNamespacePath(m.guestPath));
  if (cowMounts.length === 0) {
    throw new Error(`No workspace CoW mounts active in sandbox '${sandboxName}'`);
  }
  return cowMounts;
}

export async function handlePullSubcommand(
  parsed: ParsedCli,
  sandboxName: string,
  config?: NanocellConfigFile
): Promise<void> {
  if (parsed.diff && parsed.commit) {
    throw new Error('Conflicting flags: cannot pass both --diff and --commit');
  }

  const { cell, mounts } = openPersistedSandbox(sandboxName, {
    noOs: true,
    config: config ? { ...config, toolboxes: {} } : undefined,
  });

  try {
    if (parsed.diff) {
      const targets = selectCowMounts(mounts, parsed.positional[0], sandboxName);
      const results = targets.map((m) => ({
        guestPath: m.guestPath,
        hostDir: m.hostDir,
        changes: cell.diffFromHost(m.guestPath),
      }));

      if (parsed.json) {
        console.log(JSON.stringify({ sandbox: sandboxName, mounts: results }, null, 2));
      } else {
        for (const r of results) {
          console.log(`${r.guestPath} -> ${r.hostDir}`);
          if (r.changes.length === 0) {
            console.log('  (no changes)');
            continue;
          }
          for (const d of r.changes) {
            const tag = d.kind === 'added' ? 'A' : d.kind === 'modified' ? 'M' : 'D';
            console.log(`  [${tag}] ${d.path}`);
          }
        }
      }
      return;
    }

    if (parsed.commit) {
      const targets = selectCowMounts(mounts, parsed.positional[0], sandboxName);
      const committed = targets.map((m) => ({
        guestPath: m.guestPath,
        hostDir: m.hostDir,
        ...cell.commitToHost({ guestPath: m.guestPath }),
      }));

      if (parsed.json) {
        console.log(JSON.stringify({ sandbox: sandboxName, committed }, null, 2));
      } else {
        for (const c of committed) {
          console.log(
            `Committed ${c.guestPath} -> ${c.hostDir} (+${c.added} ~${c.modified} -${c.deleted})`
          );
        }
      }
      return;
    }

    const guestPath = parsed.positional[0];
    if (!guestPath) {
      console.error(
        'Missing <guestPath> argument for `nanocell pull` (or pass --diff / --commit)'
      );
      process.exit(2);
    }

    const hostDestArg = parsed.positional[1];
    if (hostDestArg === '-') {
      const normGuest = guestPath.startsWith('/')
        ? normalizePath(guestPath)
        : joinPath(cell.workDir, guestPath);
      const st = cell.fs.stat(normGuest, { privileged: true });
      if (st.type !== 'file') {
        throw new Error(`Cannot stream non-file '${normGuest}' (type: ${st.type}) to stdout`);
      }
      const bytes = cell.fs.readFile(normGuest, { privileged: true });
      process.stdout.on('error', (err) => {
        if (isBrokenPipeError(err)) {
          process.exit(0);
        }
        throw err;
      });
      await new Promise<void>((resolve, reject) => {
        process.stdout.write(bytes, (err) => {
          if (err && !isBrokenPipeError(err)) reject(err);
          else resolve();
        });
      });
      return;
    }

    const res = extractGuestPath(cell, guestPath, hostDestArg, true);

    if (parsed.json) {
      console.log(JSON.stringify({ sandbox: sandboxName, ...res }, null, 2));
    } else {
      console.log(
        `Pulled ${res.guestPath} -> ${res.hostDest} (${res.files} file(s), ${res.bytes} bytes)`
      );
    }
  } finally {
    await cell.close();
  }
}
