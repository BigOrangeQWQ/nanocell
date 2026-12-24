import { describe, expect, it } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  MemoryVfs,
  MountVfs,
  OverlayVfs,
  SqliteVfs,
  VfsError,
  isVfsError,
  normalizePath,
  toHostGuestPath,
  type Vfs,
} from '../src/index.js';

function createTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('path normalization', () => {
  it('normalizes POSIX paths and prevents root traversal', () => {
    expect(normalizePath('/')).toBe('/');
    expect(normalizePath('foo/bar')).toBe('/foo/bar');
    expect(normalizePath('/a/b/../c/./d//')).toBe('/a/c/d');
    expect(normalizePath('/../../../../etc/passwd')).toBe('/etc/passwd');
    expect(() => normalizePath('')).toThrow(VfsError);
    expect(() => normalizePath('/bad\0path')).toThrow(VfsError);
  });
});

// Run identical POSIX contract suite against both SqliteVfs and MemoryVfs
describe.each<{ name: string; create: () => Vfs }>([
  { name: 'SqliteVfs (in-memory)', create: () => new SqliteVfs({ chunkSize: 1024 }) },
  { name: 'MemoryVfs', create: () => new MemoryVfs() },
])('POSIX contract: $name', ({ create }) => {
  it('handles basic file & directory CRUD', () => {
    const vfs = create();
    try {
      vfs.mkdir('/src/utils', { recursive: true });
      vfs.writeFile('/src/utils/hello.ts', 'export const x = 42;\n');

      expect(vfs.exists('/src/utils/hello.ts')).toBe(true);
      expect(vfs.readTextFile('/src/utils/hello.ts')).toBe('export const x = 42;\n');
      expect(vfs.stat('/src/utils/hello.ts').size).toBe(21);
      expect(vfs.readdir('/src/utils').map((d) => d.name)).toEqual(['hello.ts']);

      vfs.appendFile('/src/utils/hello.ts', 'export const y = 99;\n');
      expect(vfs.readTextFile('/src/utils/hello.ts')).toBe('export const x = 42;\nexport const y = 99;\n');

      vfs.rename('/src/utils', '/src/lib');
      expect(vfs.exists('/src/utils')).toBe(false);
      expect(vfs.readTextFile('/src/lib/hello.ts')).toContain('export const y = 99;');

      vfs.copyFile('/src/lib/hello.ts', '/src/lib/hello.bak.ts');
      expect(vfs.readTextFile('/src/lib/hello.bak.ts')).toBe(vfs.readTextFile('/src/lib/hello.ts'));

      vfs.chmod('/src/lib/hello.ts', 0o755);
      expect(vfs.stat('/src/lib/hello.ts').mode).toBe(0o755);

      vfs.rm('/src', { recursive: true });
      expect(vfs.exists('/src')).toBe(false);
    } finally {
      vfs.close();
    }
  });

  it('supports random-offset readAt, writeAt (with sparse zero-fill), and truncate', () => {
    const vfs = create();
    try {
      // Multi-chunk file (chunkSize=1024 in SqliteVfs -> 3500 bytes spans 4 chunks)
      const initial = new Uint8Array(3500);
      for (let i = 0; i < initial.length; i++) initial[i] = i % 251;
      vfs.writeFile('/big.bin', initial);

      const slice = vfs.readAt('/big.bin', 1000, 100);
      expect(slice).toEqual(initial.subarray(1000, 1100));

      // Overwrite across chunk boundary [1020, 1030)
      const patch = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
      vfs.writeAt('/big.bin', 1020, patch);
      expect(vfs.readAt('/big.bin', 1020, 10)).toEqual(patch);
      expect(vfs.readAt('/big.bin', 1019, 1)[0]).toBe(initial[1019]);
      expect(vfs.readAt('/big.bin', 1030, 1)[0]).toBe(initial[1030]);

      // Sparse write past EOF
      vfs.writeAt('/big.bin', 4000, new Uint8Array([0xaa, 0xbb]));
      expect(vfs.stat('/big.bin').size).toBe(4002);
      expect(vfs.readAt('/big.bin', 3500, 500).every((b) => b === 0)).toBe(true);
      expect(vfs.readAt('/big.bin', 4000, 2)).toEqual(new Uint8Array([0xaa, 0xbb]));

      // Truncate shrink and grow
      vfs.truncate('/big.bin', 1025);
      expect(vfs.stat('/big.bin').size).toBe(1025);
      expect(vfs.readAt('/big.bin', 1020, 5)).toEqual(new Uint8Array([1, 2, 3, 4, 5]));

      vfs.truncate('/big.bin', 2100);
      expect(vfs.stat('/big.bin').size).toBe(2100);
      expect(vfs.readAt('/big.bin', 1025, 1075).every((b) => b === 0)).toBe(true);
    } finally {
      vfs.close();
    }
  });

  it('supports symlinks, hardlinks, and loop detection', () => {
    const vfs = create();
    try {
      vfs.mkdir('/dir');
      vfs.writeFile('/dir/target.txt', 'hello link');
      vfs.symlink('/dir/target.txt', '/sym');
      vfs.symlink('target.txt', '/dir/rel-sym');

      expect(vfs.readlink('/sym')).toBe('/dir/target.txt');
      expect(vfs.realpath('/sym')).toBe('/dir/target.txt');
      expect(vfs.readTextFile('/sym')).toBe('hello link');
      expect(vfs.readTextFile('/dir/rel-sym')).toBe('hello link');
      expect(vfs.lstat('/sym').type).toBe('symlink');
      expect(vfs.stat('/sym').type).toBe('file');

      // Hardlink shares inode and updates both paths
      vfs.link('/dir/target.txt', '/hard');
      expect(vfs.stat('/hard').ino).toBe(vfs.stat('/dir/target.txt').ino);
      expect(vfs.stat('/hard').nlink).toBe(2);
      vfs.writeFile('/hard', 'updated via hardlink');
      expect(vfs.readTextFile('/dir/target.txt')).toBe('updated via hardlink');
      vfs.unlink('/dir/target.txt');
      expect(vfs.readTextFile('/hard')).toBe('updated via hardlink');
      expect(vfs.stat('/hard').nlink).toBe(1);

      // Symlink loop throws ELOOP
      vfs.symlink('/loop-b', '/loop-a');
      vfs.symlink('/loop-a', '/loop-b');
      expect(() => vfs.stat('/loop-a')).toThrowError(/ELOOP/);
    } finally {
      vfs.close();
    }
  });

  it('supports snapshots, diff, and rollback', () => {
    const vfs = create();
    try {
      vfs.mkdir('/app', { recursive: true });
      vfs.writeFile('/app/a.txt', 'v1');
      vfs.writeFile('/app/b.txt', 'keep');

      const s1 = vfs.snapshot('initial');
      expect(s1.name).toBe('initial');

      vfs.writeFile('/app/a.txt', 'v2-changed');
      vfs.writeFile('/app/c.txt', 'brand new');
      vfs.unlink('/app/b.txt');

      const diffs = vfs.diff(s1.id);
      expect(diffs.map((d) => `${d.kind}:${d.path}`)).toEqual([
        'modified:/app/a.txt',
        'deleted:/app/b.txt',
        'added:/app/c.txt',
      ]);

      vfs.rollback(s1.id);
      expect(vfs.readTextFile('/app/a.txt')).toBe('v1');
      expect(vfs.readTextFile('/app/b.txt')).toBe('keep');
      expect(vfs.exists('/app/c.txt')).toBe(false);
      expect(vfs.diff(s1.id)).toEqual([]);
    } finally {
      vfs.close();
    }
  });
});

describe('SqliteVfs specific features', () => {
  it('persists cleanly to a single SQLite file and reloads intact', () => {
    const tmp = createTempDir('nanocell-sqlite-');
    const dbPath = path.join(tmp, 'workspace.db');
    try {
      const v1 = new SqliteVfs({ filename: dbPath });
      v1.writeFile('/notes/todo.md', '# Nanocell\n- ship vfs\n', { recursive: true });
      const snap = v1.snapshot('checkpoint-1');
      const revBefore = v1.getRev();
      v1.close();

      const v2 = new SqliteVfs({ filename: dbPath });
      expect(v2.readTextFile('/notes/todo.md')).toBe('# Nanocell\n- ship vfs\n');
      expect(v2.getRev()).toBe(revBefore);
      expect(v2.listSnapshots().map((s) => s.id)).toEqual([snap.id]);
      expect(v2.getChangesSince(0).length).toBeGreaterThanOrEqual(2);
      v2.close();
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('deduplicates CAS blobs and safely collects garbage after snapshot deletion', () => {
    const vfs = new SqliteVfs({ chunkSize: 1024 });
    try {
      const payload = 'A'.repeat(2500);
      vfs.writeFile('/a.txt', payload);
      vfs.writeFile('/b.txt', payload);
      const snap = vfs.snapshot('s1');

      // Overwrite both files with new content; old blobs still retained by snap
      vfs.writeFile('/a.txt', 'B'.repeat(2500));
      vfs.writeFile('/b.txt', 'B'.repeat(2500));
      expect(vfs.gc().removedBlobs).toBe(0);

      // Delete snapshot -> old blobs become eligible for GC
      vfs.deleteSnapshot(snap.id);
      const gcRes = vfs.gc();
      expect(gcRes.removedBlobs).toBeGreaterThan(0);
      expect(gcRes.freedBytes).toBeGreaterThan(0);

      // Live files remain intact
      expect(vfs.readTextFile('/a.txt')).toBe('B'.repeat(2500));
    } finally {
      vfs.close();
    }
  });

  it('enforces file size, total size, and node count quotas', () => {
    const vfs = new SqliteVfs({
      quota: { maxFileSize: 100, maxTotalSize: 150, maxNodes: 4 },
    });
    try {
      expect(() => vfs.writeFile('/too-big.bin', new Uint8Array(101))).toThrowError(/ENOSPC/);

      vfs.writeFile('/f1.bin', new Uint8Array(80));
      expect(() => vfs.writeFile('/f2.bin', new Uint8Array(80))).toThrowError(/ENOSPC/);

      vfs.writeFile('/f2.bin', new Uint8Array(50));
      vfs.writeFile('/f3.bin', new Uint8Array(10));
      // Nodes: root(1) + f1 + f2 + f3 = 4 -> next node hits maxNodes=4
      expect(() => vfs.writeFile('/f4.bin', new Uint8Array(1))).toThrowError(/ENOSPC/);
    } finally {
      vfs.close();
    }
  });

  it('supports atomic nested transactions with rollback on error', () => {
    const vfs = new SqliteVfs();
    try {
      vfs.writeFile('/keep.txt', 'safe');
      expect(() => {
        vfs.transaction(() => {
          vfs.writeFile('/keep.txt', 'dirty');
          vfs.writeFile('/temp.txt', 'should vanish');
          throw new Error('agent crashed mid-tool');
        });
      }).toThrow('agent crashed mid-tool');

      expect(vfs.readTextFile('/keep.txt')).toBe('safe');
      expect(vfs.exists('/temp.txt')).toBe(false);
    } finally {
      vfs.close();
    }
  });
});

describe('OverlayVfs (Host Read-Only Lower + SQLite CoW Upper)', () => {
  it('isolates edits, handles whiteouts and opaque recreated dirs, diffs, and commits to host', () => {
    const hostDir = createTempDir('nanocell-host-');
    try {
      fs.mkdirSync(path.join(hostDir, 'src'), { recursive: true });
      fs.writeFileSync(path.join(hostDir, 'README.md'), 'original readme');
      fs.writeFileSync(path.join(hostDir, 'src/a.ts'), 'export const a = 1;');
      fs.writeFileSync(path.join(hostDir, 'src/b.ts'), 'export const b = 2;');

      const overlay = new OverlayVfs({ lowerDir: hostDir });

      // Reads transparently from lower
      expect(overlay.readTextFile('/README.md')).toBe('original readme');
      expect(overlay.readdir('/src').map((d) => d.name)).toEqual(['a.ts', 'b.ts']);

      // Copy-on-write edit does NOT touch host
      overlay.writeFile('/README.md', 'edited by agent');
      overlay.writeFile('/src/c.ts', 'export const c = 3;');
      overlay.unlink('/src/b.ts');

      expect(overlay.readTextFile('/README.md')).toBe('edited by agent');
      expect(overlay.exists('/src/b.ts')).toBe(false);
      expect(overlay.readdir('/src').map((d) => d.name)).toEqual(['a.ts', 'c.ts']);

      // Host disk is completely untouched!
      expect(fs.readFileSync(path.join(hostDir, 'README.md'), 'utf8')).toBe('original readme');
      expect(fs.existsSync(path.join(hostDir, 'src/b.ts'))).toBe(true);
      expect(fs.existsSync(path.join(hostDir, 'src/c.ts'))).toBe(false);

      // Delete & recreate a directory from lower -> opaque semantics hide old lower children
      fs.mkdirSync(path.join(hostDir, 'legacy'), { recursive: true });
      fs.writeFileSync(path.join(hostDir, 'legacy/old.txt'), 'ghost');
      overlay.rm('/legacy', { recursive: true });
      expect(overlay.exists('/legacy')).toBe(false);
      overlay.mkdir('/legacy');
      overlay.writeFile('/legacy/fresh.txt', 'clean');
      expect(overlay.exists('/legacy/old.txt')).toBe(false);
      expect(overlay.readdir('/legacy').map((d) => d.name)).toEqual(['fresh.txt']);

      // Diff accurately describes all staged mutations
      const diff = overlay.diffFromLower();
      const summary = diff.map((d) => `${d.kind}:${d.path}`);
      expect(summary).toContain('modified:/README.md');
      expect(summary).toContain('deleted:/src/b.ts');
      expect(summary).toContain('added:/src/c.ts');
      expect(summary).toContain('deleted:/legacy/old.txt');
      expect(summary).toContain('added:/legacy/fresh.txt');

      // Explicit commitToHost applies everything to host disk
      const commitRes = overlay.commitToHost();
      expect(commitRes.added).toBeGreaterThanOrEqual(2);
      expect(commitRes.modified).toBeGreaterThanOrEqual(1);
      expect(commitRes.deleted).toBeGreaterThanOrEqual(2);

      expect(fs.readFileSync(path.join(hostDir, 'README.md'), 'utf8')).toBe('edited by agent');
      expect(fs.existsSync(path.join(hostDir, 'src/b.ts'))).toBe(false);
      expect(fs.readFileSync(path.join(hostDir, 'src/c.ts'), 'utf8')).toBe('export const c = 3;');
      expect(fs.existsSync(path.join(hostDir, 'legacy/old.txt'))).toBe(false);
      expect(fs.readFileSync(path.join(hostDir, 'legacy/fresh.txt'), 'utf8')).toBe('clean');
      expect(overlay.diffFromLower()).toEqual([]);

      overlay.close();
    } finally {
      fs.rmSync(hostDir, { recursive: true, force: true });
    }
  });

  it('blocks host symlinks pointing outside lowerDir', () => {
    const hostDir = createTempDir('nanocell-jail-');
    const outsideDir = createTempDir('nanocell-outside-');
    const outsideFile = path.join(outsideDir, 'secret.txt');
    const outsideTarget = path.join(outsideDir, 'pwned.txt');
    fs.writeFileSync(outsideFile, 'TOP_SECRET');
    fs.symlinkSync(outsideFile, path.join(hostDir, 'escape.txt'));
    fs.symlinkSync(outsideDir, path.join(hostDir, 'escape-dir'));
    fs.symlinkSync(outsideTarget, path.join(hostDir, 'dangling-escape.txt'));

    try {
      const overlay = new OverlayVfs({ lowerDir: hostDir });
      try {
        let caught: unknown;
        try {
          overlay.readFile('/escape.txt');
        } catch (err) {
          caught = err;
        }
        expect(isVfsError(caught, 'EACCES')).toBe(true);

        let dirErr: unknown;
        try {
          overlay.lstat('/escape-dir/secret.txt');
        } catch (err) {
          dirErr = err;
        }
        expect(isVfsError(dirErr, 'EACCES')).toBe(true);

        overlay.writeFile('/dangling-escape.txt', 'safe-local-file', { mode: 0o4755 });
        overlay.commitToHost();
        expect(fs.existsSync(outsideTarget)).toBe(false);
        expect(fs.lstatSync(path.join(hostDir, 'dangling-escape.txt')).isFile()).toBe(true);
        expect(fs.readFileSync(path.join(hostDir, 'dangling-escape.txt'), 'utf8')).toBe(
          'safe-local-file'
        );
        if (process.platform !== 'win32') {
          expect(fs.statSync(path.join(hostDir, 'dangling-escape.txt')).mode & 0o7000).toBe(0);
        }

        overlay.symlink(outsideFile, '/evil-link');
        let commitErr: unknown;
        try {
          overlay.commitToHost();
        } catch (err) {
          commitErr = err;
        }
        expect(isVfsError(commitErr, 'EACCES')).toBe(true);
        expect(fs.existsSync(path.join(hostDir, 'evil-link'))).toBe(false);
        overlay.discardOverlay();

        overlay.symlink('../../outside.txt', '/evil-rel');
        let relErr: unknown;
        try {
          overlay.commitToHost();
        } catch (err) {
          relErr = err;
        }
        expect(isVfsError(relErr, 'EACCES')).toBe(true);
      } finally {
        overlay.close();
      }
    } finally {
      fs.rmSync(hostDir, { recursive: true, force: true });
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }
  });

  it('performs partial lower-file readAt without full read and avoids copyUp on 0-byte writeAt probes', () => {
    const hostDir = createTempDir('nanocell-overlay-readat-');
    const big = Buffer.alloc(256 * 1024);
    for (let i = 0; i < big.length; i++) big[i] = i & 0xff;
    fs.writeFileSync(path.join(hostDir, 'data.bin'), '0123456789abcdef');
    fs.writeFileSync(path.join(hostDir, 'large.bin'), big);
    try {
      const overlay = new OverlayVfs({ lowerDir: hostDir });
      try {
        expect(new TextDecoder().decode(overlay.readAt('/data.bin', 4, 6))).toBe('456789');
        expect(overlay.readAt('/data.bin', 100, 10).byteLength).toBe(0);
        expect(overlay.readAt('/data.bin', 0, 0).byteLength).toBe(0);

        // Multi-chunk partial reads across a 256 KiB lower file match exact byte ranges
        const mid = overlay.readAt('/large.bin', 131_072, 4096);
        expect(mid.byteLength).toBe(4096);
        expect(Buffer.compare(Buffer.from(mid), big.subarray(131_072, 131_072 + 4096))).toBe(0);

        // 0-byte writeAt validates access without copying the host file into upper SQLite
        const revBefore = overlay.getRev();
        expect(overlay.writeAt('/data.bin', 0, new Uint8Array(0))).toBe(0);
        expect(overlay.getRev()).toBe(revBefore);
        expect(overlay.diffFromLower()).toEqual([]);
        expect(() => overlay.writeAt('/missing.bin', 0, new Uint8Array(0))).toThrowError(/ENOENT/);
        expect(() => overlay.writeAt('/', 0, new Uint8Array(0))).toThrowError(/EISDIR/);

        // After an actual non-empty writeAt, subsequent readAt reads from upper CoW layer
        overlay.writeAt('/data.bin', 4, new TextEncoder().encode('ZZZZ'));
        expect(new TextDecoder().decode(overlay.readAt('/data.bin', 2, 8))).toBe('23ZZZZ89');
      } finally {
        overlay.close();
      }
    } finally {
      fs.rmSync(hostDir, { recursive: true, force: true });
    }
  });
});

describe('MountVfs (Unified Multi-VFS Mount Table)', () => {
  it('routes reads/writes across SqliteVfs root and MemoryVfs submounts and supports cross-mount copy/rename', () => {
    const root = new SqliteVfs();
    const tmp = new MemoryVfs();
    const mount = new MountVfs({
      '/': root,
      '/tmp': tmp,
    });

    try {
      mount.writeFile('/root.txt', 'in-sqlite');
      mount.writeFile('/tmp/scratch.txt', 'in-memory');

      expect(root.readTextFile('/root.txt')).toBe('in-sqlite');
      expect(tmp.readTextFile('/scratch.txt')).toBe('in-memory');
      expect(mount.readdir('/').map((d) => d.name)).toEqual(['root.txt', 'tmp']);

      // Cross-mount copy & rename
      mount.copyFile('/tmp/scratch.txt', '/persisted.txt');
      expect(root.readTextFile('/persisted.txt')).toBe('in-memory');

      mount.rename('/tmp/scratch.txt', '/moved.txt');
      expect(tmp.exists('/scratch.txt')).toBe(false);
      expect(root.readTextFile('/moved.txt')).toBe('in-memory');

      // Active mount point cannot be removed
      expect(() => mount.rm('/tmp', { recursive: true })).toThrowError(/EACCES/);
    } finally {
      mount.close();
    }
  });

  it('excludes /host and /host/mnt/* mounts from composite snapshot diff', () => {
    const root = new SqliteVfs();
    const workspace = new SqliteVfs();
    const hostC = new SqliteVfs();
    const mount = new MountVfs({
      '/': root,
      '/work': workspace,
      '/host/mnt/c': hostC,
    });

    try {
      const snap = mount.snapshot('before');
      mount.writeFile('/sandbox.txt', 's');
      mount.writeFile('/work/app.ts', 'w');
      mount.writeFile('/host/mnt/c/ignored.txt', 'h');

      expect(mount.diff(snap.id).map((d) => d.path)).toEqual(['/sandbox.txt', '/work/app.ts']);
    } finally {
      mount.close();
    }
  });
});

describe('Windows host path mapping & filename validation', () => {
  it('maps Windows drives and host paths into /host namespace', () => {
    expect(toHostGuestPath('C:\\')).toBe('/host/mnt/c');
    expect(toHostGuestPath('C:/')).toBe('/host/mnt/c');
    expect(toHostGuestPath('D:\\Users\\alice\\my repo')).toBe('/host/mnt/d/Users/alice/my repo');
    expect(toHostGuestPath('/')).toBe('/host');
    expect(toHostGuestPath('/Users/alice/repo')).toBe('/host/Users/alice/repo');
  });

  it('rejects illegal Windows filenames on OverlayVfs while allowing internal spaces like "xx yy"', () => {
    const hostDir = createTempDir('nanocell-win-names-');
    try {
      const overlay = new OverlayVfs({ lowerDir: hostDir, validateWindowsFilenames: true });
      try {
        overlay.mkdir('/Program Files/xx yy', { recursive: true });
        overlay.writeFile('/Program Files/xx yy/hello world.txt', 'ok');
        expect(overlay.readTextFile('/Program Files/xx yy/hello world.txt')).toBe('ok');

        for (const bad of [
          '/bad:name.txt',
          '/wild*card.txt',
          '/what?.txt',
          '/trailing ',
          '/trailing.',
          '/CON',
          '/nul.txt',
          '/COM1.log',
        ]) {
          expect(() => overlay.writeFile(bad, 'nope')).toThrowError(/EINVAL/);
        }
      } finally {
        overlay.close();
      }
    } finally {
      fs.rmSync(hostDir, { recursive: true, force: true });
    }
  });
});
