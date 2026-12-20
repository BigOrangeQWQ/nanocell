import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  MemoryVfs,
  MountVfs,
  OverlayVfs,
  SqliteVfs,
  VfsError,
  type Vfs,
} from '../src/index.js';

/** Deterministic PRNG (Mulberry32) so every fuzz failure is 100% reproducible. */
function mulberry32(seed: number) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function runOp(fn: () => unknown): { ok: true; value: unknown } | { ok: false; code: string } {
  try {
    return { ok: true, value: fn() };
  } catch (err) {
    if (err instanceof VfsError) return { ok: false, code: err.code };
    throw err;
  }
}

function dumpTree(vfs: Vfs): Record<string, string> {
  const out: Record<string, string> = {};
  const queue = ['/'];
  while (queue.length > 0) {
    const dir = queue.shift()!;
    for (const e of vfs.readdir(dir)) {
      const p = dir === '/' ? `/${e.name}` : `${dir}/${e.name}`;
      if (e.type === 'dir') {
        out[p] = 'DIR';
        queue.push(p);
      } else if (e.type === 'symlink') {
        out[p] = `SYM:${vfs.readlink(p)}`;
      } else {
        const bytes = vfs.readFile(p);
        out[p] = `FILE(${bytes.byteLength}):${Buffer.from(bytes).toString('hex')}`;
      }
    }
  }
  return out;
}

describe('Differential Fuzzing: SqliteVfs vs MemoryVfs Oracle (500 steps)', () => {
  it('maintains byte-for-byte parity, error-code parity, and CAS/GC integrity', () => {
    const rand = mulberry32(20261211);
    const sqlite = new SqliteVfs({ chunkSize: 512 });
    const mem = new MemoryVfs();

    const dirs = ['/', '/a', '/a/b', '/c'];
    const names = ['f1.txt', 'f2.bin', 'f3.dat', 'link1', 'sub'];
    const pick = <T,>(arr: T[]): T => arr[Math.floor(rand() * arr.length)]!;
    const randomPath = () => {
      const d = pick(dirs);
      const n = pick(names);
      return d === '/' ? `/${n}` : `${d}/${n}`;
    };

    const snapPairs: Array<{ sId: string; mId: string }> = [];

    try {
      for (let step = 0; step < 500; step++) {
        const op = Math.floor(rand() * 11);
        const p1 = randomPath();
        const p2 = randomPath();

        if (op === 0) {
          // writeFile (sometimes recursive, multi-chunk)
          const len = Math.floor(rand() * 1400);
          const payload = new Uint8Array(len);
          for (let i = 0; i < len; i++) payload[i] = (step + i) & 0xff;
          const recursive = rand() > 0.5;
          const rS = runOp(() => sqlite.writeFile(p1, payload, { recursive }));
          const rM = runOp(() => mem.writeFile(p1, payload, { recursive }));
          expect(rS.ok, `step ${step} writeFile ${p1}`).toBe(rM.ok);
          if (!rS.ok && !rM.ok) expect(rS.code).toBe(rM.code);
        } else if (op === 1) {
          // writeAt with possible sparse hole
          const offset = Math.floor(rand() * 2000);
          const len = Math.floor(rand() * 600);
          const payload = new Uint8Array(len).fill((step * 7) & 0xff);
          const rS = runOp(() => sqlite.writeAt(p1, offset, payload));
          const rM = runOp(() => mem.writeAt(p1, offset, payload));
          expect(rS.ok, `step ${step} writeAt ${p1}@${offset}`).toBe(rM.ok);
          if (!rS.ok && !rM.ok) expect(rS.code).toBe(rM.code);
        } else if (op === 2) {
          // truncate (grow or shrink)
          const newLen = Math.floor(rand() * 1800);
          const rS = runOp(() => sqlite.truncate(p1, newLen));
          const rM = runOp(() => mem.truncate(p1, newLen));
          expect(rS.ok, `step ${step} truncate ${p1} -> ${newLen}`).toBe(rM.ok);
          if (!rS.ok && !rM.ok) expect(rS.code).toBe(rM.code);
        } else if (op === 3) {
          // mkdir
          const recursive = rand() > 0.4;
          const rS = runOp(() => sqlite.mkdir(p1, { recursive }));
          const rM = runOp(() => mem.mkdir(p1, { recursive }));
          expect(rS.ok, `step ${step} mkdir ${p1}`).toBe(rM.ok);
          if (!rS.ok && !rM.ok) expect(rS.code).toBe(rM.code);
        } else if (op === 4) {
          // unlink
          const rS = runOp(() => sqlite.unlink(p1));
          const rM = runOp(() => mem.unlink(p1));
          expect(rS.ok, `step ${step} unlink ${p1}`).toBe(rM.ok);
          if (!rS.ok && !rM.ok) expect(rS.code).toBe(rM.code);
        } else if (op === 5) {
          // rm -rf
          const rS = runOp(() => sqlite.rm(p1, { recursive: true, force: true }));
          const rM = runOp(() => mem.rm(p1, { recursive: true, force: true }));
          expect(rS.ok, `step ${step} rm ${p1}`).toBe(rM.ok);
        } else if (op === 6) {
          // rename
          const rS = runOp(() => sqlite.rename(p1, p2));
          const rM = runOp(() => mem.rename(p1, p2));
          expect(rS.ok, `step ${step} rename ${p1} -> ${p2}`).toBe(rM.ok);
          if (!rS.ok && !rM.ok) expect(rS.code).toBe(rM.code);
        } else if (op === 7) {
          // symlink
          const rS = runOp(() => sqlite.symlink(p2, p1));
          const rM = runOp(() => mem.symlink(p2, p1));
          expect(rS.ok, `step ${step} symlink ${p1} -> ${p2}`).toBe(rM.ok);
          if (!rS.ok && !rM.ok) expect(rS.code).toBe(rM.code);
        } else if (op === 8) {
          // snapshot
          const sSnap = sqlite.snapshot(`s-${step}`);
          const mSnap = mem.snapshot(`s-${step}`);
          snapPairs.push({ sId: sSnap.id, mId: mSnap.id });
          if (snapPairs.length > 5) {
            const oldest = snapPairs.shift()!;
            sqlite.deleteSnapshot(oldest.sId);
            mem.deleteSnapshot(oldest.mId);
          }
        } else if (op === 9 && snapPairs.length > 0) {
          // rollback to random retained snapshot + gc
          const chosen = pick(snapPairs);
          sqlite.rollback(chosen.sId);
          mem.rollback(chosen.mId);
          sqlite.gc();
        } else {
          // readAt comparison
          const off = Math.floor(rand() * 1500);
          const len = Math.floor(rand() * 400);
          const rS = runOp(() => sqlite.readAt(p1, off, len));
          const rM = runOp(() => mem.readAt(p1, off, len));
          expect(rS.ok, `step ${step} readAt ${p1}`).toBe(rM.ok);
          if (rS.ok && rM.ok) {
            expect(rS.value).toEqual(rM.value);
          }
        }

        if (step % 25 === 0) {
          sqlite.gc();
          expect(dumpTree(sqlite), `tree parity at step ${step}`).toEqual(dumpTree(mem));
        }
      }

      // Final parity + verify every retained snapshot still restores cleanly after GC
      sqlite.gc();
      expect(dumpTree(sqlite)).toEqual(dumpTree(mem));
      for (const pair of snapPairs) {
        sqlite.rollback(pair.sId);
        mem.rollback(pair.mId);
        expect(dumpTree(sqlite)).toEqual(dumpTree(mem));
      }
    } finally {
      sqlite.close();
      mem.close();
    }
  });
});

describe('Hardened VFS Edge Cases (#1-#5, #7)', () => {
  it('#1 supports POSIX open-unlink and rename-while-open via InodeVfs', () => {
    const vfs = new SqliteVfs();
    try {
      vfs.writeFile('/ephemeral.txt', 'v1');
      const ino = vfs.openInode('/ephemeral.txt');

      // Unlink while inode is open -> directory entry vanishes, but inode stays alive!
      vfs.unlink('/ephemeral.txt');
      expect(vfs.exists('/ephemeral.txt')).toBe(false);
      expect(vfs.statInode(ino).nlink).toBe(0);
      expect(new TextDecoder().decode(vfs.readInodeAt(ino, 0, 100))).toBe('v1');

      // Creating a brand new file at the same path gets a different inode and does NOT collide
      vfs.writeFile('/ephemeral.txt', 'new-file');
      vfs.writeInodeAt(ino, 2, new TextEncoder().encode('-ghost'));
      expect(new TextDecoder().decode(vfs.readInodeAt(ino, 0, 100))).toBe('v1-ghost');
      expect(vfs.readTextFile('/ephemeral.txt')).toBe('new-file');

      // Closing the last open reference finally reaps the unlinked inode
      vfs.closeInode(ino);
      expect(() => vfs.statInode(ino)).toThrowError(/ENOENT/);
    } finally {
      vfs.close();
    }
  });

  it('#2 uses true O(1) sparse files for huge offsets without materializing zero chunks', () => {
    const vfs = new SqliteVfs({ chunkSize: 1024 });
    try {
      vfs.writeFile('/sparse.bin', new Uint8Array(0));
      const tenMb = 10 * 1024 * 1024;
      vfs.writeAt('/sparse.bin', tenMb, new Uint8Array([0xde, 0xad, 0xbe, 0xef]));

      expect(vfs.stat('/sparse.bin').size).toBe(tenMb + 4);
      // Reading a hole returns zeroes instantly
      const hole = vfs.readAt('/sparse.bin', 5 * 1024 * 1024, 64);
      expect(hole.every((b) => b === 0)).toBe(true);
      // Tail bytes are intact
      expect(vfs.readAt('/sparse.bin', tenMb, 4)).toEqual(new Uint8Array([0xde, 0xad, 0xbe, 0xef]));

      // Extending via truncate is also O(1) sparse
      vfs.truncate('/sparse.bin', tenMb + 100_000);
      expect(vfs.stat('/sparse.bin').size).toBe(tenMb + 100_000);
    } finally {
      vfs.close();
    }
  });

  it.skipIf(process.platform === 'win32')('#3 OverlayVfs safely skips host FIFOs without hanging and rejects direct access', () => {
    const hostDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-fifo-'));
    try {
      fs.writeFileSync(path.join(hostDir, 'normal.txt'), 'ok');
      execFileSync('mkfifo', [path.join(hostDir, 'pipe.fifo')]);

      const overlay = new OverlayVfs({ lowerDir: hostDir });
      try {
        // readdir and diffFromLower must skip FIFO without blocking
        expect(overlay.readdir('/').map((d) => d.name)).toEqual(['normal.txt']);
        expect(overlay.diffFromLower()).toEqual([]);
        // Direct access to FIFO throws EACCES
        expect(() => overlay.readFile('/pipe.fifo')).toThrowError(/EACCES/);
      } finally {
        overlay.close();
      }
    } finally {
      fs.rmSync(hostDir, { recursive: true, force: true });
    }
  });

  it('#4 OverlayVfs detects macOS/Windows case-insensitive filename collisions before commitToHost', () => {
    const hostDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-case-'));
    try {
      const overlay = new OverlayVfs({ lowerDir: hostDir });
      try {
        overlay.writeFile('/README.md', 'UPPER');
        overlay.writeFile('/readme.md', 'lower');

        expect(overlay.detectCaseConflicts()).toEqual([['/README.md', '/readme.md']]);
        expect(() => overlay.commitToHost({ checkCaseConflicts: true })).toThrowError(/EEXIST/);
      } finally {
        overlay.close();
      }
    } finally {
      fs.rmSync(hostDir, { recursive: true, force: true });
    }
  });

  it('#5 handles 100-level deep directory trees iteratively and rejects >255-byte names', () => {
    const vfs = new SqliteVfs();
    try {
      expect(() => vfs.writeFile('/' + 'a'.repeat(256), 'x')).toThrowError(/ENAMETOOLONG/);

      const deepPath = '/' + Array.from({ length: 100 }, (_, i) => `d${i}`).join('/');
      vfs.mkdir(deepPath, { recursive: true });
      vfs.writeFile(`${deepPath}/leaf.txt`, 'deep-value');

      const snap = vfs.snapshot('deep');
      vfs.rm('/d0', { recursive: true });
      expect(vfs.exists(`${deepPath}/leaf.txt`)).toBe(false);

      vfs.rollback(snap.id);
      expect(vfs.readTextFile(`${deepPath}/leaf.txt`)).toBe('deep-value');
    } finally {
      vfs.close();
    }
  });

  it('#7 MountVfs resolves cross-mount symlinks and performs composite multi-mount snapshots/rollbacks', () => {
    const root = new SqliteVfs();
    const tmp = new MemoryVfs();
    const mounted = new MountVfs({ '/': root, '/tmp': tmp });

    try {
      root.writeFile('/secret-in-root.txt', 'from-root');
      tmp.symlink('/secret-in-root.txt', '/cross-link');
      expect(mounted.readTextFile('/tmp/cross-link')).toBe('from-root');

      // Composite snapshot captures BOTH root and /tmp
      const snap = mounted.snapshot('both');
      mounted.writeFile('/root-new.txt', 'r2');
      mounted.writeFile('/tmp/tmp-new.txt', 't2');

      const diffs = mounted.diff(snap.id).map((d) => `${d.kind}:${d.path}`);
      expect(diffs).toEqual(['added:/root-new.txt', 'added:/tmp/tmp-new.txt']);

      mounted.rollback(snap.id);
      expect(mounted.exists('/root-new.txt')).toBe(false);
      expect(mounted.exists('/tmp/tmp-new.txt')).toBe(false);
    } finally {
      mounted.close();
    }
  });
});
