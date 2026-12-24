import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createNanocell, NativeVfsAdapter, type AuditEvent } from '../src/index.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Nanocell mountMemory, discardOverlay, and withPolicy', () => {
  it('mounts an ephemeral memory /tmp isolated from host CoW overlay and enforces quota', async () => {
    const hostDir = makeTempDir('nc-core-tmp-');
    fs.writeFileSync(path.join(hostDir, 'readme.txt'), 'hello\n');

    await using cell = createNanocell({
      hostDir,
      workDir: '/work',
      os: false,
    });

    cell.mountMemory('/tmp', {
      quota: { maxTotalSize: 4096, maxNodes: 32 },
    });

    const res = await cell.exec(
      'f=$(mktemp /tmp/scratch.XXXXXX) && echo "temp-data" > "$f" && cat "$f"',
      { env: { TMPDIR: '/tmp' } }
    );
    expect(res.exitCode).toBe(0);
    expect(res.stdout.trim()).toBe('temp-data');

    // /tmp mutations must never enter the /work CoW diff or host directory
    expect(cell.diffFromHost('/work')).toEqual([]);
    expect(fs.readdirSync(hostDir)).toEqual(['readme.txt']);

    // Quota enforcement on /tmp
    expect(() =>
      cell.fs.privileged.writeFile('/tmp/too-big.bin', new Uint8Array(8192))
    ).toThrow();

    // Unmount /tmp cleanly reclaims it (default /tmp is an ephemeral MemoryVfs mount, never on root SQLite)
    cell.unmount('/tmp');
    expect(cell.fs.privileged.exists('/tmp')).toBe(false);
  });

  it('mounts default /tmp as an ephemeral MemoryVfs tmpfs excluded from SQLite persistence and diffs', async () => {
    const dbDir = makeTempDir('nc-tmpfs-persist-');
    const dbPath = path.join(dbDir, 'sandbox.db');

    {
      await using cell = createNanocell({ sqlite: dbPath, os: false });
      expect(cell.fs.exists('/tmp')).toBe(true);

      const snap = cell.snapshot('before-tmp');
      await cell.exec(
        `echo persist-work > /work/keep.txt && echo scratch-tmp > /tmp/ephemeral.txt`,
        { runtime: 'bash' }
      );
      expect(cell.fs.readTextFile('/tmp/ephemeral.txt')).toBe('scratch-tmp\n');

      // `/tmp` scratch files never pollute `cell.diff()`
      const diffPaths = cell.diff(snap.id).map((d) => d.path);
      expect(diffPaths).toContain('/work/keep.txt');
      expect(diffPaths.some((p) => p.startsWith('/tmp'))).toBe(false);

      // Atomic rollback still cleans up `/tmp` writes on failed atomic execution
      const failedAtomic = await cell.exec(
        `echo should-rollback > /tmp/atomic-fail.txt && exit 1`,
        { runtime: 'bash', atomic: true, rollbackOnNonZeroExit: true }
      );
      expect(failedAtomic.exitCode).toBe(1);
      expect(cell.fs.exists('/tmp/atomic-fail.txt')).toBe(false);

      // Strict default-deny PolicyVfs does NOT auto-expose `/tmp`
      const denied = cell.withPolicy({
        defaultAccess: 'deny',
        rules: [{ prefix: '/work', access: 'rw' }],
      });
      expect(() => denied.fs.readTextFile('/tmp/ephemeral.txt')).toThrow();
    }

    // Reopening persistent SQLite DB preserves `/work/keep.txt` while `/tmp` is fresh and empty
    await using reopened = createNanocell({ sqlite: dbPath, os: false });
    expect(reopened.fs.readTextFile('/work/keep.txt')).toBe('persist-work\n');
    expect(reopened.fs.exists('/tmp')).toBe(true);
    expect(reopened.fs.exists('/tmp/ephemeral.txt')).toBe(false);
    expect(reopened.fs.listDir('/tmp')).toEqual([]);
  });

  it('discardOverlay reverts staged CoW changes without touching host disk', async () => {
    const hostDir = makeTempDir('nc-core-discard-');
    fs.writeFileSync(path.join(hostDir, 'a.txt'), 'original\n');

    await using cell = createNanocell({
      hostDir,
      workDir: '/work',
      os: false,
    });

    cell.fs.writeFile('/work/a.txt', 'modified\n');
    cell.fs.writeFile('/work/new.txt', 'staged\n');
    expect(cell.diffFromHost('/work').length).toBe(2);

    cell.discardOverlay('/work');
    expect(cell.diffFromHost('/work')).toEqual([]);
    expect(cell.fs.readTextFile('/work/a.txt')).toBe('original\n');
    expect(cell.fs.exists('/work/new.txt')).toBe(false);
    expect(fs.readFileSync(path.join(hostDir, 'a.txt'), 'utf8')).toBe('original\n');
  });

  it('withPolicy creates zero-copy scoped views sharing the same live VFS and fires per-view audit', async () => {
    const hostDir = makeTempDir('nc-core-policy-');
    fs.writeFileSync(path.join(hostDir, 'data.txt'), 'v1\n');
    fs.writeFileSync(path.join(hostDir, 'secret.txt'), 'top-secret\n');

    await using cell = createNanocell({
      hostDir,
      workDir: '/work',
      os: false,
    });

    const rwAudit: AuditEvent[] = [];
    const rwView = cell.withPolicy({
      defaultAccess: 'ro',
      rules: [
        { prefix: '/work/secret.txt', access: 'deny' },
        { prefix: '/work', access: 'rw' },
      ],
      onAudit: (ev) => rwAudit.push(ev),
    });

    const roAudit: AuditEvent[] = [];
    const roView = cell.withPolicy({
      defaultAccess: 'ro',
      rules: [{ prefix: '/work/secret.txt', access: 'deny' }],
      onAudit: (ev) => roAudit.push(ev),
    });

    // Write via rwView is immediately visible via roView (zero duplication)
    rwView.fs.writeFile('/work/data.txt', 'v2\n');
    expect(roView.fs.readTextFile('/work/data.txt')).toBe('v2\n');

    // roView blocks both fs writes and Bash writes with audit events
    expect(() => roView.fs.writeFile('/work/data.txt', 'v3\n')).toThrow();
    const bashRo = await roView.exec('echo v3 > /work/data.txt');
    expect(bashRo.exitCode).not.toBe(0);
    expect(roAudit.some((e) => e.kind === 'fs.denied')).toBe(true);

    // Deny rule blocks reading secret.txt from Bash even in rwView
    const bashSecret = await rwView.exec('cat /work/secret.txt');
    expect(bashSecret.exitCode).not.toBe(0);
    expect(rwAudit.some((e) => e.kind === 'fs.denied')).toBe(true);
  });

  it('enforces browse-only list policy in Bash and shares live CoW upper via mountAlias', async () => {
    const hostDir = makeTempDir('nc-core-list-alias-');
    fs.mkdirSync(path.join(hostDir, 'sub'), { recursive: true });
    fs.writeFileSync(path.join(hostDir, 'sub', 'info.txt'), 'secret-content\n');

    await using cell = createNanocell({
      hostDir,
      workDir: '/work',
      os: false,
    });

    // Attach live alias pointing to `/work`
    cell.mountAlias('/alias/work', '/work');
    cell.fs.privileged.writeFile('/work/sub/live.txt', 'from-work\n');
    expect(cell.fs.privileged.readTextFile('/alias/work/sub/live.txt')).toBe('from-work\n');

    // List-only view lets Bash `ls` browse directory names, while `cat` fails with list-only audit
    const listAudit: AuditEvent[] = [];
    const listView = cell.withPolicy({
      defaultAccess: 'list',
      rules: [{ prefix: '/work', access: 'list' }],
      onAudit: (ev) => listAudit.push(ev),
    });

    const lsRes = await listView.exec('ls /work/sub');
    expect(lsRes.exitCode).toBe(0);
    expect(lsRes.stdout).toContain('info.txt');

    const catRes = await listView.exec('cat /work/sub/info.txt');
    expect(catRes.exitCode).not.toBe(0);
    expect(listAudit.some((e) => e.kind === 'fs.denied' && e.reason === 'list-only rule')).toBe(true);
  });

  it('excludes /host/mnt/c from sandbox+workspace diff and enforces Windows filename validation on mounted overlays', async () => {
    const workspaceDir = makeTempDir('nc-core-ws-');
    const hostDriveDir = makeTempDir('nc-core-drive-');
    fs.writeFileSync(path.join(workspaceDir, 'app.ts'), 'export const v = 1;\n');
    fs.writeFileSync(path.join(hostDriveDir, 'system.ini'), 'host-data\n');

    await using cell = createNanocell({ os: false })
      .mount(hostDriveDir, '/host/mnt/c', { mode: 'cow' })
      .mount({
        hostDir: workspaceDir,
        guestPath: '/work',
        mode: 'cow',
        validateWindowsFilenames: true,
      });

    // Alias `/host/mnt/c/repo` to live `/work` overlay (zero duplication)
    cell.mountAlias('/host/mnt/c/repo', '/work');

    const snap = cell.snapshot('baseline');
    cell.fs.writeFile('/sandbox-note.txt', 'root-state\n');
    cell.fs.writeFile('/work/xx yy.txt', 'spaces ok\n');
    cell.fs.writeFile('/host/mnt/c/host-edit.txt', 'should not appear in sandbox+workspace diff\n');

    // Snapshot diff covers sandbox + workspace ONLY (never /host/mnt/c or /host/mnt/c/repo alias)
    const snapDiffPaths = cell.diff(snap.id).map((d) => d.path);
    expect(snapDiffPaths).toEqual(['/sandbox-note.txt', '/work/xx yy.txt']);

    // Default diffFromHost() targets primary workspace mount (/work), NOT /host/mnt/c
    expect(cell.diffFromHost().map((d) => d.path)).toEqual(['/xx yy.txt']);

    // Windows filename validation allows internal spaces and blocks illegal NTFS names in both FS API and Bash
    expect(cell.fs.readTextFile('/work/xx yy.txt')).toBe('spaces ok\n');
    expect(() => cell.fs.writeFile('/work/bad:name.txt', 'nope')).toThrow();
    expect(() => cell.fs.writeFile('/work/CON.txt', 'nope')).toThrow();

    const bashBad = await cell.exec('echo nope > "/work/bad?.txt"');
    expect(bashBad.exitCode).not.toBe(0);

    const bashSpace = await cell.exec('echo ok > "/work/dir with space.txt" && cat "/work/dir with space.txt"');
    expect(bashSpace.exitCode).toBe(0);
    expect(bashSpace.stdout.trim()).toBe('ok');
  });

  it('closes policy views without disturbing the underlying NativeVfsAdapter and releases root storage on close', async () => {
    const base = NativeVfsAdapter.sqlite();
    base.mkdir('/work', { recursive: true });
    base.writeFile('/work/data.txt', 'persisted');

    const policyView = base.withPolicy({
      defaultAccess: 'deny',
      rules: [{ prefix: '/work', access: 'ro' }],
    });
    expect(policyView.readTextFile('/work/data.txt')).toBe('persisted');

    // Closing a policy view must only release the view wrapper, keeping the base VFS intact
    policyView.close();
    policyView.close(); // idempotent
    expect(base.readTextFile('/work/data.txt')).toBe('persisted');

    // Closing the owning root VFS drops underlying storage and is idempotent
    base.close();
    base.close();
    expect(base.exists('/work/data.txt')).toBe(false);

    // Full Nanocell with policy + shared builtin stdlib tears down cleanly on repeated close()
    const cell = createNanocell({
      os: false,
      policy: { defaultAccess: 'deny', rules: [{ prefix: '/work', access: 'rw' }] },
    });
    const pyRes = await cell.execPy('import json; json.dumps({"ok": True})');
    expect(pyRes.exitCode).toBe(0);
    await cell.close();
    await cell.close();
  });
});
