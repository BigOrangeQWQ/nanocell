import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import { createNanocell, type MountRequest } from '../src/index.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('Dynamic host mounts & in-sandbox mount requests', () => {
  it('supports runtime mount/unmount/listMounts and per-mount CoW diff & commit', async () => {
    const dirRo = makeTempDir('nanocell-ro-');
    const dirCow = makeTempDir('nanocell-cow-');
    try {
      fs.writeFileSync(path.join(dirRo, 'ref.txt'), 'readonly-ref\n');
      fs.writeFileSync(path.join(dirCow, 'item.txt'), 'v1\n');

      const cell = createNanocell({ l3: false });
      try {
        expect(cell.listMounts()).toEqual([]);

        // Dynamically mount a read-only host dir and a CoW host dir while running
        cell.mount({ hostDir: dirRo, guestPath: '/mnt/ref', mode: 'ro' });
        cell.mount({ hostDir: dirCow, guestPath: '/mnt/edit', mode: 'cow' });

        expect(cell.listMounts()).toEqual([
          { guestPath: '/mnt/edit', hostDir: dirCow, mode: 'cow' },
          { guestPath: '/mnt/ref', hostDir: dirRo, mode: 'ro' },
        ]);

        // L2 sees both mounts immediately; RO blocks writes; CoW isolates edits
        const res = await cell.execBash(`
          cat /mnt/ref/ref.txt
          echo nope > /mnt/ref/ref.txt 2>/dev/null; echo "RO_WRITE=$?"
          cat /mnt/edit/item.txt
          echo v2 > /mnt/edit/item.txt
          echo fresh > /mnt/edit/new.txt
        `);
        expect(res.exitCode).toBe(0);
        expect(res.stdout).toContain('readonly-ref');
        expect(res.stdout).toContain('RO_WRITE=1');
        expect(res.stdout).toContain('v1');

        // Host dirs untouched before commit
        expect(fs.readFileSync(path.join(dirRo, 'ref.txt'), 'utf8')).toBe('readonly-ref\n');
        expect(fs.readFileSync(path.join(dirCow, 'item.txt'), 'utf8')).toBe('v1\n');
        expect(fs.existsSync(path.join(dirCow, 'new.txt'))).toBe(false);

        const diffs = cell.diffFromHost('/mnt/edit');
        expect(diffs.map((d) => `${d.kind}:${d.path}`).sort()).toEqual([
          'added:/new.txt',
          'modified:/item.txt',
        ]);

        // Commit only /mnt/edit back to host
        const commitRes = cell.commitToHost({ guestPath: '/mnt/edit' });
        expect(commitRes).toEqual({ added: 1, modified: 1, deleted: 0 });
        expect(fs.readFileSync(path.join(dirCow, 'item.txt'), 'utf8')).toBe('v2\n');
        expect(fs.readFileSync(path.join(dirCow, 'new.txt'), 'utf8')).toBe('fresh\n');

        // Unmount /mnt/ref dynamically
        cell.unmount('/mnt/ref');
        expect(cell.listMounts()).toEqual([
          { guestPath: '/mnt/edit', hostDir: dirCow, mode: 'cow' },
        ]);
        const afterUnmount = await cell.execBash('cat /mnt/ref/ref.txt 2>/dev/null; echo "RC=$?"');
        expect(afterUnmount.stdout).toContain('RC=1');
        expect(cell.audit.byKind('mount.unmounted').map((e) => e.guestPath)).toContain('/mnt/ref');
      } finally {
        await cell.close();
      }
    } finally {
      fs.rmSync(dirRo, { recursive: true, force: true });
      fs.rmSync(dirCow, { recursive: true, force: true });
    }
  });

  it('handles in-sandbox nanocell-mount & host.requestMount with fail-closed default and host approval callback', async () => {
    const dirA = makeTempDir('nanocell-req-a-');
    const dirB = makeTempDir('nanocell-req-b-');
    try {
      fs.writeFileSync(path.join(dirA, 'a.txt'), 'from-a\n');
      fs.writeFileSync(path.join(dirB, 'b.txt'), 'from-b\n');

      // 1. No onMountRequest handler -> fail closed
      const closedCell = createNanocell({ l3: false });
      try {
        const denyBash = await closedCell.execBash(`nanocell-mount "${dirA}" /mnt/a --ro`);
        expect(denyBash.exitCode).toBe(1);
        expect(denyBash.stderr).toContain('mount denied');
        expect(closedCell.audit.byKind('mount.denied').length).toBe(1);
      } finally {
        await closedCell.close();
      }

      // 2. With onMountRequest handler -> approves dirA as ro, denies dirB
      const seenRequests: MountRequest[] = [];
      const approvedCell = createNanocell({
        l3: false,
        onMountRequest: (req) => {
          seenRequests.push(req);
          if (req.hostDir === dirA) {
            return { decision: 'ro' };
          }
          return { decision: 'deny', reason: 'not allowlisted' };
        },
      });
      try {
        // Request from L2 Bash and immediately read + verify write denied
        const l2Res = await approvedCell.execBash(`
          nanocell-mount "${dirA}" /mnt/a --cow --reason "inspect docs"
          cat /mnt/a/a.txt
          echo x > /mnt/a/a.txt 2>/dev/null; echo "WR=$?"
          nanocell-mount list
        `);
        expect(l2Res.exitCode).toBe(0);
        expect(l2Res.stdout).toContain('mounted');
        expect(l2Res.stdout).toContain('from-a');
        expect(l2Res.stdout).toContain('WR=1');
        expect(l2Res.stdout).toContain('/mnt/a\tro\t');
        expect(seenRequests[0]?.reason).toBe('inspect docs');

        // Request denied dirB via L1 tools.call('host.requestMount')
        const l1Deny = await approvedCell.execJs(`
          const res = await tools.call("host.requestMount", [JSON.stringify({
            hostDir: ${JSON.stringify(dirB)},
            guestPath: "/mnt/b",
            mode: "ro"
          })]);
          return { exitCode: res.exitCode, payload: JSON.parse(res.stdout) };
        `);
        expect(l1Deny.exitCode).toBe(0);
        expect(l1Deny.value).toMatchObject({
          exitCode: 1,
          payload: { granted: false, mode: 'deny', reason: 'not allowlisted' },
        });
      } finally {
        await approvedCell.close();
      }
    } finally {
      fs.rmSync(dirA, { recursive: true, force: true });
      fs.rmSync(dirB, { recursive: true, force: true });
    }
  });
});
