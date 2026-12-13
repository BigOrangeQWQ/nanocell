import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import { createNanocell, type MountRequest } from '../src/index.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('Opt-in excludeSecrets across L1 and L2', () => {
  it('allows secret files by default and blocks them (including symlinks) when excludeSecrets: true', async () => {
    const dir = makeTempDir('nanocell-secrets-');
    try {
      fs.writeFileSync(path.join(dir, '.env'), 'API_KEY=super-secret\n');
      fs.writeFileSync(path.join(dir, '.env.local'), 'TOKEN=local-secret\n');
      fs.writeFileSync(path.join(dir, '.env.example'), 'API_KEY=changeme\n');
      fs.mkdirSync(path.join(dir, 'sub'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'sub', 'cert.pem'), 'PRIVATE-PEM\n');
      fs.mkdirSync(path.join(dir, '.ssh'), { recursive: true });
      fs.writeFileSync(path.join(dir, '.ssh', 'id_rsa'), 'PRIVATE-SSH\n');
      fs.writeFileSync(path.join(dir, 'app.txt'), 'public-data\n');

      // 1. Default (opt-in disabled): secrets remain readable
      const openCell = createNanocell({ hostDir: dir, l3: false });
      try {
        const l2 = await openCell.execBash('cat /work/.env && cat /work/sub/cert.pem');
        expect(l2.exitCode).toBe(0);
        expect(l2.stdout).toContain('API_KEY=super-secret');
        expect(l2.stdout).toContain('PRIVATE-PEM');

        const l1 = await openCell.execJs('return fs.readFile("/work/.env");');
        expect(l1.exitCode).toBe(0);
        expect(l1.value).toContain('API_KEY=super-secret');
      } finally {
        await openCell.close();
      }

      // 2. Opt-in enabled: secrets denied in both L2 and L1, symlinks cannot bypass, .env.example stays readable
      const strictCell = createNanocell({ hostDir: dir, excludeSecrets: true, l3: false });
      try {
        const l2Blocked = await strictCell.execBash(`
          cat /work/.env 2>/dev/null; echo "ENV=$?"
          cat /work/.env.local 2>/dev/null; echo "LOCAL=$?"
          cat /work/sub/cert.pem 2>/dev/null; echo "PEM=$?"
          cat /work/.ssh/id_rsa 2>/dev/null; echo "SSH=$?"
          ln -s /work/.env /work/sneaky-link
          cat /work/sneaky-link 2>/dev/null; echo "LINK=$?"
          cat /work/.env.example
          cat /work/app.txt
          ls -a /work
        `);
        expect(l2Blocked.exitCode).toBe(0);
        expect(l2Blocked.stdout).toContain('ENV=1');
        expect(l2Blocked.stdout).toContain('LOCAL=1');
        expect(l2Blocked.stdout).toContain('PEM=1');
        expect(l2Blocked.stdout).toContain('SSH=1');
        expect(l2Blocked.stdout).toContain('LINK=1');
        expect(l2Blocked.stdout).toContain('API_KEY=changeme');
        expect(l2Blocked.stdout).toContain('public-data');
        // Hidden from directory listing
        expect(l2Blocked.stdout).not.toMatch(/^\.env$/m);
        expect(l2Blocked.stdout).not.toMatch(/^\.ssh$/m);

        const l1Blocked = await strictCell.execJs(`
          let envDenied = false;
          try { fs.readFile("/work/.env"); } catch { envDenied = true; }
          let linkDenied = false;
          try { fs.readFile("/work/sneaky-link"); } catch { linkDenied = true; }
          return {
            envDenied,
            linkDenied,
            example: fs.readFile("/work/.env.example").trim(),
          };
        `);
        expect(l1Blocked.exitCode).toBe(0);
        expect(l1Blocked.value).toEqual({
          envDenied: true,
          linkDenied: true,
          example: 'API_KEY=changeme',
        });
        expect(strictCell.audit.byKind('fs.denied').length).toBeGreaterThan(0);
      } finally {
        await strictCell.close();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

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
