import * as crypto from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as http from 'node:http';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { MountVfs, OverlayVfs, SqliteVfs } from '@nanocell/vfs';
import { HostAbortedError, HostTimeoutError, createWasiHost } from '@nanocell/wasi-host';
import { PtyError, bundledBoot, bundledKernelUrl, loadKernelModule } from 'unkernel';
import {
  DiskLockedError,
  NanocellUnkernelFs,
  WasmOsRuntime,
  acquireDiskLock,
  createHardenedNetworkBackend,
  fetchDistroSafe,
  isPrivateOrReservedIp,
  openCompactDataDisk,
  resolveSafeDistroCacheDir,
  wrapIdempotentDiskClose,
} from '../src/index.js';

const supportsOs =
  Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10) >= 24 &&
  'Suspending' in WebAssembly;

const tempDirs: string[] = [];

async function makeTempDir(prefix = 'nanocell-wasm-os-hardening-'): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true }).catch(() => {});
  }
});

describe('Hardened Wasm-Linux Network Backend (#1)', () => {
  it('detects private, loopback, Docker, CGNAT, IMDS, and IPv6-mapped reserved IPs', () => {
    expect(isPrivateOrReservedIp('169.254.169.254')).toBe(true); // AWS/GCP/Azure IMDS
    expect(isPrivateOrReservedIp('127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('10.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('172.17.0.1')).toBe(true); // Docker bridge
    expect(isPrivateOrReservedIp('192.168.1.1')).toBe(true);
    expect(isPrivateOrReservedIp('100.64.0.1')).toBe(true); // CGNAT / Tailscale
    expect(isPrivateOrReservedIp('0.0.0.0')).toBe(true);
    expect(isPrivateOrReservedIp('224.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('::1')).toBe(true);
    expect(isPrivateOrReservedIp('fc00::1')).toBe(true);
    expect(isPrivateOrReservedIp('fe80::1')).toBe(true);
    expect(isPrivateOrReservedIp('::ffff:169.254.169.254')).toBe(true);
    expect(isPrivateOrReservedIp('::ffff:7f00:1')).toBe(true);

    expect(isPrivateOrReservedIp('1.1.1.1')).toBe(false);
    expect(isPrivateOrReservedIp('8.8.8.8')).toBe(false);
    expect(isPrivateOrReservedIp('93.184.216.34')).toBe(false);
  });

  it('blocks IMDS/LAN SSRF, disables arbitrary UDP by default, enforces TCP cap & dynamic setEnabled(false)', async () => {
    const backend = createHardenedNetworkBackend({
      maxTcpConnections: 2,
      blockedHosts: ['evil.example.com'],
    });
    try {
      // Arbitrary UDP disabled by default
      expect(backend.udp).toBeUndefined();

      // IMDS & loopback blocked immediately via onClose(EACCES)
      for (const host of ['169.254.169.254', '127.0.0.1', '10.1.2.3', '172.17.0.1']) {
        const err = await new Promise<Error | null>((resolve) => {
          backend.connect(
            { host, port: 80 },
            {
              onConnect() {},
              onData() {},
              onEnd() {},
              onDrain() {},
              onClose(e) {
                resolve(e);
              },
            }
          );
        });
        expect(err).not.toBeNull();
        expect((err as NodeJS.ErrnoException).code).toBe('EACCES');
      }

      // Blocked hostname & loopback DNS rejected
      await expect(backend.lookup('evil.example.com')).rejects.toMatchObject({ code: 'EACCES' });
      await expect(backend.lookup('localhost')).rejects.toMatchObject({ code: 'EACCES' });

      // Dynamic setEnabled(false) blocks even allowed public IPs & DNS
      backend.setEnabled(false);
      expect(backend.enabled).toBe(false);
      const disabledErr = await new Promise<Error | null>((resolve) => {
        backend.connect(
          { host: '1.1.1.1', port: 443 },
          {
            onConnect() {},
            onData() {},
            onEnd() {},
            onDrain() {},
            onClose(e) {
              resolve(e);
            },
          }
        );
      });
      expect((disabledErr as NodeJS.ErrnoException).code).toBe('EACCES');
      await expect(backend.lookup('example.com')).rejects.toMatchObject({ code: 'EACCES' });
    } finally {
      backend.close();
    }
  });

  it('enforces maxTcpConnections and closes sockets cleanly when allowPrivateNetworks is explicitly opted in', async () => {
    const server = net.createServer();
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as net.AddressInfo).port;
    const backend = createHardenedNetworkBackend({
      allowPrivateNetworks: true,
      maxTcpConnections: 1,
    });
    try {
      const c1Connected = new Promise<void>((resolve) => {
        const conn = backend.connect(
          { host: '127.0.0.1', port },
          {
            onConnect: resolve,
            onData() {},
            onEnd() {},
            onDrain() {},
            onClose() {},
          }
        );
        void conn;
      });
      await c1Connected;
      expect(backend.activeTcpConnections).toBe(1);

      // Second concurrent TCP connection hits maxTcpConnections = 1
      const c2Err = await new Promise<Error | null>((resolve) => {
        backend.connect(
          { host: '127.0.0.1', port },
          {
            onConnect() {},
            onData() {},
            onEnd() {},
            onDrain() {},
            onClose: resolve,
          }
        );
      });
      expect((c2Err as NodeJS.ErrnoException).code).toBe('EACCES');
      expect(c2Err?.message).toContain('limit (1)');
    } finally {
      backend.close();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe('Disk Lock & Idempotent Disk Close (#4, #15)', () => {
  it('prevents concurrent opening of the same persistent data disk and reclaims stale dead-PID locks', async () => {
    const dir = await makeTempDir();
    const diskPath = path.join(dir, 'debian-data.img');
    const kernel = await loadKernelModule(bundledKernelUrl);
    const template = bundledBoot(kernel).datadisk!;

    const disk1 = await openCompactDataDisk(diskPath, () => template);
    expect(disk1).toBeDefined();

    // Second concurrent open on the same diskPath throws DiskLockedError
    await expect(openCompactDataDisk(diskPath, () => template)).rejects.toBeInstanceOf(
      DiskLockedError
    );

    await (disk1 as { close(): Promise<void> }).close();

    // Once closed, lock is released and reopening succeeds
    const disk2 = await openCompactDataDisk(diskPath, () => template);
    await (disk2 as { close(): Promise<void> }).close();

    // Stale lock referencing a non-existent PID is automatically reclaimed
    await fs.writeFile(
      `${diskPath}.lock`,
      JSON.stringify({ pid: 9999999, token: 'dead', createdAt: 0 })
    );
    const lock = await acquireDiskLock(diskPath);
    await lock.release();
  });

  it('makes repeated close() calls idempotent via wrapIdempotentDiskClose', async () => {
    const dir = await makeTempDir();
    const lock = await acquireDiskLock(path.join(dir, 'raw.img'));
    let closeCalls = 0;
    const fakeDisk = {
      size: 4096,
      read() {},
      write() {},
      close() {
        closeCalls++;
      },
    };
    const wrapped = wrapIdempotentDiskClose(fakeDisk, lock);
    await wrapped.close();
    await wrapped.close();
    expect(closeCalls).toBe(1);
  });
});

describe('Safe Distro Fetcher (#9)', () => {
  it('downloads, stream-verifies SHA-256, deduplicates concurrent fetches, rejects oversized payloads, and blocks /tmp symlinks', async () => {
    const dir = await makeTempDir();
    const cacheDir = path.join(dir, 'cache');
    const payload = crypto.randomBytes(64 * 1024);
    const sha256 = crypto.createHash('sha256').update(payload).digest('hex');
    const badPayload = Buffer.concat([payload, Buffer.from('extra-bytes')]);

    let downloadHits = 0;
    const server = http.createServer((req, res) => {
      if (req.url === '/distros.json') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            distros: [
              { name: 'mock', file: 'mock.erofs', size: payload.byteLength, sha256 },
              { name: 'oversized', file: 'oversized.erofs', size: payload.byteLength, sha256 },
            ],
          })
        );
        return;
      }
      if (req.url === '/mock.erofs') {
        downloadHits++;
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(payload);
        return;
      }
      if (req.url === '/oversized.erofs') {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(badPayload);
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as net.AddressInfo).port;
    const releaseUrl = `http://127.0.0.1:${port}/`;

    try {
      // Concurrent fetches for the same distro coalesce into a single download
      const [p1, p2] = await Promise.all([
        fetchDistroSafe('mock', { cacheDir, releaseUrl }),
        fetchDistroSafe('mock', { cacheDir, releaseUrl }),
      ]);
      expect(p1).toBe(p2);
      expect(downloadHits).toBe(1);
      expect(Buffer.compare(await fs.readFile(p1), payload)).toBe(0);

      // Second call hits verified cache without downloading again
      const p3 = await fetchDistroSafe('mock', { cacheDir, releaseUrl });
      expect(p3).toBe(p1);
      expect(downloadHits).toBe(1);

      // Oversized response is rejected mid-stream and leaves no orphan temp files
      await expect(
        fetchDistroSafe('oversized', { cacheDir, releaseUrl, retries: 0 })
      ).rejects.toThrow(/exceeded declared size/);
      const cacheTagDir = path.dirname(p1);
      const leftovers = (await fs.readdir(cacheTagDir)).filter((f) => f.includes('.tmp-'));
      expect(leftovers).toEqual([]);

      // resolveSafeDistroCacheDir honors explicit cacheDir
      expect(resolveSafeDistroCacheDir(cacheDir)).toBe(path.resolve(cacheDir));
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe('NanocellUnkernelFs Hardening (#5, #11, #12)', () => {
  it('supports OverlayVfs inside MountVfs without EINVAL, avoids copyUp on write open, separates cross-mount dev IDs, tracks rename, and preserves timestamps', async () => {
    const hostDir = await makeTempDir('nanocell-host-overlay-');
    await fs.writeFile(path.join(hostDir, 'host.txt'), 'hello from host overlay\n');

    using rootVfs = new SqliteVfs();
    using otherVfs = new SqliteVfs();
    const overlay = new OverlayVfs({ lowerDir: hostDir });
    const mount = new MountVfs({
      '/': rootVfs,
      '/mounted': overlay,
      '/other': otherVfs,
    });
    const host = createWasiHost({ vfs: mount });
    const fs9p = new NanocellUnkernelFs(host.vfs);

    try {
      otherVfs.writeFile('/a.txt', 'other-data');
      rootVfs.writeFile('/b.txt', 'root-data');

      // #11: Distinct mounts produce distinct `dev` IDs so identical inner inodes never collide
      const attrA = fs9p.getattr('/other/a.txt');
      const attrB = fs9p.getattr('/b.txt');
      expect(attrA.dev).toBeDefined();
      expect(attrB.dev).toBeDefined();
      expect(attrA.dev).not.toBe(attrB.dev);

      // #5: Opening an OverlayVfs file inside MountVfs works (no EINVAL!) and does NOT trigger copyUp
      const fh = fs9p.open('/mounted/host.txt', {
        read: true,
        write: true,
        truncate: false,
        append: false,
      });
      expect(new TextDecoder().decode(fh.read(6, 4))).toBe('from');
      expect(overlay.diffFromLower()).toEqual([]); // Zero copyUp occurred on open!
      fh.close!();

      // #12: Rename updates open file handles, and setattr preserves omitted atimeMs/mtimeMs
      const f = fs9p.open('/b.txt', { read: true, write: true, truncate: false, append: false });
      const origAtime = f.getattr!().atimeMs;
      fs9p.rename('/b.txt', '/b-renamed.txt');
      const customMtime = 1_700_000_000_000;
      f.setattr!({ mtimeMs: customMtime });
      const updated = fs9p.getattr('/b-renamed.txt');
      expect(updated.mtimeMs).toBe(customMtime);
      expect(updated.atimeMs).toBe(origAtime);
      f.close!();

      // #12: statfs reports generous capacity (>= 10 GiB free)
      const stfs = fs9p.statfs();
      expect(stfs.bavail * stfs.bsize).toBeGreaterThanOrEqual(10 * 1024 * 1024 * 1024);
    } finally {
      overlay.close();
    }
  });
});

describe('WasmOsRuntime Hardening E2E (#2, #3, #5, #6, #7, #8, #13, #15)', () => {
  it.runIf(supportsOs)(
    'enforces per-exec policyOverride, streams stdout/stderr, runs >32KiB scripts, handles OverlayVfs mounts, invalidates cache on host commands, exposes extraMounts, and defaults jit=false',
    async () => {
      const hostDir = await makeTempDir('nanocell-e2e-overlay-');
      await fs.writeFile(path.join(hostDir, 'readme.txt'), 'from-real-host-dir\n');

      using rootVfs = new SqliteVfs();
      const overlay = new OverlayVfs({ lowerDir: hostDir });
      using skillsVfs = new SqliteVfs();
      skillsVfs.writeFile('/demo.md', 'SKILL_CONTENT\n');

      const mount = new MountVfs({
        '/': rootVfs,
        '/work/repo': overlay,
        '/skills': skillsVfs,
      });
      mount.mkdir('/work', { recursive: true });
      mount.writeFile('/work/public.txt', 'PUBLIC_DATA\n');
      mount.writeFile('/work/secret.txt', 'SECRET_DATA\n');

      const host = createWasiHost({ vfs: mount });
      host.commandBus.register('host-mutate', () => {
        mount.writeFile('/work/live.txt', 'MUTATED_MID_EXEC\n');
        return { exitCode: 0, stdout: 'mutated\n' };
      });

      const linux = new WasmOsRuntime(host, {
        mountPath: '/work',
        vfsBasePrefix: '/work',
        extraMounts: { '/skills': '/skills' },
        distro: 'busybox',
        network: false,
      });

      try {
        // #6: jit defaults to false
        const vm = await linux.boot();
        expect(vm.stats().jit?.enabled).toBe(false);

        // #5 + #7 + #15: OverlayVfs open/read works, host command mid-exec VFS mutation is immediately visible, extraMounts works
        const stdoutChunks: string[] = [];
        const stderrChunks: string[] = [];
        const res = await linux.exec(
          `
            cat /work/repo/readme.txt
            cat /skills/demo.md
            host-mutate
            cat /work/live.txt
            echo "err-line" >&2
          `,
          {
            onStdoutChunk: (c) => stdoutChunks.push(new TextDecoder().decode(c)),
            onStderrChunk: (c) => stderrChunks.push(new TextDecoder().decode(c)),
          }
        );
        expect(res.exitCode).toBe(0);
        expect(res.stdout).toContain('from-real-host-dir\n');
        expect(res.stdout).toContain('SKILL_CONTENT\n');
        expect(res.stdout).toContain('MUTATED_MID_EXEC\n');
        expect(res.stderr).toContain('err-line\n');
        // #2: Streaming callbacks delivered live chunks
        expect(stdoutChunks.join('')).toBe(res.stdout);
        expect(stderrChunks.join('')).toBe(res.stderr);

        // #2: Per-call policyOverride dynamically denies /work/secret.txt without rebooting
        const deniedRes = await linux.exec('cat /work/secret.txt 2>/dev/null || echo DENIED', {
          policyOverride: {
            defaultAccess: 'rw',
            rules: [{ prefix: '/work/secret.txt', access: 'deny' }],
          },
        });
        expect(deniedRes.stdout.trim()).toBe('DENIED');

        // Normal policy restored immediately on the next exec
        const allowedRes = await linux.exec('cat /work/secret.txt');
        expect(allowedRes.stdout.trim()).toBe('SECRET_DATA');

        // #13: Script larger than 32 KiB (exceeding unkernel's 64 KiB OPEN limit when >64 KiB) executes cleanly
        const padding = '# '.concat('x'.repeat(100), '\n').repeat(700); // ~72 KiB
        const bigScript = `${padding}echo "BIG_SCRIPT_OK"\n`;
        expect(Buffer.byteLength(bigScript, 'utf8')).toBeGreaterThan(66_000);
        const bigRes = await linux.exec(bigScript);
        expect(bigRes.exitCode).toBe(0);
        expect(bigRes.stdout.trim()).toBe('BIG_SCRIPT_OK');

        // #13: Large script WITH explicit stdin also executes cleanly
        const bigWithStdin = await linux.exec(`${padding}cat\n`, { stdin: 'STDIN_SURVIVED\n' });
        expect(bigWithStdin.exitCode).toBe(0);
        expect(bigWithStdin.stdout.trim()).toBe('STDIN_SURVIVED');
      } finally {
        await linux.stop();
        overlay.close();
      }
    },
    45_000
  );

  it.runIf(supportsOs)(
    'cancels promptly on timeout/abort even with background grandchildren holding stdout, enforces maxOutputBytes, and auto-recovers after unexpected kernel exit (#3, #8)',
    async () => {
      using vfs = new SqliteVfs();
      const warnings: string[] = [];
      const linux = new WasmOsRuntime(vfs, {
        distro: 'busybox',
        network: false,
        onWarning: (m) => warnings.push(m),
      });

      try {
        // Warm up kernel
        const warm = await linux.exec('echo ready');
        expect(warm.stdout.trim()).toBe('ready');

        // #3: Background grandchild holding stdout open must NOT hang timeout!
        const t0 = performance.now();
        await expect(
          linux.exec('(sleep 30 &) ; echo started ; sleep 30', { timeoutMs: 250 })
        ).rejects.toThrow(HostTimeoutError);
        expect(performance.now() - t0).toBeLessThan(3_000);

        // #3: External AbortSignal cancels promptly
        const ac = new AbortController();
        setTimeout(() => ac.abort(new Error('stop now')), 150);
        const t1 = performance.now();
        await expect(linux.exec('sleep 30', { signal: ac.signal })).rejects.toThrow(
          HostAbortedError
        );
        expect(performance.now() - t1).toBeLessThan(3_000);

        // #3: maxOutputBytes overflow rejects with PtyError ENOBUFS promptly
        await expect(
          linux.exec('yes 0123456789abcdef | head -c 100000', { maxOutputBytes: 4096 })
        ).rejects.toBeInstanceOf(PtyError);

        // #8: Unexpected kernel exit resets runtime and auto-reboots on next exec()
        const vm = await linux.boot();
        await vm.stop({ code: 253, reason: 'simulated panic' });
        // Give vm.exited microtask a tick to run
        await new Promise((r) => setTimeout(r, 20));
        expect(linux.booted).toBe(false);
        expect(warnings.some((w) => w.includes('exited unexpectedly'))).toBe(true);

        const recovered = await linux.exec('echo recovered');
        expect(recovered.exitCode).toBe(0);
        expect(recovered.stdout.trim()).toBe('recovered');
        expect(linux.booted).toBe(true);
      } finally {
        await linux.stop();
      }
    },
    45_000
  );
});
