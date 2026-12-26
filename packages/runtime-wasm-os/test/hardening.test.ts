import * as crypto from 'node:crypto';
import * as dgram from 'node:dgram';
import * as fs from 'node:fs/promises';
import * as http from 'node:http';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { MountVfs, OverlayVfs, SqliteVfs } from '@nanocell/vfs';
import { HostAbortedError, HostTimeoutError, createWasiHost } from '@nanocell/wasi-host';
import { FsError, PtyError, bundledBoot, bundledKernelUrl, loadKernelModule } from '@nanocell/unkernel';
import {
  DiskLockedError,
  NanocellUnkernelFs,
  SqliteCowDisk,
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
    expect(isPrivateOrReservedIp('192.0.2.1')).toBe(true); // TEST-NET-1
    expect(isPrivateOrReservedIp('198.18.0.1')).toBe(true); // benchmark
    expect(isPrivateOrReservedIp('224.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('255.255.255.255')).toBe(true);
    expect(isPrivateOrReservedIp('::')).toBe(true);
    expect(isPrivateOrReservedIp('::1')).toBe(true);
    expect(isPrivateOrReservedIp('fc00::1')).toBe(true);
    expect(isPrivateOrReservedIp('fe80::1')).toBe(true);
    expect(isPrivateOrReservedIp('ff02::1')).toBe(true);
    expect(isPrivateOrReservedIp('::ffff:169.254.169.254')).toBe(true);
    expect(isPrivateOrReservedIp('::ffff:7f00:1')).toBe(true);

    expect(isPrivateOrReservedIp('1.1.1.1')).toBe(false);
    expect(isPrivateOrReservedIp('8.8.8.8')).toBe(false);
    expect(isPrivateOrReservedIp('93.184.216.34')).toBe(false);
  });

  it('blocks IMDS/LAN SSRF, disables arbitrary UDP by default, enforces TCP cap & dynamic setEnabled(false)', async () => {
    const backend = createHardenedNetworkBackend({
      maxTcpConnections: 2,
      blockedHosts: ['evil.example.com', '*.blocked.test'],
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

      // Blocked hostnames (exact & wildcard) & loopback DNS rejected
      await expect(backend.lookup('evil.example.com')).rejects.toMatchObject({ code: 'EACCES' });
      await expect(backend.lookup('sub.blocked.test')).rejects.toMatchObject({ code: 'EACCES' });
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

  it('enforces allowedHosts allowlist with blockedHosts precedence on both DNS and direct IP connect', async () => {
    const backend = createHardenedNetworkBackend({
      allowPrivateNetworks: true,
      allowedHosts: ['127.0.0.1', '*.allowed.test'],
      blockedHosts: ['secret.allowed.test'],
    });
    try {
      // Blocked subdomain overrides wildcard allowlist
      await expect(backend.lookup('secret.allowed.test')).rejects.toMatchObject({ code: 'EACCES' });
      // Non-allowlisted host & IP rejected
      await expect(backend.lookup('other.example.com')).rejects.toMatchObject({ code: 'EACCES' });
      const deniedIpErr = await new Promise<Error | null>((resolve) => {
        backend.connect(
          { host: '10.0.0.5', port: 80 },
          {
            onConnect() {},
            onData() {},
            onEnd() {},
            onDrain() {},
            onClose: resolve,
          }
        );
      });
      expect((deniedIpErr as NodeJS.ErrnoException).code).toBe('EACCES');
    } finally {
      backend.close();
    }
  });

  it('enforces maxTcpConnections, upload maxSocketBufferedBytes backpressure (ENOBUFS), and TCP idleTimeoutMs', async () => {
    const pausedSockets: net.Socket[] = [];
    const server = net.createServer((sock) => {
      // Pause server reads so client write buffer fills up when testing backpressure.
      sock.pause();
      pausedSockets.push(sock);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as net.AddressInfo).port;

    const backend = createHardenedNetworkBackend({
      allowPrivateNetworks: true,
      maxTcpConnections: 1,
      maxSocketBufferedBytes: 64 * 1024,
      idleTimeoutMs: 1_000,
    });
    try {
      // 1. Connect #1 succeeds; connect #2 hits maxTcpConnections = 1
      let conn1Closed: ((e: Error | null) => void) | null = null;
      const conn1CloseP = new Promise<Error | null>((resolve) => {
        conn1Closed = resolve;
      });
      let conn1!: ReturnType<typeof backend.connect>;
      await new Promise<void>((resolve) => {
        conn1 = backend.connect(
          { host: '127.0.0.1', port },
          {
            onConnect: resolve,
            onData() {},
            onEnd() {},
            onDrain() {},
            onClose: (e) => conn1Closed?.(e),
          }
        );
      });
      expect(backend.activeTcpConnections).toBe(1);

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

      // 2. Exceeding maxSocketBufferedBytes aborts the TCP flow with ENOBUFS instead of OOMing host
      const bigChunk = new Uint8Array(128 * 1024);
      conn1.write(bigChunk);
      const backpressureErr = await conn1CloseP;
      expect(backpressureErr).not.toBeNull();
      expect((backpressureErr as NodeJS.ErrnoException).code).toBe('ENOBUFS');
      expect(backend.activeTcpConnections).toBe(0);

      // 3. Idle connection closes automatically after idleTimeoutMs (prevents CLOSE_WAIT leaks)
      const idleClosedP = new Promise<Error | null>((resolve) => {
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
      const idleErr = await idleClosedP;
      expect(idleErr?.message).toContain('idle timeout');
      expect(backend.activeTcpConnections).toBe(0);
    } finally {
      backend.close();
      for (const s of pausedSockets) s.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('supports UDP when allowUdp: true while enforcing maxUdpSockets and private IP blocks', async () => {
    const echoServer = dgram.createSocket('udp4');
    echoServer.on('message', (msg, rinfo) => {
      echoServer.send(msg, rinfo.port, rinfo.address);
    });
    await new Promise<void>((resolve) => echoServer.bind(0, '127.0.0.1', resolve));
    const port = echoServer.address().port;

    const privateBackend = createHardenedNetworkBackend({
      allowPrivateNetworks: true,
      allowUdp: true,
      maxUdpSockets: 1,
    });
    const publicOnlyBackend = createHardenedNetworkBackend({
      allowPrivateNetworks: false,
      allowUdp: true,
    });

    try {
      // Public-only backend blocks UDP to 127.0.0.1 & 169.254.169.254
      const blockedUdpErr = await new Promise<Error | null>((resolve) => {
        publicOnlyBackend.udp!(
          { host: '169.254.169.254', port: 53 },
          { onMessage() {}, onClose: resolve }
        );
      });
      expect((blockedUdpErr as NodeJS.ErrnoException).code).toBe('EACCES');

      // Allowed UDP echo works and enforces maxUdpSockets = 1
      let gotReply!: (msg: Uint8Array) => void;
      const replyP = new Promise<Uint8Array>((resolve) => {
        gotReply = resolve;
      });
      const u1 = privateBackend.udp!(
        { host: '127.0.0.1', port },
        { onMessage: (m) => gotReply(m), onClose() {} }
      );
      u1.send(new TextEncoder().encode('ping-udp'));
      const reply = await replyP;
      expect(new TextDecoder().decode(reply)).toBe('ping-udp');
      expect(privateBackend.activeUdpSockets).toBe(1);

      // Second concurrent UDP flow exceeds maxUdpSockets = 1
      const capErr = await new Promise<Error | null>((resolve) => {
        privateBackend.udp!(
          { host: '127.0.0.1', port },
          { onMessage() {}, onClose: resolve }
        );
      });
      expect((capErr as NodeJS.ErrnoException).code).toBe('EACCES');

      u1.close();
      expect(privateBackend.activeUdpSockets).toBe(0);
    } finally {
      privateBackend.close();
      publicOnlyBackend.close();
      await new Promise<void>((resolve) => echoServer.close(() => resolve()));
    }
  });
});

describe('Disk Lock, Corruption Recovery & Idempotent Disk Close (#4, #15)', () => {
  it('prevents concurrent opening of the same persistent data disk, reclaims stale dead-PID locks, protects fresh partial locks, and verifies release token', async () => {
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
    // If lock file was externally replaced with a different token, old handle.release() must NOT delete it
    await fs.writeFile(
      `${diskPath}.lock`,
      JSON.stringify({ pid: 9999998, token: 'other-owner', createdAt: Date.now() })
    );
    await lock.release();
    expect(JSON.parse(await fs.readFile(`${diskPath}.lock`, 'utf8')).token).toBe('other-owner');
    await fs.unlink(`${diskPath}.lock`);

    // Fresh unreadable lock file (e.g. another process mid-write) is NOT treated as stale
    await fs.writeFile(`${diskPath}.lock`, '{partial');
    await expect(acquireDiskLock(diskPath)).rejects.toBeInstanceOf(DiskLockedError);

    // Once mtime is older than stale threshold (>5s), corrupt lock file IS reclaimed
    const oldTime = new Date(Date.now() - 10_000);
    await fs.utimes(`${diskPath}.lock`, oldTime, oldTime);
    const reclaimed = await acquireDiskLock(diskPath);
    await reclaimed.release();
  });

  it('recovers an empty/uninitialized SQLite disk file by re-seeding from the template', async () => {
    const dir = await makeTempDir();
    const diskPath = path.join(dir, 'interrupted-data.img');
    const kernel = await loadKernelModule(bundledKernelUrl);
    const template = bundledBoot(kernel).datadisk!;

    // Simulate an interrupted first-boot SQLite file (valid SQLite header, zero tables/meta)
    const emptyDb = new DatabaseSync(diskPath);
    emptyDb.exec('CREATE TABLE dummy (id INTEGER PRIMARY KEY)');
    emptyDb.close();

    const disk = (await openCompactDataDisk(diskPath, () => template)) as SqliteCowDisk;
    try {
      expect(disk).toBeInstanceOf(SqliteCowDisk);
      expect(disk.seeded).toBe(true);
      expect(disk.size).toBe(4 * 1024 * 1024 * 1024);
    } finally {
      await disk.close();
    }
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
  it('downloads, stream-verifies SHA-256, deduplicates concurrent fetches, rejects oversized/tampered payloads, retries transient 500s, follows 302 redirects, works offline from cache, and honors HTTP_PROXY', async () => {
    const dir = await makeTempDir();
    const cacheDir = path.join(dir, 'cache');
    const payload = crypto.randomBytes(64 * 1024);
    const sha256 = crypto.createHash('sha256').update(payload).digest('hex');
    const badPayload = Buffer.concat([payload, Buffer.from('extra-bytes')]);
    const tamperedPayload = Buffer.from(payload);
    tamperedPayload[0] ^= 0xff;

    let downloadHits = 0;
    let flakyAttempts = 0;
    const server = http.createServer((req, res) => {
      if (req.url === '/distros.json') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            distros: [
              { name: 'mock', file: 'mock.erofs', size: payload.byteLength, sha256 },
              { name: 'oversized', file: 'oversized.erofs', size: payload.byteLength, sha256 },
              { name: 'tampered', file: 'tampered.erofs', size: payload.byteLength, sha256 },
              { name: 'flaky', file: 'flaky.erofs', size: payload.byteLength, sha256 },
              { name: 'redir', file: 'redir.erofs', size: payload.byteLength, sha256 },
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
      if (req.url === '/tampered.erofs') {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(tamperedPayload);
        return;
      }
      if (req.url === '/flaky.erofs') {
        flakyAttempts++;
        if (flakyAttempts === 1) {
          res.writeHead(500, { 'Content-Type': 'text/plain' });
          res.end('transient error');
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(payload);
        return;
      }
      if (req.url === '/redir.erofs') {
        res.writeHead(302, { Location: '/cdn/redir.erofs' });
        res.end();
        return;
      }
      if (req.url === '/cdn/redir.erofs') {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(payload);
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as net.AddressInfo).port;
    const releaseUrl = `http://127.0.0.1:${port}/`;

    // Spin up a tiny HTTP proxy server to verify HTTP_PROXY forwarding & NO_PROXY bypass
    let proxyHits = 0;
    const proxyServer = http.createServer((req, res) => {
      proxyHits++;
      const targetUrl = new URL(req.url!);
      const upstream = http.request(
        { host: targetUrl.hostname, port: targetUrl.port, path: targetUrl.pathname, method: 'GET' },
        (upRes) => {
          res.writeHead(upRes.statusCode ?? 502, upRes.headers);
          upRes.pipe(res);
        }
      );
      upstream.end();
    });
    await new Promise<void>((resolve) => proxyServer.listen(0, '127.0.0.1', resolve));
    const proxyPort = (proxyServer.address() as net.AddressInfo).port;

    const prevHttpProxy = process.env.HTTP_PROXY;
    const prevNoProxy = process.env.NO_PROXY;
    let mockPath = '';
    try {
      // 1. Concurrent fetches for the same distro coalesce into a single download
      const [p1, p2] = await Promise.all([
        fetchDistroSafe('mock', { cacheDir, releaseUrl }),
        fetchDistroSafe('mock', { cacheDir, releaseUrl }),
      ]);
      mockPath = p1;
      expect(p1).toBe(p2);
      expect(downloadHits).toBe(1);
      expect(Buffer.compare(await fs.readFile(p1), payload)).toBe(0);

      // 2. Second call hits verified cache without downloading again
      const p3 = await fetchDistroSafe('mock', { cacheDir, releaseUrl });
      expect(p3).toBe(p1);
      expect(downloadHits).toBe(1);

      // 3. Oversized response is rejected mid-stream and leaves no orphan temp files
      await expect(
        fetchDistroSafe('oversized', { cacheDir, releaseUrl, retries: 0 })
      ).rejects.toThrow(/exceeded declared size/);

      // 4. Tampered payload (matching size, wrong SHA-256) is rejected and leaves no orphan temp files
      await expect(
        fetchDistroSafe('tampered', { cacheDir, releaseUrl, retries: 0 })
      ).rejects.toThrow(/SHA-256/);

      // 5. Transient HTTP 500 succeeds on retry
      const flakyPath = await fetchDistroSafe('flaky', { cacheDir, releaseUrl, retries: 2 });
      expect(flakyAttempts).toBe(2);
      expect(Buffer.compare(await fs.readFile(flakyPath), payload)).toBe(0);

      // 6. Follows HTTP 302 redirects
      const redirPath = await fetchDistroSafe('redir', { cacheDir, releaseUrl, retries: 0 });
      expect(Buffer.compare(await fs.readFile(redirPath), payload)).toBe(0);

      // 7. Honors HTTP_PROXY when fetching into a fresh cacheDir
      const proxyCacheDir = path.join(dir, 'proxy-cache');
      process.env.HTTP_PROXY = `http://127.0.0.1:${proxyPort}`;
      delete process.env.NO_PROXY;
      const proxiedPath = await fetchDistroSafe('mock', { cacheDir: proxyCacheDir, releaseUrl });
      expect(proxyHits).toBeGreaterThanOrEqual(2); // distros.json + mock.erofs
      expect(Buffer.compare(await fs.readFile(proxiedPath), payload)).toBe(0);

      // 8. NO_PROXY bypasses HTTP_PROXY
      const bypassHitsBefore = proxyHits;
      process.env.NO_PROXY = '127.0.0.1';
      await fetchDistroSafe('flaky', { cacheDir: proxyCacheDir, releaseUrl });
      expect(proxyHits).toBe(bypassHitsBefore);

      const cacheTagDir = path.dirname(p1);
      const leftovers = (await fs.readdir(cacheTagDir)).filter((f) => f.includes('.tmp-'));
      expect(leftovers).toEqual([]);

      // resolveSafeDistroCacheDir honors explicit cacheDir
      expect(resolveSafeDistroCacheDir(cacheDir)).toBe(path.resolve(cacheDir));
    } finally {
      if (prevHttpProxy === undefined) delete process.env.HTTP_PROXY;
      else process.env.HTTP_PROXY = prevHttpProxy;
      if (prevNoProxy === undefined) delete process.env.NO_PROXY;
      else process.env.NO_PROXY = prevNoProxy;
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await new Promise<void>((resolve) => proxyServer.close(() => resolve()));
    }

    // 9. After server is shut down, offline fallback serves already-verified cached image via cached distros.json
    const offlinePath = await fetchDistroSafe('mock', { cacheDir, releaseUrl });
    expect(offlinePath).toBe(mockPath);
  });
});

describe('NanocellUnkernelFs Hardening (#5, #11, #12)', () => {
  it('supports OverlayVfs inside MountVfs without EINVAL, avoids copyUp on write open, separates cross-mount dev IDs, omits aliased virtual ancestor ino, tracks file & directory renames, enforces setattr policy, and preserves timestamps', async () => {
    const hostDir = await makeTempDir('nanocell-host-overlay-');
    await fs.writeFile(path.join(hostDir, 'host.txt'), 'hello from host overlay\n');

    using rootVfs = new SqliteVfs();
    using otherVfs = new SqliteVfs();
    using deepA = new SqliteVfs();
    using deepB = new SqliteVfs();
    const overlay = new OverlayVfs({ lowerDir: hostDir });
    const mount = new MountVfs({
      '/': rootVfs,
      '/mounted': overlay,
      '/other': otherVfs,
      '/alpha/sub/leaf': deepA,
      '/beta/sub/leaf': deepB,
    });
    rootVfs.mkdir('/ro', { recursive: true });
    rootVfs.writeFile('/ro/locked.txt', 'read-only-data');
    rootVfs.mkdir('/dir/sub', { recursive: true });
    rootVfs.writeFile('/dir/sub/nested.txt', 'nested-data');

    const host = createWasiHost({
      vfs: mount,
      policy: {
        defaultAccess: 'rw',
        rules: [{ prefix: '/ro', access: 'ro' }],
      },
    });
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

      // #11: Virtual mount ancestor dirs with synthesized ino <= 1 omit `ino` so unkernel hashes by path
      expect(fs9p.getattr('/alpha').ino).toBeUndefined();
      expect(fs9p.getattr('/beta').ino).toBeUndefined();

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

      // #12: File rename updates open file handles, and setattr preserves omitted atimeMs/mtimeMs
      const f = fs9p.open('/b.txt', { read: true, write: true, truncate: false, append: false });
      const origAtime = f.getattr!().atimeMs;
      fs9p.rename('/b.txt', '/b-renamed.txt');
      const customMtime = 1_700_000_000_000;
      f.setattr!({ mtimeMs: customMtime });
      const updated = fs9p.getattr('/b-renamed.txt');
      expect(updated.mtimeMs).toBe(customMtime);
      expect(updated.atimeMs).toBe(origAtime);
      f.close!();

      // #12: Directory rename updates open handles of nested files beneath that directory
      const nested = fs9p.open('/dir/sub/nested.txt', {
        read: true,
        write: true,
        truncate: false,
        append: false,
      });
      fs9p.rename('/dir', '/dir-moved');
      const nestedMtime = 1_710_000_000_000;
      nested.setattr!({ mtimeMs: nestedMtime });
      expect(fs9p.getattr('/dir-moved/sub/nested.txt').mtimeMs).toBe(nestedMtime);
      nested.close!();

      // #12: NanocellFsFile.setattr does NOT swallow EROFS/EACCES from PolicyVfs
      const roFile = fs9p.open('/ro/locked.txt', {
        read: true,
        write: false,
        truncate: false,
        append: false,
      });
      expect(() => roFile.setattr!({ mode: 0o777 })).toThrow(FsError);
      expect(() => roFile.setattr!({ mtimeMs: 1_700_000_000_000 })).toThrow(FsError);
      expect(() => roFile.setattr!({ size: 0 })).toThrow(FsError);
      roFile.close!();

      // #12: Open-unlink file ignores ENOENT on chmod/utimes without crashing
      rootVfs.writeFile('/ephemeral.txt', 'temp');
      const eph = fs9p.open('/ephemeral.txt', {
        read: true,
        write: true,
        truncate: false,
        append: false,
      });
      fs9p.remove('/ephemeral.txt', false);
      expect(() => eph.setattr!({ mode: 0o600, mtimeMs: 1_700_000_000_000 })).not.toThrow();
      expect(new TextDecoder().decode(eph.read(0, 16))).toBe('temp');
      eph.close!();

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
    'enforces per-exec policyOverride (deny/ro/list), streams stdout/stderr resiliently, runs >32KiB scripts, isolates OverlayVfs CoW writes, invalidates cache on host commands, exposes extraMounts, and defaults jit=false',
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

        // #5 + #7 + #15: OverlayVfs open/read works without copyUp, CoW write isolates host dir,
        // host command mid-exec VFS mutation is immediately visible, extraMounts works, throwing onStdoutChunk never crashes
        const stdoutChunks: string[] = [];
        const stderrChunks: string[] = [];
        const res = await linux.exec(
          `
            cat /work/repo/readme.txt
            echo "cow-edit" >> /work/repo/readme.txt
            cat /work/repo/readme.txt
            cat /skills/demo.md
            host-mutate
            cat /work/live.txt
            echo "err-line" >&2
          `,
          {
            onStdoutChunk: (c) => {
              stdoutChunks.push(new TextDecoder().decode(c));
              if (stdoutChunks.length === 1) throw new Error('user callback boom');
            },
            onStderrChunk: (c) => stderrChunks.push(new TextDecoder().decode(c)),
          }
        );
        expect(res.exitCode).toBe(0);
        expect(res.stdout).toContain('from-real-host-dir\ncow-edit\n');
        expect(res.stdout).toContain('SKILL_CONTENT\n');
        expect(res.stdout).toContain('MUTATED_MID_EXEC\n');
        expect(res.stderr).toContain('err-line\n');
        expect(stdoutChunks.join('')).toBe(res.stdout);
        expect(stderrChunks.join('')).toBe(res.stderr);
        // Host file on disk must remain untouched (OverlayVfs CoW isolation!)
        expect(await fs.readFile(path.join(hostDir, 'readme.txt'), 'utf8')).toBe(
          'from-real-host-dir\n'
        );

        // #2: Per-call policyOverride dynamically enforces deny, ro, and list rules without rebooting
        const deniedRes = await linux.exec('cat /work/secret.txt 2>/dev/null || echo DENIED', {
          policyOverride: {
            defaultAccess: 'rw',
            rules: [{ prefix: '/work/secret.txt', access: 'deny' }],
          },
        });
        expect(deniedRes.stdout.trim()).toBe('DENIED');

        const roRes = await linux.exec(
          'cat /work/public.txt && (echo bad > /work/public.txt 2>/dev/null || echo RO_BLOCKED)',
          {
            policyOverride: {
              defaultAccess: 'rw',
              rules: [{ prefix: '/work/public.txt', access: 'ro' }],
            },
          }
        );
        expect(roRes.stdout).toContain('PUBLIC_DATA\n');
        expect(roRes.stdout).toContain('RO_BLOCKED\n');

        const listRes = await linux.exec(
          'ls /work/secret.txt >/dev/null && (cat /work/secret.txt 2>/dev/null || echo LIST_ONLY)',
          {
            policyOverride: {
              defaultAccess: 'rw',
              rules: [{ prefix: '/work/secret.txt', access: 'list' }],
            },
          }
        );
        expect(listRes.stdout.trim()).toBe('LIST_ONLY');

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

        // #3: Large stdin (>256 KiB vsock window) fed to an early-exiting process must NOT fail or hang
        const largeStdin = new Uint8Array(320 * 1024);
        largeStdin.fill(0x41);
        const earlyExit = await linux.exec('head -c 16', { stdin: largeStdin });
        expect(earlyExit.exitCode).toBe(0);
        expect(earlyExit.stdout).toBe('AAAAAAAAAAAAAAAA');
      } finally {
        await linux.stop();
        overlay.close();
      }
    },
    45_000
  );

  it.runIf(supportsOs)(
    'cancels promptly on timeout/abort (including queued execs & background grandchildren), enforces per-stream maxOutputBytes, serializes concurrent atomic execs cleanly, and auto-recovers after unexpected kernel exit (#3, #8, #13)',
    async () => {
      using vfs = new SqliteVfs();
      const warnings: string[] = [];
      const host = createWasiHost({ vfs });
      const linux = new WasmOsRuntime(host, {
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

        // #3: External AbortSignal cancels promptly, AND a queued second exec aborted while waiting rejects immediately
        const acRunning = new AbortController();
        const acQueued = new AbortController();
        const runningP = linux.exec('sleep 30', { signal: acRunning.signal });
        const tQueued = performance.now();
        const queuedP = linux.exec('echo never-runs', { signal: acQueued.signal });

        setTimeout(() => acQueued.abort(new Error('cancel queued')), 60);
        setTimeout(() => acRunning.abort(new Error('cancel running')), 180);

        await expect(queuedP).rejects.toThrow(HostAbortedError);
        expect(performance.now() - tQueued).toBeLessThan(1_000);
        await expect(runningP).rejects.toThrow(HostAbortedError);

        // #3: maxOutputBytes enforced independently per stream (3000B each under 4096B cap succeeds)
        const withinCap = await linux.exec(
          'head -c 3000 /dev/zero | tr "\\0" a; head -c 3000 /dev/zero | tr "\\0" b >&2',
          { maxOutputBytes: 4096 }
        );
        expect(withinCap.stdout.length).toBe(3000);
        expect(withinCap.stderr.length).toBe(3000);

        // Overflowing stdout rejects promptly with PtyError ENOBUFS
        await expect(
          linux.exec('yes 0123456789abcdef | head -c 100000', { maxOutputBytes: 4096 })
        ).rejects.toBeInstanceOf(PtyError);

        // #13: Concurrent exec() serialization isolates atomic rollback & dynamic HostCommandBus registration
        host.commandBus.register('dyn-tool', (req) => ({
          exitCode: 0,
          stdout: `DYN:${req.args.join(',')}\n`,
        }));
        const [c1, c2, c3] = await Promise.all([
          linux.exec('echo keep1 > /work/k1.txt && dyn-tool a'),
          linux.exec('echo rollback-me > /work/bad.txt && exit 1', {
            atomic: true,
            rollbackOnNonZeroExit: true,
          }),
          linux.exec('echo keep3 > /work/k3.txt && dyn-tool b'),
        ]);
        expect(c1.stdout.trim()).toBe('DYN:a');
        expect(c2.exitCode).toBe(1);
        expect(c3.stdout.trim()).toBe('DYN:b');
        expect(vfs.readTextFile('/k1.txt').trim()).toBe('keep1');
        expect(vfs.exists('/bad.txt')).toBe(false);
        expect(vfs.readTextFile('/k3.txt').trim()).toBe('keep3');

        // #8: Unexpected kernel exit resets runtime and auto-reboots on next exec()
        const vm = await linux.boot();
        await vm.stop({ code: 253, reason: 'simulated panic' });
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

  it.runIf(supportsOs)(
    'dynamically gates outbound networking per-exec via allowNetwork: false without restarting the kernel (#1, #2)',
    async () => {
      using vfs = new SqliteVfs();
      const linux = new WasmOsRuntime(vfs, {
        distro: 'busybox',
        network: true,
      });
      try {
        await linux.boot();
        const netBackend = (
          linux as unknown as { netBackend: { enabled: boolean } | null }
        ).netBackend;
        expect(netBackend).not.toBeNull();
        expect(netBackend!.enabled).toBe(true);

        // Observe netBackend.enabled toggled to false during an allowNetwork: false exec
        let enabledDuringOfflineExec: boolean | undefined;
        linux.host.commandBus.register('probe-net', () => {
          enabledDuringOfflineExec = netBackend!.enabled;
          return { exitCode: 0, stdout: String(enabledDuringOfflineExec) };
        });

        const offline = await linux.exec('probe-net', { allowNetwork: false });
        expect(offline.exitCode).toBe(0);
        expect(enabledDuringOfflineExec).toBe(false);
        // Automatically re-enabled once the offline exec completes
        expect(netBackend!.enabled).toBe(true);
      } finally {
        await linux.stop();
      }
    },
    30_000
  );
});
