import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';
import {
  HostTimeoutError,
  L3UnavailableError,
  createNanocell,
  isL3PackageAvailable,
  resolveL3Backend,
} from '../src/index.js';
import {
  OsSandboxRuntime,
  buildBwrapArgs,
  buildSeatbeltProfile,
  detectOsSandboxDriver,
} from '../src/l3/os-sandbox-runtime.js';

const seatbeltDetected = detectOsSandboxDriver('seatbelt') === 'seatbelt';
const hasSeatbelt =
  seatbeltDetected &&
  // A test runner may itself already be inside a Seatbelt sandbox (e.g. a DSH
  // sandboxed tool process); macOS then rejects nested `sandbox_apply`.
  spawnSync('/usr/bin/sandbox-exec', ['-p', '(version 1)(allow default)', '/usr/bin/true'], {
    stdio: 'ignore',
    timeout: 5000,
  }).status === 0;

describe('L3 OS Sandbox Runtime (bwrap + Seatbelt)', () => {
  it('builds strict Linux bwrap arguments with namespace isolation, --unshare-net, and deny masking', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nc-bwrap-unit-'));
    try {
      const secretFile = path.join(tmpDir, 'secret.env');
      const secretDir = path.join(tmpDir, 'private');
      fs.writeFileSync(secretFile, 'TOKEN=123\n');
      fs.mkdirSync(secretDir);

      const args = buildBwrapArgs({
        hostWorkDir: tmpDir,
        mountPath: '/work',
        guestCwd: '/work',
        workDirReadOnly: false,
        network: false,
        readOnlyPaths: ['/opt/ref'],
        writablePaths: ['/var/cache/custom'],
        denyPaths: [secretFile, secretDir],
        bridgeDir: '/tmp/nc-bus-123',
        env: { PATH: '/usr/bin:/bin', HOME: '/work' },
        commandArgv: ['/bin/sh', '-c', 'git status'],
      });

      expect(args).toContain('--die-with-parent');
      expect(args).toContain('--unshare-pid');
      expect(args).toContain('--unshare-net');
      expect(args).toContain('--bind');
      expect(args).toContain('/work');
      expect(args).toContain('--ro-bind');
      expect(args).toContain('/dev/null');
      expect(args).toContain(secretFile);
      expect(args).toContain('--tmpfs');
      expect(args).toContain(secretDir);
      expect(args.slice(-4)).toEqual(['--', '/bin/sh', '-c', 'git status']);

      // When network is true, --unshare-net is omitted
      const onlineArgs = buildBwrapArgs({
        hostWorkDir: tmpDir,
        mountPath: '/work',
        guestCwd: '/work',
        network: true,
        env: { PATH: '/usr/bin:/bin' },
        commandArgv: ['echo', 'hi'],
      });
      expect(onlineArgs).not.toContain('--unshare-net');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('builds deny-by-default macOS Seatbelt SBPL profiles with trailing deny overrides and network toggle', () => {
    const offlineProfile = buildSeatbeltProfile({
      workDir: '/tmp/ws',
      tmpDir: '/tmp/nc-tmp',
      network: false,
      readOnlyPaths: ['/tmp/ws/ro'],
      denyPaths: ['/tmp/ws/secret'],
      bridgeSocketPath: '/tmp/nc-bus/bus.sock',
    });

    expect(offlineProfile).toContain('(version 1)');
    expect(offlineProfile).toContain('(deny default)');
    expect(offlineProfile).toContain('(deny network*)');
    expect(offlineProfile).toContain('remote unix-socket');
    // Deny rules must come AFTER allow file-read* / file-write* (last-match-wins in SBPL)
    expect(offlineProfile.lastIndexOf('(deny file-read* file-write*')).toBeGreaterThan(
      offlineProfile.indexOf('(allow file-write*')
    );
    expect(offlineProfile.lastIndexOf('(deny file-write*')).toBeGreaterThan(
      offlineProfile.indexOf('(allow file-write*')
    );

    const onlineProfile = buildSeatbeltProfile({
      workDir: '/tmp/ws',
      tmpDir: '/tmp/nc-tmp',
      network: true,
    });
    expect(onlineProfile).toContain('(allow network-outbound)');
    expect(onlineProfile).not.toContain('(deny network*)');
  });

  it.runIf(hasSeatbelt)(
    'executes real macOS Seatbelt L3 commands via Nanocell with VFS sync, HostCommandBus, write confinement, deny masking, timeout, and atomic rollback',
    async () => {
      const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nc-outside-'));
      const outsideFile = path.join(outsideDir, 'forbidden.txt');
      fs.writeFileSync(outsideFile, 'host-only\n');

      try {
        await using cell = createNanocell({
          files: {
            'hello.txt': 'from-vfs\n',
            'secret/token.txt': 'TOP_SECRET\n',
          },
          policy: {
            defaultAccess: 'rw',
            rules: [{ prefix: '/work/secret', access: 'deny' }],
          },
          l3: {
            factory: (host, opts) =>
              new OsSandboxRuntime(host, {
                driver: 'seatbelt',
                mountPath: opts.mountPath,
                vfsBasePrefix: opts.vfsBasePrefix,
                network: false,
                onAudit: opts.onAudit,
              }),
          },
        });

        expect(cell.l3Available).toBe(true);
        cell.registerTool('host-echo', (req) => ({
          exitCode: 0,
          stdout: `HOST_ECHO:${req.args.join('|')}\n`,
        }));

        // 1. VFS sync out -> Seatbelt exec -> VFS sync back + HostCommandBus bridge!
        const res = await cell.exec(
          `cat hello.txt && echo "from-seatbelt" > created.txt && host-echo one two`,
          { tier: 'l3' }
        );
        expect(res.tier).toBe('l3');
        expect(res.exitCode).toBe(0);
        expect(res.stdout).toContain('from-vfs\n');
        expect(res.stdout).toContain('HOST_ECHO:one|two\n');
        expect(cell.fs.readTextFile('created.txt')).toBe('from-seatbelt\n');

        // 2. Denied VFS subpath is omitted & blocked inside Seatbelt
        const deniedRes = await cell.exec('cat secret/token.txt', { tier: 'l3' });
        expect(deniedRes.exitCode).not.toBe(0);

        // 3. Cannot read or write host files outside sandbox workspace
        const escapeWrite = await cell.exec(`echo pwn > "${outsideFile}"`, { tier: 'l3' });
        expect(escapeWrite.exitCode).not.toBe(0);
        expect(fs.readFileSync(outsideFile, 'utf8')).toBe('host-only\n');

        const escapeRead = await cell.exec(`cat "${outsideFile}"`, { tier: 'l3' });
        expect(escapeRead.exitCode).not.toBe(0);

        // 4. Atomic rollback on non-zero exit preserves VFS state
        const failedAtomic = await cell.exec(
          'echo dirty > hello.txt && exit 1',
          { tier: 'l3', atomic: true, rollbackOnNonZeroExit: true }
        );
        expect(failedAtomic.exitCode).toBe(1);
        expect(cell.fs.readTextFile('hello.txt')).toBe('from-vfs\n');

        // 5. Timeout kills sandboxed process cleanly
        await expect(
          cell.exec('sleep 10', { tier: 'l3', timeoutMs: 150 })
        ).rejects.toThrow(HostTimeoutError);

        // 6. Direct OsSandboxRuntime instance check
        const l3 = await cell.getL3();
        expect(l3).toBeInstanceOf(OsSandboxRuntime);
        expect(l3.booted).toBe(true);
      } finally {
        fs.rmSync(outsideDir, { recursive: true, force: true });
      }
    },
    20_000
  );

  it('resolves the L3 backend selector and reports an unavailable native driver as backend-unavailable', async () => {
    const unavailableNative = {
      driver: 'seatbelt' as const,
      seatbeltBinary: '/nonexistent/sandbox-exec',
    };
    expect(resolveL3Backend('native', { native: unavailableNative })).toBeNull();
    expect(resolveL3Backend('auto', { native: unavailableNative })).toBe(
      isL3PackageAvailable() ? 'wasm-os' : null
    );
    if (seatbeltDetected) {
      expect(resolveL3Backend('native', { native: { driver: 'seatbelt' } })).toBe('native');
      expect(resolveL3Backend('auto', { native: { driver: 'seatbelt' } })).toBe('native');
    }

    await using cell = createNanocell({
      l3: { backend: 'native', native: unavailableNative },
    });
    expect(cell.l3Available).toBe(false);
    await expect(cell.getL3()).rejects.toMatchObject({
      name: 'L3UnavailableError',
      reason: 'backend-unavailable',
    });
    expect((await cell.getL3().catch((error: unknown) => error)) instanceof L3UnavailableError).toBe(
      true
    );
  });

  it.runIf(seatbeltDetected)(
    'wires l3.backend native to OsSandboxRuntime when the driver exists',
    async () => {
      await using nativeCell = createNanocell({
        l3: {
          backend: 'native',
          native: { driver: 'seatbelt' },
        },
      });
      expect(nativeCell.l3Available).toBe(true);
      expect(await nativeCell.getL3()).toBeInstanceOf(OsSandboxRuntime);

      await using autoCell = createNanocell({
        l3: {
          backend: 'auto',
          native: { driver: 'seatbelt' },
        },
      });
      expect(autoCell.l3Available).toBe(true);
      expect(await autoCell.getL3()).toBeInstanceOf(OsSandboxRuntime);
    }
  );

  it.runIf(hasSeatbelt)(
    'selects OsSandboxRuntime through l3.backend native and auto',
    async () => {
      await using nativeCell = createNanocell({
        files: { 'hello.txt': 'native-l3\n' },
        l3: {
          backend: 'native',
          native: { driver: 'seatbelt', network: false },
        },
      });
      expect(nativeCell.l3Available).toBe(true);
      expect(await nativeCell.getL3()).toBeInstanceOf(OsSandboxRuntime);
      const res = await nativeCell.exec('cat hello.txt', { tier: 'l3' });
      expect(res.tier).toBe('l3');
      expect(res.exitCode).toBe(0);
      expect(res.stdout).toBe('native-l3\n');

      await using autoCell = createNanocell({
        l3: {
          backend: 'auto',
          native: { driver: 'seatbelt', network: false },
        },
      });
      expect(await autoCell.getL3()).toBeInstanceOf(OsSandboxRuntime);
    },
    20_000
  );
});
