import * as fs from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';
import { HostCommandBus } from '@nanocell/wasi-host';
import {
  HostTimeoutError,
  OsSandboxUnavailableError,
  createNanocell,
  isOsSandboxPackageAvailable,
  isWasmOsRuntimeSupported,
  resolveOsSandboxBackend,
} from '../src/index.js';
import { HostCommandBridge } from '../src/os-sandbox/command-bridge.js';
import {
  NativeOsSandboxRuntime,
  buildBwrapArgs,
  buildSeatbeltProfile,
  detectOsSandboxDriver,
} from '../src/os-sandbox/native-os-sandbox-runtime.js';

const seatbeltDetected = detectOsSandboxDriver('seatbelt') === 'seatbelt';
const hasSeatbelt =
  seatbeltDetected &&
  // A test runner may itself already be inside a Seatbelt sandbox (e.g. a DSH
  // sandboxed tool process); macOS then rejects nested `sandbox_apply`.
  spawnSync('/usr/bin/sandbox-exec', ['-p', '(version 1)(allow default)', '/usr/bin/true'], {
    stdio: 'ignore',
    timeout: 5000,
  }).status === 0;

describe('Native OS Sandbox Runtime (bwrap + Seatbelt)', () => {
  it('builds strict Linux bwrap arguments with namespace isolation, --unshare-net, and deny masking', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nc-bwrap-unit-'));
    try {
      const secretFile = path.join(tmpDir, 'secret.env');
      const secretDir = path.join(tmpDir, 'private');
      const roSubdir = path.join(tmpDir, 'readonly');
      fs.writeFileSync(secretFile, 'TOKEN=123\n');
      fs.mkdirSync(secretDir);
      fs.mkdirSync(roSubdir);

      const args = buildBwrapArgs({
        hostWorkDir: tmpDir,
        mountPath: '/work',
        guestCwd: '/work',
        workDirReadOnly: false,
        network: false,
        readOnlyPaths: ['/opt/ref', roSubdir],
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
      const roIdx = args.indexOf(roSubdir);
      expect(roIdx).toBeGreaterThan(0);
      expect(args[roIdx - 1]).toBe('--ro-bind-try');
      expect(args[roIdx + 1]).toBe('/work/readonly');
      expect(args).toContain('--ro-bind');
      expect(args).toContain('/dev/null');
      expect(args).toContain('/work/secret.env');
      expect(args).not.toContain(secretFile);
      expect(args).toContain('--tmpfs');
      expect(args).toContain('/work/private');
      expect(args).not.toContain(secretDir);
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
    expect(offlineProfile).not.toContain('(allow mach-lookup)\n');
    expect(offlineProfile).not.toContain('(allow ipc-posix-shm*)');
    // Deny rules must come AFTER allow file-read* / file-write* (last-match-wins in SBPL)
    expect(offlineProfile.lastIndexOf('(deny file-read* file-read-metadata file-write*')).toBeGreaterThan(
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
    expect(onlineProfile).toContain('com.apple.dnssd.service');
    expect(onlineProfile).not.toContain('(deny network*)');
    expect(offlineProfile).not.toContain('com.apple.dnssd.service');
  });

  it('prevents shell command injection in detectOsSandboxDriver binary checks', () => {
    const marker = path.join(os.tmpdir(), `nc-cmdi-${Date.now()}`);
    expect(
      detectOsSandboxDriver('bwrap', { bwrapBinary: `bwrap"; touch "${marker}"; #` })
    ).toBeNull();
    expect(
      detectOsSandboxDriver('seatbelt', { seatbeltBinary: `sandbox-exec$(touch ${marker})` })
    ).toBeNull();
    expect(fs.existsSync(marker)).toBe(false);
  });

  it.runIf(hasSeatbelt)(
    'executes real macOS Seatbelt OS Sandbox commands via Nanocell with VFS sync, HostCommandBus, write confinement, deny masking, timeout, and atomic rollback',
    async () => {
      const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nc-outside-'));
      const outsideFile = path.join(outsideDir, 'forbidden.txt');
      fs.writeFileSync(outsideFile, 'host-only\n');

      try {
        await using cell = createNanocell({
          policy: {
            defaultAccess: 'rw',
            rules: [{ prefix: '/work/secret', access: 'deny' }],
          },
          os: {
            factory: (host, opts) =>
              new NativeOsSandboxRuntime(host, {
                driver: 'seatbelt',
                mountPath: opts.mountPath,
                vfsBasePrefix: opts.vfsBasePrefix,
                network: false,
                onAudit: opts.onAudit,
              }),
          },
        }).seedFiles({
          'hello.txt': 'from-vfs\n',
          'secret/token.txt': 'TOP_SECRET\n',
        });

        expect(cell.os.available).toBe(true);
        cell.registerTool('host-echo', (req) => ({
          exitCode: 0,
          stdout: `HOST_ECHO:${req.args.join('|')}\n`,
        }));

        // 1. VFS sync out -> Seatbelt exec -> VFS sync back + HostCommandBus bridge!
        const res = await cell.exec(
          `cat hello.txt && echo "from-seatbelt" > created.txt && host-echo one two`,
          { runtime: 'os' }
        );
        expect(res.runtime).toBe('os');
        expect(res.exitCode).toBe(0);
        expect(res.stdout).toContain('from-vfs\n');
        expect(res.stdout).toContain('HOST_ECHO:one|two\n');
        expect(cell.fs.readTextFile('created.txt')).toBe('from-seatbelt\n');

        // 2. Denied VFS subpath is omitted & blocked inside Seatbelt
        const deniedRes = await cell.exec('cat secret/token.txt', { runtime: 'os' });
        expect(deniedRes.exitCode).not.toBe(0);

        // 3. Cannot read or write host files outside sandbox workspace
        const escapeWrite = await cell.exec(`echo pwn > "${outsideFile}"`, { runtime: 'os' });
        expect(escapeWrite.exitCode).not.toBe(0);
        expect(fs.readFileSync(outsideFile, 'utf8')).toBe('host-only\n');

        const escapeRead = await cell.exec(`cat "${outsideFile}"`, { runtime: 'os' });
        expect(escapeRead.exitCode).not.toBe(0);

        // 4. Atomic rollback on non-zero exit preserves VFS state
        const failedAtomic = await cell.exec(
          'echo dirty > hello.txt && exit 1',
          { runtime: 'os', atomic: true, rollbackOnNonZeroExit: true }
        );
        expect(failedAtomic.exitCode).toBe(1);
        expect(cell.fs.readTextFile('hello.txt')).toBe('from-vfs\n');

        // 5. Timeout kills sandboxed process cleanly
        await expect(
          cell.exec('sleep 10', { runtime: 'os', timeoutMs: 150 })
        ).rejects.toThrow(HostTimeoutError);

        // 6. Direct NativeOsSandboxRuntime instance check
        const osSandbox = await cell.os.runtime();
        expect(osSandbox).toBeInstanceOf(NativeOsSandboxRuntime);
        expect(osSandbox.booted).toBe(true);
      } finally {
        fs.rmSync(outsideDir, { recursive: true, force: true });
      }
    },
    20_000
  );

  it('resolves the OS Sandbox backend selector and reports an unavailable native driver as backend-unavailable', async () => {
    const unavailableNative = {
      driver: 'seatbelt' as const,
      seatbeltBinary: '/nonexistent/sandbox-exec',
    };
    expect(resolveOsSandboxBackend('native', { native: unavailableNative })).toBeNull();
    expect(resolveOsSandboxBackend('auto', { native: unavailableNative })).toBe(
      isWasmOsRuntimeSupported() && isOsSandboxPackageAvailable() ? 'wasm-os' : null
    );
    expect(isWasmOsRuntimeSupported('22.18.0', { Suspending: () => {}, promising: () => {} })).toBe(false);
    expect(isWasmOsRuntimeSupported('24.0.0', {})).toBe(false);
    expect(isWasmOsRuntimeSupported('24.0.0', { Suspending: () => {}, promising: () => {} })).toBe(true);
    if (seatbeltDetected) {
      expect(resolveOsSandboxBackend('native', { native: { driver: 'seatbelt' } })).toBe('native');
      expect(resolveOsSandboxBackend('auto', { native: { driver: 'seatbelt' } })).toBe('native');
    }

    await using cell = createNanocell({
      os: { backend: 'native', native: unavailableNative },
    });
    expect(cell.os.available).toBe(false);
    await expect(cell.os.runtime()).rejects.toMatchObject({
      name: 'OsSandboxUnavailableError',
      reason: 'backend-unavailable',
    });
    expect(
      (await cell.os.runtime().catch((error: unknown) => error)) instanceof
        OsSandboxUnavailableError
    ).toBe(true);
  });

  it.runIf(seatbeltDetected)(
    'wires os.backend native to NativeOsSandboxRuntime when the driver exists',
    async () => {
      await using nativeCell = createNanocell({
        os: {
          backend: 'native',
          native: { driver: 'seatbelt' },
        },
      });
      expect(nativeCell.os.available).toBe(true);
      expect(await nativeCell.os.runtime()).toBeInstanceOf(NativeOsSandboxRuntime);

      await using autoCell = createNanocell({
        os: {
          backend: 'auto',
          native: { driver: 'seatbelt' },
        },
      });
      expect(autoCell.os.available).toBe(true);
      expect(await autoCell.os.runtime()).toBeInstanceOf(NativeOsSandboxRuntime);
    }
  );

  it.runIf(hasSeatbelt)(
    'selects NativeOsSandboxRuntime through os.backend native and auto',
    async () => {
      await using nativeCell = createNanocell({
        os: {
          backend: 'native',
          network: false,
          native: { driver: 'seatbelt' },
        },
      }).seedFiles({ 'hello.txt': 'native-os\n' });
      expect(nativeCell.os.available).toBe(true);
      expect(await nativeCell.os.runtime()).toBeInstanceOf(NativeOsSandboxRuntime);
      const res = await nativeCell.exec('cat hello.txt', { runtime: 'os' });
      expect(res.runtime).toBe('os');
      expect(res.exitCode).toBe(0);
      expect(res.stdout).toBe('native-os\n');

      await using autoCell = createNanocell({
        os: {
          backend: 'auto',
          network: false,
          native: { driver: 'seatbelt' },
        },
      });
      expect(await autoCell.os.runtime()).toBeInstanceOf(NativeOsSandboxRuntime);
    },
    20_000
  );

  it('forwards host mounts outside workDir as extraMounts to the OS Sandbox runtime factory', async () => {
    const skillsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nc-skills-mount-'));
    const nestedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nc-nested-mount-'));
    let capturedExtraMounts: Record<string, string> | undefined;
    try {
      await using cell = createNanocell({
        workDir: '/work',
        homeDir: '/home/agent',
        os: {
          factory: (_host, opts) => {
            capturedExtraMounts = opts.extraMounts;
            return {
              booted: true,
              async exec() {
                return { exitCode: 0, signal: null, stdout: '', stderr: '', durationMs: 0 };
              },
              async stop() {},
            };
          },
        },
      })
        .mount({ hostDir: skillsDir, guestPath: '/home/agent/.agents/skills', mode: 'ro' })
        .mount({ hostDir: nestedDir, guestPath: '/work/subrepo', mode: 'cow' });

      await cell.os.runtime();
      expect(capturedExtraMounts).toEqual({
        '/home/agent/.agents/skills': '/home/agent/.agents/skills',
      });
    } finally {
      fs.rmSync(skillsDir, { recursive: true, force: true });
      fs.rmSync(nestedDir, { recursive: true, force: true });
    }
  });

  it.skipIf(process.platform === 'win32')(
    'enforces command allowlist and socket permissions on HostCommandBridge RPC server',
    async () => {
    const bus = new HostCommandBus();
    bus.register('safe-tool', () => ({ exitCode: 0, stdout: 'ok\n' }));
    bus.register('host.secret', () => ({ exitCode: 0, stdout: 'LEAKED\n' }));
    bus.register('node', () => ({ exitCode: 0, stdout: 'INTERPRETER_LOOP\n' }));

    const bridge = new HostCommandBridge(bus);
    await bridge.start();
    try {
      const sendRpc = (command: string) =>
        new Promise<{ exitCode: number; stdout: string; stderr: string }>((resolve, reject) => {
          const sock = net.createConnection(bridge.socketPath);
          const chunks: Buffer[] = [];
          sock.on('connect', () => {
            sock.write(`${JSON.stringify({ command, args: [], cwd: '/', env: {}, stdinBase64: '' })}\n`);
          });
          sock.on('data', (d) => chunks.push(d));
          sock.on('end', () => {
            const r = JSON.parse(Buffer.concat(chunks).toString('utf8').trim()) as {
              exitCode: number;
              stdoutBase64: string;
              stderrBase64: string;
            };
            resolve({
              exitCode: r.exitCode,
              stdout: Buffer.from(r.stdoutBase64, 'base64').toString('utf8'),
              stderr: Buffer.from(r.stderrBase64, 'base64').toString('utf8'),
            });
          });
          sock.on('error', reject);
        });

      const okRes = await sendRpc('safe-tool');
      expect(okRes.exitCode).toBe(0);
      expect(okRes.stdout).toBe('ok\n');

      const hostSecretRes = await sendRpc('host.secret');
      expect(hostSecretRes.exitCode).toBe(127);
      expect(hostSecretRes.stdout).toBe('');

      const nodeRes = await sendRpc('node');
      expect(nodeRes.exitCode).toBe(127);
      expect(nodeRes.stdout).toBe('');

      if (process.platform !== 'win32') {
        const mode = fs.statSync(bridge.socketPath).mode & 0o777;
        expect(mode).toBe(0o600);
      }
    } finally {
      await bridge.stop();
    }
  });

  it('forwards allowNetwork: false and blocks fine-grained networkPolicy escalation to OS Sandbox', async () => {
    const receivedOpts: Array<{ allowNetwork?: boolean }> = [];
    await using cell = createNanocell({
      os: {
        factory: () => ({
          booted: true,
          exec: async (_cmd, opts) => {
            receivedOpts.push({ allowNetwork: opts?.allowNetwork });
            return { exitCode: 0, signal: null, stdout: 'os-ok\n', stderr: '', durationMs: 1 };
          },
          stop: async () => {},
        }),
      },
    });

    await cell.exec('echo hi', { runtime: 'os', allowNetwork: false });
    expect(receivedOpts.at(-1)?.allowNetwork).toBe(false);

    await expect(
      cell.exec('echo hi', {
        runtime: 'os',
        networkPolicy: { allowDomains: ['example.com'], defaultDeny: true },
      })
    ).rejects.toThrow(/fine-grained networkPolicy/);
  });
});
