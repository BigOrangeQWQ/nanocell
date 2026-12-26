import { describe, expect, it } from 'vitest';
import { SqliteVfs } from '@nanocell/vfs';
import { HostTimeoutError, MemoryAuditLog, createWasiHost } from '@nanocell/wasi-host';
import { FsError } from '@nanocell/unkernel';
import { NanocellUnkernelFs, WasmOsRuntime } from '../src/index.js';

const supportsOs =
  Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10) >= 24 &&
  'Suspending' in WebAssembly;

describe('@nanocell/runtime-wasm-os (OS Sandbox unkernel Wasm-Linux)', () => {
  it('adapts SqliteVfs + PolicyVfs to unkernel 9p Fs interface with open-unlink and errno mapping', () => {
    using vfs = new SqliteVfs();
    vfs.mkdir('/secrets', { recursive: true });
    vfs.writeFile('/secrets/token.txt', 'SECRET');
    vfs.mkdir('/ro', { recursive: true });
    vfs.writeFile('/ro/spec.txt', 'v1');
    vfs.writeFile('/note.txt', 'hello world');

    const host = createWasiHost({
      vfs,
      policy: {
        rules: [
          { prefix: '/secrets', access: 'deny' },
          { prefix: '/ro', access: 'ro' },
        ],
      },
    });
    const fs9p = new NanocellUnkernelFs(host.vfs);

    // getattr & readdir
    expect(fs9p.getattr('/note.txt').type).toBe('file');
    expect(fs9p.getattr('/note.txt').size).toBe(11);
    expect(fs9p.readdir('/').map((e) => e.name)).toContain('note.txt');

    // Open-unlink POSIX semantics via InodeVfs
    const opened = fs9p.open('/note.txt', {
      read: true,
      write: true,
      truncate: false,
      append: false,
    });
    fs9p.remove('/note.txt', false);
    expect(vfs.exists('/note.txt')).toBe(false);
    expect(new TextDecoder().decode(opened.read(0, 64))).toBe('hello world');
    opened.write!(6, new TextEncoder().encode('linux'));
    expect(new TextDecoder().decode(opened.read(0, 64))).toBe('hello linux');
    opened.close!();

    // PolicyVfs denials surface as POSIX FsError
    expect(() => fs9p.getattr('/secrets/token.txt')).toThrow(FsError);
    try {
      fs9p.open('/ro/spec.txt', { read: false, write: true, truncate: true, append: false });
      expect.unreachable('should deny write on /ro');
    } catch (err) {
      expect(err).toBeInstanceOf(FsError);
      expect(['EACCES', 'EROFS']).toContain((err as FsError).code);
    }

    // Dangling symlink causes create() to fail with EEXIST instead of following symlink target
    vfs.symlink('/nonexistent-target.txt', '/dangling-link');
    try {
      fs9p.create('/dangling-link', 0o644);
      expect.unreachable('create() on dangling symlink should throw EEXIST');
    } catch (err) {
      expect(err).toBeInstanceOf(FsError);
      expect((err as FsError).code).toBe('EEXIST');
    }
    expect(vfs.exists('/nonexistent-target.txt')).toBe(false);

    // Custom resolveDev option assigns distinct dev IDs across sub-mount prefixes (for Rust NativeVfs)
    const devFs = new NanocellUnkernelFs(host.vfs, '/', {
      resolveDev: (p) => (p.startsWith('/ro') ? 2 : 1),
    });
    expect(devFs.getattr('/ro/spec.txt').dev).toBe(2);
  });

  it.runIf(supportsOs)(
    'lazily boots real Wasm-Linux (unkernel), mounts SqliteVfs+PolicyVfs via 9p, bridges HostCommandBus, and rolls back on timeout',
    async () => {
      using vfs = new SqliteVfs();
      vfs.mkdir('/secrets', { recursive: true });
      vfs.writeFile('/secrets/api.key', 'DO_NOT_LEAK\n');
      vfs.mkdir('/ro', { recursive: true });
      vfs.writeFile('/ro/spec.txt', 'immutable\n');
      vfs.writeFile('/input.txt', 'alpha\nbeta\ngamma\n');

      const audit = new MemoryAuditLog();
      const host = createWasiHost({
        vfs,
        policy: {
          rules: [
            { prefix: '/secrets', access: 'deny' },
            { prefix: '/ro', access: 'ro' },
          ],
        },
        onAudit: audit.sink,
      });
      host.commandBus.register('host-echo', (req) => ({
        exitCode: 0,
        stdout: `from-host:${req.args.join(' ')}\n`,
      }));

      const linux = new WasmOsRuntime(host, {
        mountPath: '/work',
        // Tests exercise the 9p/command bridge, so stay on the bundled base shell:
        // the default Debian image is a ~74 MiB one-time download.
        distro: 'busybox',
        onAudit: audit.sink,
      });

      // Strictly lazy: zero VM booted on construction
      expect(linux.booted).toBe(false);

      try {
        // 1. Real Linux kernel + busybox + direct 9p read/write on SqliteVfs
        const res = await linux.exec(`
          uname -s
          cat /work/input.txt | wc -l
          echo "written-by-linux" > /work/from-linux.txt
          host-echo hello-from-os
          cat /work/secrets/api.key 2>/dev/null || echo "DENY_OK"
          echo "bad" > /work/ro/spec.txt 2>/dev/null || echo "RO_OK"
        `);

        expect(linux.booted).toBe(true);
        expect(res.exitCode).toBe(0);
        expect(res.stdout).toContain('Linux\n');
        expect(res.stdout).toContain('3\n');
        expect(res.stdout).toContain('from-host:hello-from-os\n');
        expect(res.stdout).toContain('DENY_OK\n');
        expect(res.stdout).toContain('RO_OK\n');
        expect(res.stdout).not.toContain('DO_NOT_LEAK');

        // Mutations made inside Linux are immediately visible in SqliteVfs!
        expect(vfs.readTextFile('/from-linux.txt')).toBe('written-by-linux\n');
        expect(vfs.readTextFile('/ro/spec.txt')).toBe('immutable\n');

        // 2. Timeout SIGKILL + atomic SQLite VFS rollback
        vfs.writeFile('/state.txt', 'clean\n');
        await expect(
          linux.exec('echo dirty > /work/state.txt; sleep 30', {
            timeoutMs: 300,
            atomic: true,
          })
        ).rejects.toThrow(HostTimeoutError);

        expect(vfs.readTextFile('/state.txt')).toBe('clean\n');
        expect(audit.byKind('exec.timeout')).toHaveLength(1);
        expect(audit.byKind('tool.call')).toHaveLength(1);

        // 3. 9p cache coherency after external VFS rollback (re-creating a previously cached filename)
        const snap = vfs.snapshot('before-tar');
        vfs.writeFile('/a.txt', 'alpha\n');
        const tar1 = await linux.exec('tar -cf archive.tar a.txt && tar -tf archive.tar');
        expect(tar1.exitCode).toBe(0);
        expect(tar1.stdout.trim()).toBe('a.txt');

        vfs.rollback(snap.id);
        vfs.writeFile('/b.txt', 'beta\n');
        const tar2 = await linux.exec('tar -cf archive.tar b.txt && tar -tf archive.tar');
        expect(tar2.exitCode).toBe(0);
        expect(tar2.stdout.trim()).toBe('b.txt');
      } finally {
        await linux.stop();
        expect(linux.booted).toBe(false);
      }
    },
    30_000
  );

  // Opt-in: downloads the ~74 MiB Debian image once. Run with `NANOCELL_TEST_OS_IMAGE=1`.
  it.runIf(supportsOs && Boolean(process.env.NANOCELL_TEST_OS_IMAGE))(
    'ships the default Debian userland with a real curl and apt',
    async () => {
      using vfs = new SqliteVfs();
      const host = createWasiHost({ vfs });
      const linux = new WasmOsRuntime(host, {
        mountPath: '/work',
        distro: 'debian',
        persist: false,
        network: false,
      });
      try {
        const res = await linux.exec(`
          curl --version | head -n 1
          cat /etc/debian_version
          command -v apt-get
          command -v git
        `);
        expect(res.exitCode).toBe(0);
        expect(res.stdout).toMatch(/^curl \d+\.\d+/m);
        expect(res.stdout).toContain('/usr/bin/apt-get');
        // `git` itself is apt-installed on first use; the shim must be on PATH.
        expect(res.stdout).toContain('/usr/local/bin/git');
      } finally {
        await linux.stop();
      }
    },
    180_000
  );
});
