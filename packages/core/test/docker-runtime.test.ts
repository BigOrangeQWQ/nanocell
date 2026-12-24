import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import { createNanocell } from '../src/index.js';
import {
  DockerRuntime,
  buildDockerCreateArgs,
  buildDockerExecArgs,
  isDockerAvailable,
} from '../src/os-sandbox/docker-runtime.js';

function isDockerDaemonReachable(): boolean {
  if (process.env.NANOCELL_TEST_DOCKER !== '1') return false;
  if (!isDockerAvailable()) return false;
  try {
    const res = spawnSync('docker', ['info'], {
      stdio: 'ignore',
      timeout: 3000,
    });
    return res.status === 0;
  } catch {
    return false;
  }
}

const hasLiveDocker = isDockerDaemonReachable();

describe('OS Sandbox Docker Sidecar Runtime', () => {
  it('builds hardened docker create args with cap-drop, pids/mem/cpu limits, network toggle, and deny masking', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nc-docker-unit-'));
    try {
      const secretFile = path.join(tmpDir, 'secret.env');
      const secretDir = path.join(tmpDir, 'private');
      const roSubdir = path.join(tmpDir, 'readonly');
      fs.writeFileSync(secretFile, 'KEY=secret\n');
      fs.mkdirSync(secretDir);
      fs.mkdirSync(roSubdir);

      const args = buildDockerCreateArgs({
        image: 'debian:bookworm-slim',
        cellId: 'test-cell-1',
        hostWorkDir: tmpDir,
        mountPath: '/work',
        network: false,
        memory: '256m',
        cpus: '1.5',
        pidsLimit: 128,
        readOnlyPaths: ['/opt/ref', roSubdir],
        writablePaths: ['/var/cache/work'],
        denyPaths: [secretFile, secretDir],
        bridgeBinHostDir: '/tmp/nc-bus-456/bin',
        bridgeSocketHostDir: '/tmp/nc-bus-456/sock',
      });

      expect(args[0]).toBe('create');
      expect(args).toContain('--init');
      expect(args).toContain('--cap-drop=ALL');
      expect(args).toContain('--security-opt=no-new-privileges');
      expect(args).toContain('--network=none');
      expect(args).toContain('256m');
      expect(args).toContain('1.5');
      expect(args).toContain('128');
      expect(args).toContain('nanocell.managed=1');
      expect(args).toContain('nanocell.cell=test-cell-1');
      expect(args).toContain(`${tmpDir}:/work:rw`);
      expect(args).toContain(`${roSubdir}:/work/readonly:ro`);
      expect(args).toContain('/dev/null:/work/secret.env:ro');
      expect(args).toContain('--mount');
      expect(args).toContain('type=tmpfs,destination=/work/private');
      expect(args).toContain('/tmp/nc-bus-456/bin:/run/nanocell-bus/bin:ro');
      expect(args).toContain('/tmp/nc-bus-456/sock:/run/nanocell-bus/sock:rw');
      expect(args.slice(-3)).toEqual(['debian:bookworm-slim', 'sleep', 'infinity']);

      // Online mode omits --network=none
      const onlineArgs = buildDockerCreateArgs({
        image: 'alpine:3.20',
        cellId: 'test-cell-2',
        hostWorkDir: tmpDir,
        mountPath: '/work',
        network: true,
        memory: '512m',
        cpus: '2',
        pidsLimit: 256,
      });
      expect(onlineArgs).not.toContain('--network=none');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('builds docker exec args with cwd, env, and command argv', () => {
    const args = buildDockerExecArgs({
      containerId: 'deadbeef1234',
      cwd: '/work/sub',
      env: { FOO: 'bar', BAZ: '1' },
      commandArgv: ['/bin/sh', '-c', 'echo hi'],
    });
    expect(args).toEqual([
      'exec',
      '-i',
      '-w',
      '/work/sub',
      '-e',
      'FOO=bar',
      '-e',
      'BAZ=1',
      'deadbeef1234',
      '/bin/sh',
      '-c',
      'echo hi',
    ]);
  });

  it('can be injected explicitly via os.factory without enabling multi-backend routing by default', async () => {
    expect(isDockerAvailable('/nonexistent/path/to/docker-binary')).toBe(false);

    await using dockerCell = createNanocell({
      os: {
        factory: (host, opts) =>
          new DockerRuntime(host, {
            image: 'alpine:3.20',
            mountPath: opts.mountPath,
            vfsBasePrefix: opts.vfsBasePrefix,
            network: false,
            onAudit: opts.onAudit,
          }),
      },
    });
    expect(dockerCell.os.available).toBe(true);
    const osSandbox = await dockerCell.os.runtime();
    expect(osSandbox).toBeInstanceOf(DockerRuntime);
    expect(osSandbox.booted).toBe(false);
  });

  it.runIf(hasLiveDocker)(
    'executes commands inside a live Docker sidecar container with VFS sync and cleanup',
    async () => {
      await using cell = createNanocell({
        os: {
          factory: (host, opts) =>
            new DockerRuntime(host, {
              image: 'alpine:3.20',
              mountPath: opts.mountPath,
              vfsBasePrefix: opts.vfsBasePrefix,
              network: false,
              onAudit: opts.onAudit,
            }),
        },
      }).seedFiles({ 'hello.txt': 'from-nanocell-docker\n' });
      const res = await cell.exec('cat hello.txt && echo created-in-docker > out.txt', {
        runtime: 'os',
        timeoutMs: 30_000,
      });
      expect(res.runtime).toBe('os');
      expect(res.exitCode).toBe(0);
      expect(res.stdout).toContain('from-nanocell-docker\n');
      expect(cell.fs.readTextFile('out.txt')).toBe('created-in-docker\n');
    },
    60_000
  );
});
