import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../dist/cli.js');
const supportsOsSandbox = Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10) >= 24;

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function runCli(
  args: string[],
  opts: { cwd?: string; env?: Record<string, string>; input?: string | Buffer } = {}
) {
  // Intentionally invoke plain `node dist/cli.js` WITHOUT `--experimental-wasm-jspi`
  // to prove transparent JSPI auto-bootstrap works for global `npm install -g` users!
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd: opts.cwd,
    env: {
      ...process.env,
      // Keep the CLI suite offline: use unkernel's bundled base shell instead of the
      // default Debian image download (the Debian default is opt-in via NANOCELL_TEST_OS_IMAGE).
      NANOCELL_OS_DISTRO: 'busybox',
      ...opts.env,
    },
    input: opts.input,
    encoding: 'utf8',
    timeout: 25_000,
  });
}

describe('nanocell simplified 5-command CLI (exec / mount / unmount / pull / swap)', () => {
  it('runs exec across Core Sandbox (ts/py/bash) and OS Sandbox (unkernel), persists VFS state, and rejects removed subcommands', () => {
    const fakeHome = makeTempDir('nanocell-cli-home-');
    const hostCwd = makeTempDir('nanocell-cli-cwd-');
    try {
      fs.writeFileSync(path.join(hostCwd, 'host-only.txt'), 'do-not-auto-mount\n');
      const env = { NANOCELL_HOME: fakeHome };

      // 1. Removed subcommands fail cleanly with exit 2
      for (const removed of ['info', 'js', 'py', 'linux', 'trust', 'untrust']) {
        const r = runCli([removed], { cwd: hostCwd, env });
        expect(r.status).toBe(2);
        expect(r.stderr).toContain(`Unknown subcommand: ${removed}`);
      }

      // 2. CWD is never auto-mounted
      const noAutoMount = runCli(
        ['exec', '--no-os', 'test ! -f /work/host-only.txt && echo ISOLATED'],
        { cwd: hostCwd, env }
      );
      expect(noAutoMount.status).toBe(0);
      expect(noAutoMount.stdout.trim()).toBe('ISOLATED');

      // 3. Core Sandbox TypeScript execution via `exec --runtime ts`
      const jsRes = runCli(
        [
          'exec',
          '--runtime',
          'ts',
          '--json',
          'const n: number = 21 * 2; console.log("ok"); fs.writeFile("/work/from-js.txt", String(n)); return n;',
        ],
        { env }
      );
      expect(jsRes.status).toBe(0);
      const jsJson = JSON.parse(jsRes.stdout);
      expect(jsJson.sandbox).toBe('default');
      expect(jsJson.runtime).toBe('ts');
      expect(jsJson.value).toBe(42);
      expect(jsJson.stdout).toBe('ok\n');

      // 4. Core Sandbox Python execution via `exec --runtime py` (sees file written in previous `exec`!)
      const pyRes = runCli(
        [
          'exec',
          '--runtime',
          'py',
          '--json',
          'from pathlib import Path; v = int(Path("/work/from-js.txt").read_text()); print("hi-py"); v + sum(x * x for x in range(5))',
        ],
        { env }
      );
      expect(pyRes.status).toBe(0);
      const pyJson = JSON.parse(pyRes.stdout);
      expect(pyJson.runtime).toBe('py');
      expect(pyJson.value).toBe(72);
      expect(pyJson.stdout).toBe('hi-py\n');

      // 5. Core Sandbox Bash + WASI toolbox pipeline + shell-triggered `node` & `python3`
      const bashRes = runCli(
        [
          'exec',
          '--no-os',
          '--json',
          `printf "b\\na\\nb\\n" | sort | uniq -c | awk '{print $1 ":" $2}'; node -p "6*7"; python3 -c "print(6*7)"`,
        ],
        { env }
      );
      expect(bashRes.status).toBe(0);
      const bashJson = JSON.parse(bashRes.stdout);
      expect(bashJson.runtime).toBe('bash');
      expect(bashJson.stdout).toBe('1:a\n2:b\n42\n42\n');

      // 6. OS Sandbox unkernel Wasm-Linux via `exec --runtime os` (auto-bootstraps JSPI on Node 24+)
      if (supportsOsSandbox) {
        const osRes = runCli(['exec', '--runtime', 'os', 'uname -s'], { env });
        expect(osRes.status).toBe(0);
        expect(osRes.stdout.trim()).toBe('Linux');
      }

      // 7. Core Sandbox only mode (`--no-os`): disables OS Sandbox cleanly
      const noOsRes = runCli(['exec', '--no-os', '--runtime', 'os', 'uname -s'], { env });
      expect(noOsRes.status).toBe(1);
      expect(noOsRes.stderr).toContain('disabled');
    } finally {
      fs.rmSync(fakeHome, { recursive: true, force: true });
      fs.rmSync(hostCwd, { recursive: true, force: true });
    }
  }, 30_000);

  it('supports mount, unmount, pull (extract / --diff / --commit), and swap (--fresh / named sandboxes)', () => {
    const fakeHome = makeTempDir('nanocell-cli-store-');
    const repoDir = makeTempDir('nanocell-cli-repo-');
    const docsDir = makeTempDir('nanocell-cli-docs-');
    const outDir = makeTempDir('nanocell-cli-out-');
    try {
      fs.writeFileSync(path.join(repoDir, 'msg.txt'), 'before\n');
      fs.writeFileSync(path.join(repoDir, 'obsolete.txt'), 'delete-me\n');
      fs.writeFileSync(path.join(repoDir, '.env'), 'SECRET=hidden\n');
      fs.writeFileSync(path.join(docsDir, 'guide.md'), '# Guide\n');

      const env = { NANOCELL_HOME: fakeHome };

      // 1. Mount repoDir at default `/work` (CoW) and docsDir at `/mnt/docs` (ro)
      const m1 = runCli(['mount', repoDir, '--json'], { env });
      expect(m1.status).toBe(0);
      expect(JSON.parse(m1.stdout)).toMatchObject({
        sandbox: 'default',
        guestPath: '/work',
        mode: 'cow',
      });

      const m2 = runCli(['mount', docsDir, '/mnt/docs', '--ro', '--json'], { env });
      expect(m2.status).toBe(0);
      expect(JSON.parse(m2.stdout)).toMatchObject({
        guestPath: '/mnt/docs',
        mode: 'ro',
      });

      const listMounts = runCli(['mount', '--json'], { env });
      expect(listMounts.status).toBe(0);
      expect(JSON.parse(listMounts.stdout).mounts).toHaveLength(2);

      // 2. Edit inside CoW mount & verify RO mount blocks writes; write artifacts in root VFS
      const editRes = runCli(
        [
          'exec',
          '--no-os',
          `
            cat /mnt/docs/guide.md
            echo nope > /mnt/docs/guide.md 2>/dev/null; echo "RO_RC=$?"
            echo after > /work/msg.txt
            echo fresh > /work/new.txt
            rm /work/obsolete.txt
          `,
        ],
        { env }
      );
      expect(editRes.status).toBe(0);
      expect(editRes.stdout).toContain('# Guide');
      expect(editRes.stdout).toContain('RO_RC=1');

      const artRes = runCli(
        [
          'exec',
          '--no-os',
          '--cwd',
          '/',
          `
            mkdir -p /artifacts/nested
            echo art1 > /artifacts/a.txt
            echo art2 > /artifacts/nested/b.txt
          `,
        ],
        { env }
      );
      expect(artRes.status).toBe(0);

      // Host repo is completely untouched until `pull --commit`
      expect(fs.readFileSync(path.join(repoDir, 'msg.txt'), 'utf8')).toBe('before\n');
      expect(fs.existsSync(path.join(repoDir, 'obsolete.txt'))).toBe(true);
      expect(fs.existsSync(path.join(repoDir, 'new.txt'))).toBe(false);

      // 3. `pull --diff` shows persisted CoW changes across CLI invocations
      const diffRes = runCli(['pull', '--diff', '--json'], { env });
      expect(diffRes.status).toBe(0);
      const diffPayload = JSON.parse(diffRes.stdout);
      expect(diffPayload.mounts).toHaveLength(1);
      expect(
        diffPayload.mounts[0].changes.map((d: { kind: string; path: string }) => `${d.kind}:${d.path}`).sort()
      ).toEqual(['added:/new.txt', 'deleted:/obsolete.txt', 'modified:/msg.txt']);

      // 4. `pull <guest> <dest>` extracts both a single file and a recursive directory to host
      const pullFile = runCli(
        ['pull', '/work/new.txt', path.join(outDir, 'pulled.txt'), '--json'],
        { env }
      );
      expect(pullFile.status).toBe(0);
      expect(JSON.parse(pullFile.stdout).files).toBe(1);
      expect(fs.readFileSync(path.join(outDir, 'pulled.txt'), 'utf8')).toBe('fresh\n');

      const pullDir = runCli(
        ['pull', '/artifacts', path.join(outDir, 'exported-artifacts'), '--json'],
        { env }
      );
      expect(pullDir.status).toBe(0);
      expect(JSON.parse(pullDir.stdout).files).toBe(2);
      expect(
        fs.readFileSync(path.join(outDir, 'exported-artifacts', 'a.txt'), 'utf8')
      ).toBe('art1\n');
      expect(
        fs.readFileSync(path.join(outDir, 'exported-artifacts', 'nested', 'b.txt'), 'utf8')
      ).toBe('art2\n');

      // 5. `pull --commit` writes staged CoW changes back to host and clears diff
      const commitRes = runCli(['pull', '--commit', '--json'], { env });
      expect(commitRes.status).toBe(0);
      expect(JSON.parse(commitRes.stdout).committed[0]).toMatchObject({
        guestPath: '/work',
        added: 1,
        modified: 1,
        deleted: 1,
      });
      expect(fs.readFileSync(path.join(repoDir, 'msg.txt'), 'utf8')).toBe('after\n');
      expect(fs.readFileSync(path.join(repoDir, 'new.txt'), 'utf8')).toBe('fresh\n');
      expect(fs.existsSync(path.join(repoDir, 'obsolete.txt'))).toBe(false);

      const diffAfter = runCli(['pull', '--diff', '--json'], { env });
      expect(diffAfter.status).toBe(0);
      expect(JSON.parse(diffAfter.stdout).mounts[0].changes).toEqual([]);

      // 6. `unmount` removes mount cleanly
      const um = runCli(['unmount', '/mnt/docs', '--json'], { env });
      expect(um.status).toBe(0);
      expect(JSON.parse(um.stdout).removed).toBe(true);
      const afterUm = runCli(
        ['exec', '--no-os', 'cat /mnt/docs/guide.md 2>/dev/null; echo "RC=$?"'],
        { env }
      );
      expect(afterUm.stdout).toContain('RC=1');

      // 7. `swap <name>` switches to an isolated sandbox; `swap --fresh` wipes state
      const sw2 = runCli(['swap', 'task2', '--json'], { env });
      expect(sw2.status).toBe(0);
      expect(JSON.parse(sw2.stdout).sandbox).toBe('task2');

      const task2Check = runCli(
        ['exec', '--no-os', 'test ! -f /artifacts/a.txt && echo FRESH_TASK2 > /work/t2.txt && cat /work/t2.txt'],
        { env }
      );
      expect(task2Check.status).toBe(0);
      expect(task2Check.stdout.trim()).toBe('FRESH_TASK2');

      // `swap --list` shows both sandboxes with `task2` active
      const listSb = runCli(['swap', '--list', '--json'], { env });
      expect(listSb.status).toBe(0);
      const sbList = JSON.parse(listSb.stdout) as Array<{ name: string; active: boolean }>;
      expect(sbList.find((s) => s.name === 'task2')?.active).toBe(true);
      expect(sbList.find((s) => s.name === 'default')?.active).toBe(false);

      // `swap --fresh` wipes current active sandbox (`task2`)
      const freshRes = runCli(['swap', '--fresh', '--json'], { env });
      expect(freshRes.status).toBe(0);
      expect(JSON.parse(freshRes.stdout)).toMatchObject({ sandbox: 'task2', fresh: true });
      const afterFresh = runCli(
        ['exec', '--no-os', 'test ! -f /work/t2.txt && echo WIPED_OK'],
        { env }
      );
      expect(afterFresh.status).toBe(0);
      expect(afterFresh.stdout.trim()).toBe('WIPED_OK');

      // Switching back to `default` preserves its state; `swap --rm task2` deletes task2
      expect(runCli(['swap', 'default'], { env }).status).toBe(0);
      const defaultStillHasArtifacts = runCli(['exec', '--no-os', 'cat /artifacts/a.txt'], { env });
      expect(defaultStillHasArtifacts.status).toBe(0);
      expect(defaultStillHasArtifacts.stdout.trim()).toBe('art1');

      const rmSb = runCli(['swap', '--rm', 'task2', '--json'], { env });
      expect(rmSb.status).toBe(0);
      expect(JSON.parse(rmSb.stdout)).toMatchObject({ name: 'task2', deleted: true, active: 'default' });
    } finally {
      fs.rmSync(fakeHome, { recursive: true, force: true });
      fs.rmSync(repoDir, { recursive: true, force: true });
      fs.rmSync(docsDir, { recursive: true, force: true });
      fs.rmSync(outDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('supports host pipes: stdin data, stdin script, pull to stdout (-), and streaming EPIPE abort', () => {
    const fakeHome = makeTempDir('nanocell-cli-pipe-');
    try {
      const env = { NANOCELL_HOME: fakeHome };

      // 1. Host stdin piped as data into Core Sandbox Bash, JS, and Python
      const bashPipe = runCli(['exec', '--no-os', 'sort | uniq -c | awk \'{print $1 ":" $2}\''], {
        env,
        input: 'b\na\nb\n',
      });
      expect(bashPipe.status).toBe(0);
      expect(bashPipe.stdout).toBe('1:a\n2:b\n');

      const jsPipe = runCli(
        ['exec', '--runtime', 'ts', 'console.log(JSON.parse(stdin).x * 2)'],
        { env, input: '{"x":21}' }
      );
      expect(jsPipe.status).toBe(0);
      expect(jsPipe.stdout.trim()).toBe('42');

      const pyPipe = runCli(
        ['exec', '--runtime', 'py', 'print(sum(int(x) for x in stdin_text.split(",")))'],
        { env, input: '10,20,12' }
      );
      expect(pyPipe.status).toBe(0);
      expect(pyPipe.stdout.trim()).toBe('42');

      // 2. Host binary stdin written into sandbox VFS and streamed back out with `pull <path> -`
      const binPayload = Buffer.from([0x00, 0x01, 0x02, 0xfe, 0xff, 0x42]);
      const pushBin = spawnSync(
        process.execPath,
        [CLI_PATH, 'exec', '--no-os', 'cat > /work/blob.bin'],
        { env: { ...process.env, ...env }, input: binPayload, timeout: 15_000 }
      );
      expect(pushBin.status).toBe(0);

      const pullBin = spawnSync(
        process.execPath,
        [CLI_PATH, 'pull', '/work/blob.bin', '-'],
        { env: { ...process.env, ...env }, timeout: 15_000 }
      );
      expect(pullBin.status).toBe(0);
      expect(Buffer.compare(pullBin.stdout, binPayload)).toBe(0);

      // 3. Script piped via stdin (no script arg and explicit `-`)
      const scriptStdin = runCli(['exec', '--no-os'], {
        env,
        input: 'echo piped-script-ok > /work/ps.txt\ncat /work/ps.txt\n',
      });
      expect(scriptStdin.status).toBe(0);
      expect(scriptStdin.stdout.trim()).toBe('piped-script-ok');

      const dashScript = runCli(['exec', '--no-os', '-'], {
        env,
        input: 'echo dash-script-ok\n',
      });
      expect(dashScript.status).toBe(0);
      expect(dashScript.stdout.trim()).toBe('dash-script-ok');

      // 4. Streaming stdout -> host `head -n 3` aborts cleanly on EPIPE without hanging
      if (process.platform !== 'win32') {
        const hostPipe = spawnSync(
          'sh',
          [
            '-c',
            `"${process.execPath}" "${CLI_PATH}" exec --no-os 'yes stream-pipe-ok' | head -n 3`,
          ],
          { env: { ...process.env, ...env }, encoding: 'utf8', timeout: 10_000 }
        );
        expect(hostPipe.status).toBe(0);
        expect(hostPipe.stdout).toBe('stream-pipe-ok\nstream-pipe-ok\nstream-pipe-ok\n');
      }

      // 5. `-f` / `--file` executes host .sh, .ts, and .py files (auto-inferring runtime + accepting piped stdin)
      const scriptsDir = makeTempDir('nanocell-cli-scripts-');
      try {
        const shFile = path.join(scriptsDir, 'job.sh');
        const tsFile = path.join(scriptsDir, 'calc.ts');
        const pyFile = path.join(scriptsDir, 'sum.py');
        fs.writeFileSync(shFile, 'tr a-z A-Z\n');
        fs.writeFileSync(
          tsFile,
          'const data: { n: number } = JSON.parse(stdin); console.log(data.n * 3); return data.n * 3;\n'
        );
        fs.writeFileSync(
          pyFile,
          'nums = [int(x) for x in stdin_text.strip().split(",")]\nprint(sum(nums))\nsum(nums)\n'
        );

        const shRun = runCli(['exec', '--no-os', '-f', shFile], { env, input: 'hello-file\n' });
        expect(shRun.status).toBe(0);
        expect(shRun.stdout).toBe('HELLO-FILE\n');

        const tsRun = runCli(['exec', '-f', tsFile, '--json'], { env, input: '{"n":14}' });
        expect(tsRun.status).toBe(0);
        expect(JSON.parse(tsRun.stdout)).toMatchObject({ runtime: 'ts', value: 42, stdout: '42\n' });

        const pyRun = runCli(['exec', '--file', pyFile, '--json'], { env, input: '10,12,20\n' });
        expect(pyRun.status).toBe(0);
        expect(JSON.parse(pyRun.stdout)).toMatchObject({ runtime: 'py', value: 42, stdout: '42\n' });

        // Missing file & conflict with inline script fail cleanly
        const missingRes = runCli(['exec', '-f', path.join(scriptsDir, 'nope.sh')], { env });
        expect(missingRes.status).toBe(1);
        expect(missingRes.stderr).toContain('does not exist');

        const conflictRes = runCli(['exec', '-f', shFile, 'echo extra'], { env });
        expect(conflictRes.status).toBe(1);
        expect(conflictRes.stderr).toContain('Cannot specify both');
      } finally {
        fs.rmSync(scriptsDir, { recursive: true, force: true });
      }
    } finally {
      fs.rmSync(fakeHome, { recursive: true, force: true });
    }
  }, 30_000);

  it('validates unknown flags, numeric options, NANOCELL_NO_OS, and -f/--runtime precedence', () => {
    const fakeHome = makeTempDir('nanocell-cli-edges-');
    const scriptsDir = makeTempDir('nanocell-cli-ext-');
    try {
      const env = { NANOCELL_HOME: fakeHome };

      // 1. Unknown flags and retired flags fail fast instead of being executed as script text
      const unknownFlag = runCli(['exec', '--no-l3', 'echo hi'], { env });
      expect(unknownFlag.status).toBe(1);
      expect(unknownFlag.stderr).toContain('Unknown option: --no-l3');

      // 2. Invalid --timeout / --mem / --cwd values fail fast
      expect(runCli(['exec', '--timeout', 'abc', 'echo hi'], { env }).status).toBe(1);
      expect(runCli(['exec', '--timeout', '-5', 'echo hi'], { env }).status).toBe(1);
      expect(runCli(['exec', '--mem', '0', 'echo hi'], { env }).status).toBe(1);
      expect(runCli(['exec', '--cwd'], { env }).status).toBe(1);

      // 3. NANOCELL_NO_OS=1 disables OS Sandbox
      const noOsEnv = runCli(['exec', '--runtime', 'os', 'uname -s'], {
        env: { ...env, NANOCELL_NO_OS: '1' },
      });
      expect(noOsEnv.status).toBe(1);
      expect(noOsEnv.stderr).toContain('disabled');

      // 4. `-f` supports `.tsx` auto-inference and respects explicit `--runtime ts` / `--runtime js`
      const tsxFile = path.join(scriptsDir, 'view.tsx');
      const jsWithTsSyntax = path.join(scriptsDir, 'typed.js');
      const tsAsJs = path.join(scriptsDir, 'plain.ts');
      fs.writeFileSync(tsxFile, 'const x: number = 21; return x * 2;\n');
      fs.writeFileSync(jsWithTsSyntax, 'const n: number = 19; return n + 23;\n');
      fs.writeFileSync(tsAsJs, 'return 6 * 7;\n');

      const tsxRun = runCli(['exec', '--no-os', '-f', tsxFile, '--json'], { env });
      expect(tsxRun.status, tsxRun.stderr).toBe(0);
      expect(JSON.parse(tsxRun.stdout)).toMatchObject({ runtime: 'ts', value: 42 });

      const overrideToTs = runCli(
        ['exec', '--no-os', '-f', jsWithTsSyntax, '--runtime', 'ts', '--json'],
        { env }
      );
      expect(overrideToTs.status, overrideToTs.stderr).toBe(0);
      expect(JSON.parse(overrideToTs.stdout)).toMatchObject({ runtime: 'ts', value: 42 });

      const overrideToJs = runCli(
        ['exec', '--no-os', '-f', tsAsJs, '--runtime', 'js', '--json'],
        { env }
      );
      expect(overrideToJs.status, overrideToJs.stderr).toBe(0);
      expect(JSON.parse(overrideToJs.stdout)).toMatchObject({ runtime: 'js', value: 42 });
    } finally {
      fs.rmSync(scriptsDir, { recursive: true, force: true });
      fs.rmSync(fakeHome, { recursive: true, force: true });
    }
  }, 30_000);
});
