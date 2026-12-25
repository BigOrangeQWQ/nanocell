import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import { createNanocell, selectShellRuntime } from '../src/index.js';

// Keep the default suite fast and hermetic on unkernel's bundled base shell;
// Debian-specific checks below run when `NANOCELL_TEST_OS_IMAGE=1`.
process.env.NANOCELL_OS_DISTRO = 'busybox';

const supportsOsSandbox =
  Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10) >= 24 &&
  'Suspending' in WebAssembly;

describe('Core Sandbox <-> OS Sandbox (unkernel) Seamlessness & Consistency', () => {
  it('routes shell scripts by command position without false-positive OS boots on quotes, comments, args, heredocs, or custom /dev/* devices', async () => {
    // Arguments, quoted strings, comments, and heredoc bodies containing OS command names stay on Core Sandbox ('bash')
    expect(selectShellRuntime('echo "free memory"', 'auto', { osAvailable: true })).toBe('bash');
    expect(selectShellRuntime('grep -i make README.md', 'auto', { osAvailable: true })).toBe('bash');
    expect(selectShellRuntime('echo "my ip is 1.2.3.4"', 'auto', { osAvailable: true })).toBe('bash');
    expect(selectShellRuntime('echo "ping pong"', 'auto', { osAvailable: true })).toBe('bash');
    expect(selectShellRuntime('echo "git commit -m hi"', 'auto', { osAvailable: true })).toBe('bash');
    expect(selectShellRuntime('# apt-get install git\necho ok', 'auto', { osAvailable: true })).toBe('bash');
    expect(
      selectShellRuntime('cat <<EOF\nuname -a\nmount /dev/sda\nEOF', 'auto', { osAvailable: true })
    ).toBe('bash');
    expect(
      selectShellRuntime('cat /dev/greeting', 'auto', {
        osAvailable: true,
        customDevicePaths: ['/dev/greeting'],
      })
    ).toBe('bash');

    // Actual command-position OS commands and kernel paths still route to OS Sandbox ('os')
    expect(selectShellRuntime('FOO=1 uname -s', 'auto', { osAvailable: true })).toBe('os');
    expect(selectShellRuntime('echo "$(uname -s)"', 'auto', { osAvailable: true })).toBe('os');
    expect(selectShellRuntime('if true; then ps; fi', 'auto', { osAvailable: true })).toBe('os');
    expect(selectShellRuntime('env -u FOO free -m', 'auto', { osAvailable: true })).toBe('os');
    expect(selectShellRuntime('git -C /work/repo commit -m "hi"', 'auto', { osAvailable: true })).toBe('os');
    expect(selectShellRuntime('cat /proc/cpuinfo', 'auto', { osAvailable: true })).toBe('os');
    expect(selectShellRuntime('cat /dev/loop0', 'auto', { osAvailable: true })).toBe('os');

    // End-to-end: custom /dev device & quoted OS keywords never wake up OS Sandbox VM
    await using cell = createNanocell();
    cell.registerDevice('/dev/greeting', {
      type: 'character-device',
      open() {
        return {
          type: 'character-device',
          read: () => new TextEncoder().encode('CUSTOM_DEV_OK\n'),
        };
      },
    });
    const res = await cell.exec(`
      echo "free memory and ping and make"
      cat /dev/greeting
    `);
    expect(res.runtime).toBe('bash');
    expect(cell.os.booted).toBe(false);
    expect(res.exitCode).toBe(0);
    expect(res.stdout).toContain('free memory and ping and make\n');
    expect(res.stdout).toContain('CUSTOM_DEV_OK\n');
  });

  it.runIf(supportsOsSandbox)(
    'mirrors homeDir, skills, dynamic host/memory mounts, non-work VFS dirs, and live nanocell-mount seamlessly between Core Sandbox and unkernel',
    async () => {
      const refDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nc-os-ref-'));
      const dynDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nc-os-dyn-'));
      const skillsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nc-os-skills-'));
      const subDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nc-os-sub-'));
      try {
        fs.writeFileSync(path.join(refDir, 'weights.txt'), 'ref-v1\n');
        fs.writeFileSync(path.join(dynDir, 'live.txt'), 'live-mount-ok\n');
        fs.mkdirSync(path.join(skillsDir, 'demo'), { recursive: true });
        fs.writeFileSync(path.join(skillsDir, 'demo', 'SKILL.md'), '# Demo Skill\n');
        fs.writeFileSync(path.join(subDir, 'nested.txt'), 'nested-sub-ok\n');

        await using cell = createNanocell({
          homeDir: '/home/agent',
          mountApproval: async () => ({ approved: true, mode: 'ro' }),
        })
          .skills({ hostDir: skillsDir, ro: true })
          .mount(refDir, '/mnt/ref', { ro: true })
          .mount(subDir, '/work/sub', { ro: true })
          .mountMemory('/cache');

        // Seed files across homeDir, memory mount, and custom top-level VFS directory via Core Sandbox
        const coreRes = await cell.exec(`
          echo "home-note" > "$HOME/note.txt"
          echo "cache-v1" > /cache/item.txt
          mkdir -p /workspace2
          echo "ws2-v1" > /workspace2/data.txt
          echo "HOME=$HOME"
          cat "$HOME/.agents/skills/demo/SKILL.md"
          cat /mnt/ref/weights.txt
        `);
        expect(coreRes.runtime).toBe('bash');
        expect(coreRes.exitCode).toBe(0);
        expect(coreRes.stdout).toContain('HOME=/home/agent\n');

        // 1. OS Sandbox sees the exact same $HOME, skills, host mounts, memory mounts, custom VFS dirs, and nested sub-mounts!
        const osRes = await cell.exec(
          `
          echo "OS_HOME=$HOME"
          cat "$HOME/note.txt"
          cat "$HOME/.agents/skills/demo/SKILL.md"
          cat /mnt/ref/weights.txt
          cat /cache/item.txt
          cat /workspace2/data.txt
          cat /work/sub/nested.txt
          find /work -maxdepth 2 -type f | sort
          echo "from-os" > "$HOME/os-home.txt"
          echo "cache-v2" > /cache/from-os.txt
          `,
          { runtime: 'os' }
        );
        expect(osRes.runtime).toBe('os');
        expect(osRes.exitCode, `stderr: ${osRes.stderr}`).toBe(0);
        expect(osRes.stdout).toContain('OS_HOME=/home/agent\n');
        expect(osRes.stdout).toContain('home-note\n');
        expect(osRes.stdout).toContain('# Demo Skill\n');
        expect(osRes.stdout).toContain('ref-v1\n');
        expect(osRes.stdout).toContain('cache-v1\n');
        expect(osRes.stdout).toContain('ws2-v1\n');
        expect(osRes.stdout).toContain('nested-sub-ok\n');
        expect(osRes.stdout).toContain('/work/sub/nested.txt\n');

        // Mutations made in OS Sandbox under $HOME and /cache are immediately visible in Core Sandbox!
        expect(cell.fs.readTextFile('/home/agent/os-home.txt')).toBe('from-os\n');
        expect(cell.fs.readTextFile('/cache/from-os.txt')).toBe('cache-v2\n');

        // 2. Dynamic mount via `nanocell-mount` INSIDE the running OS Sandbox is visible on the very next line!
        const liveMountRes = await cell.exec(
          `
          nanocell-mount "${dynDir}" /mnt/live
          cat /mnt/live/live.txt
          `,
          { runtime: 'os' }
        );
        expect(liveMountRes.exitCode, `stderr: ${liveMountRes.stderr}`).toBe(0);
        expect(liveMountRes.stdout).toContain('live-mount-ok\n');

        // 3. Unmounting from Nanocell removes the mount from the live OS Sandbox VM!
        cell.unmount('/mnt/live');
        const afterUnmount = await cell.exec('cat /mnt/live/live.txt 2>/dev/null || echo UNMOUNTED', {
          runtime: 'os',
        });
        expect(afterUnmount.exitCode).toBe(0);
        expect(afterUnmount.stdout.trim()).toBe('UNMOUNTED');
      } finally {
        fs.rmSync(refDir, { recursive: true, force: true });
        fs.rmSync(dynDir, { recursive: true, force: true });
        fs.rmSync(skillsDir, { recursive: true, force: true });
        fs.rmSync(subDir, { recursive: true, force: true });
      }
    },
    30_000
  );

  it.runIf(supportsOsSandbox)(
    'aligns positional args, PATH /run/kw/bin preservation, streaming chunks, and policyOverride across Core and OS Sandbox',
    async () => {
      await using cell = createNanocell().seedFiles({
        'public.txt': 'public-v1\n',
        'secret/token.txt': 'TOP_SECRET\n',
      });
      cell.registerTool('host-ping', (req) => ({
        exitCode: 0,
        stdout: `PING:${req.args.join(',')}\n`,
      }));

      // 1. Positional args (`$1`, `$2`) match between Core Sandbox and OS Sandbox
      const bashArgs = await cell.exec('printf "%s|%s" "$1" "$2"', {
        runtime: 'bash',
        args: ['alpha', 'beta'],
      });
      const osArgs = await cell.exec('printf "%s|%s" "$1" "$2"', {
        runtime: 'os',
        args: ['alpha', 'beta'],
      });
      expect(bashArgs.stdout).toBe('alpha|beta');
      expect(osArgs.stdout).toBe('alpha|beta');

      // 2. Overriding PATH still preserves `/run/kw/bin` so HostCommandBus tools work in OS Sandbox
      const customPathRes = await cell.exec('host-ping ok', {
        runtime: 'os',
        env: { PATH: '/usr/local/bin:/usr/bin:/bin' },
      });
      expect(customPathRes.exitCode, `stderr: ${customPathRes.stderr}`).toBe(0);
      expect(customPathRes.stdout).toBe('PING:ok\n');

      // 3. Live onStdoutChunk / onStderrChunk streaming forwarded through cell.exec({ runtime: 'os' })
      const outChunks: string[] = [];
      const errChunks: string[] = [];
      const streamRes = await cell.exec('echo "stream-out" && echo "stream-err" >&2', {
        runtime: 'os',
        onStdoutChunk: (c) => outChunks.push(new TextDecoder().decode(c)),
        onStderrChunk: (c) => errChunks.push(new TextDecoder().decode(c)),
      });
      expect(streamRes.exitCode).toBe(0);
      expect(outChunks.join('')).toBe('stream-out\n');
      expect(errChunks.join('')).toBe('stream-err\n');

      // 4. Scoped policyOverride + Core Sandbox VFS mutations stay strictly coherent across calls
      const scoped = cell.withPolicy({
        rules: [{ prefix: '/work/secret', access: 'deny' }],
      });
      const deniedInOs = await scoped.exec('uname -s; cat /work/secret/token.txt 2>/dev/null || echo SCOPED_DENY', {
        fallbackToOs: true,
      });
      expect(deniedInOs.runtime).toBe('os');
      expect(deniedInOs.stdout).toContain('SCOPED_DENY');
      expect(deniedInOs.stdout).not.toContain('TOP_SECRET');

      // Mutate file in Core Sandbox after OS Sandbox read it -> OS Sandbox must see fresh bytes
      const osBefore = await cell.exec('cat /work/public.txt', { runtime: 'os' });
      expect(osBefore.stdout).toBe('public-v1\n');
      await cell.exec('echo "public-v2" > /work/public.txt', { runtime: 'bash' });
      const osAfter = await cell.exec('cat /work/public.txt', { runtime: 'os' });
      expect(osAfter.stdout).toBe('public-v2\n');
    },
    30_000
  );

  it.runIf(supportsOsSandbox)(
    'rolls back partial OS Sandbox mutations if escalated interpreter/tool is missing in OS Sandbox',
    async () => {
      await using cell = createNanocell().seedFiles({ 'state.txt': 'clean\n' });
      // Core Sandbox runs `echo dirty > state.txt` then Monty fails with ModuleNotFoundError ->
      // escalates to busybox OS Sandbox where `echo dirty > state.txt` runs AGAIN before `python3` returns 127!
      // Both primary AND failed OS mutations MUST be rolled back so `state.txt` stays `clean\n`.
      const res = await cell.exec('echo dirty > /work/state.txt && python3 -c "import sqlite3"');
      expect(res.runtime).toBe('bash');
      expect(res.exitCode).not.toBe(0);
      expect(cell.fs.readTextFile('state.txt')).toBe('clean\n');
    },
    30_000
  );

  // Exercises the real Debian OS Sandbox userland (uid=1000 default user, /bin/bash, root drop_caches).
  it.runIf(supportsOsSandbox && Boolean(process.env.NANOCELL_TEST_OS_IMAGE))(
    'runs Debian OS Sandbox with /bin/bash dialect parity and root-privileged 9p cache invalidation',
    async () => {
      await using cell = createNanocell({
        os: { distro: 'debian', persist: false, network: false },
      }).seedFiles({
        'data.txt': 'v1\n',
        'secret/key.txt': 'DEBIAN_SECRET\n',
      });

      // 1. Bashisms (`set -o pipefail`, `[[ ... ]]`, arrays) work identically on Debian OS Sandbox!
      const bashismRes = await cell.exec(
        `
        set -o pipefail
        arr=(one two three)
        [[ "\${#arr[@]}" -eq 3 ]] && echo "BASH_OK:\${arr[1]}:$1"
        cat /work/data.txt
        `,
        { runtime: 'os', args: ['arg1'] }
      );
      expect(bashismRes.exitCode, `stderr: ${bashismRes.stderr}`).toBe(0);
      expect(bashismRes.stdout).toContain('BASH_OK:two:arg1\n');
      expect(bashismRes.stdout).toContain('v1\n');

      // 2. Core Sandbox mutates `/work/data.txt` -> Debian (running as uid=1000) MUST flush 9p caches as root and see `v2`!
      await cell.exec('echo "v2" > /work/data.txt', { runtime: 'bash' });
      const freshRes = await cell.exec('cat /work/data.txt', { runtime: 'os' });
      expect(freshRes.exitCode).toBe(0);
      expect(freshRes.stdout).toBe('v2\n');

      // 3. Policy switch on Debian must invalidate cached dentry/page cache for previously read files!
      const beforePolicy = await cell.exec('cat /work/secret/key.txt', { runtime: 'os' });
      expect(beforePolicy.stdout).toBe('DEBIAN_SECRET\n');

      const scoped = cell.withPolicy({
        rules: [{ prefix: '/work/secret', access: 'deny' }],
      });
      const deniedInDebian = await scoped.exec(
        'uname -s; cat /work/secret/key.txt 2>/dev/null || echo DEBIAN_POLICY_DENIED',
        { fallbackToOs: true }
      );
      expect(deniedInDebian.runtime).toBe('os');
      expect(deniedInDebian.stdout).toContain('DEBIAN_POLICY_DENIED\n');
      expect(deniedInDebian.stdout).not.toContain('DEBIAN_SECRET');
    },
    180_000
  );
});
