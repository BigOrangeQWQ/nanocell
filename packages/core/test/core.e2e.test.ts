import { execFileSync } from 'node:child_process';
import * as http from 'node:http';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  HostTimeoutError,
  MemoryVfs,
  OsSandboxUnavailableError,
  createNanocell,
  resolveOsSandboxBackend,
  selectShellRuntime,
} from '../src/index.js';

// Keep the suite hermetic and fast: OS Sandbox tests run on unkernel's bundled base shell instead of
// downloading the default ~74 MiB Debian image. The Debian default is covered by
// `NANOCELL_TEST_OS_IMAGE=1` (see @nanocell/runtime-wasm-os tests).
process.env.NANOCELL_OS_DISTRO = 'busybox';

const supportsOsSandbox =
  Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10) >= 24 &&
  'Suspending' in WebAssembly;

describe('@nanocell/core End-to-End (Core Sandbox + OS Sandbox)', () => {
  it.runIf(supportsOsSandbox)(
    'collaborates seamlessly across Core Sandbox (PTC + Bash/WASI) -> OS Sandbox (HostCommandBus) on identical /work/* paths',
    async () => {
      await using cell = createNanocell();

      // Structured Core Sandbox PTC tool for QuickJS/Monty + Shell CLI tool on HostCommandBus for Bash/OS!
      cell.ptc.register({
        name: 'sign_tag',
        description: 'Sign a runtime tag structurally',
        parameters: {
          type: 'object',
          properties: { tag: { type: 'string' } },
          required: ['tag'],
        },
        execute: ({ tag }: { tag: string }) => ({ sig: `SIG[${tag}]` }),
      });
      cell.registerTool('sign-tag', (req) => ({
        exitCode: 0,
        stdout: `SIG[${req.args.join('-')}]\n`,
      }));

      // 1. Core Sandbox QuickJS TS: generate structured data + invoke PTC
      const tsRes = await cell.exec(
        `
        interface Record { item: string; score: number }
        const rows: Record[] = [
          { item: 'zeta', score: 10 },
          { item: 'alpha', score: 95 },
          { item: 'alpha', score: 88 },
          { item: 'beta', score: 70 },
        ];
        const sig = await ptc.sign_tag({ tag: 'TS' });
        fs.writeFile('/work/raw.json', JSON.stringify({ sig: (sig.data as { sig: string }).sig, rows }));
        return rows.length;
        `,
        { runtime: 'ts' }
      );
      expect(tsRes.runtime).toBe('ts');
      expect(tsRes.exitCode).toBe(0);
      expect(tsRes.value).toBe(4);
      // OS Sandbox VM must STILL be dormant after QuickJS
      expect(cell.os.booted).toBe(false);

      // 2. Core Sandbox Bash + WASI toolbox + HostCommandBus: stays in Core Sandbox (`runtime: 'auto'`)
      const bashRes = await cell.exec(`
        jq -r '.rows[] | select(.score >= 70) | .item' /work/raw.json | sort | uniq -c | awk '{print $1 ":" $2}' > /work/top.txt
        sign-tag BASH >> /work/top.txt
        cat /work/top.txt
      `);
      expect(bashRes.runtime).toBe('bash');
      expect(bashRes.exitCode).toBe(0);
      expect(bashRes.stdout).toBe('2:alpha\n1:beta\nSIG[BASH]\n');
      // Still zero OS Sandbox VM boot for fast Core Sandbox commands!
      expect(cell.os.booted).toBe(false);

      // 3. OS Sandbox (unkernel real Wasm-Linux): auto-routed because of `uname`!
      // Reads /work/top.txt, archives it with real Linux tar+gzip, extracts it, and invokes `sign-tag`!
      const osRes = await cell.exec(`
        uname -s
        tar -czf /work/bundle.tar.gz -C /work top.txt
        mkdir -p /work/extracted
        tar -xzf /work/bundle.tar.gz -C /work/extracted
        cat /work/extracted/top.txt
        sign-tag OS
      `);
      expect(osRes.runtime).toBe('os');
      expect(cell.os.booted).toBe(true);
      expect(osRes.exitCode).toBe(0);
      expect(osRes.stdout).toContain('Linux\n');
      expect(osRes.stdout).toContain('2:alpha\n1:beta\nSIG[BASH]\n');
      expect(osRes.stdout).toContain('SIG[OS]\n');

      // 4. Back in VFS / cell.fs: artifacts created inside Linux are immediately visible in SQLite VFS
      expect(cell.fs.exists('bundle.tar.gz')).toBe(true);
      expect(cell.fs.stat('bundle.tar.gz').size).toBeGreaterThan(20);
      expect(cell.fs.readTextFile('extracted/top.txt')).toBe('2:alpha\n1:beta\nSIG[BASH]\n');
      expect(cell.audit.byKind('ptc.call')).toHaveLength(1);
      expect(cell.audit.byKind('tool.call')).toHaveLength(2);
    },
    30_000
  );

  it('triggers Core Sandbox QuickJS (`node`/`qjs`) and Monty (`python3`) directly inside bash pipelines without booting OS Sandbox', async () => {
    await using cell = createNanocell({
      policy: {
        rules: [{ prefix: '/work/secrets', access: 'deny' }],
      },
    }).seedFiles({
      'secrets/key.txt': 'NO_LEAK\n',
      'nums.json': '[30, 10, 20]\n',
      'double.ts': `const nums: number[] = JSON.parse(fs.readFile('/work/nums.json'));
for (const n of nums) console.log(n * 2);
`,
      'sum_py.py': `import json
from pathlib import Path
nums = json.loads(Path('/work/nums.json').read_text())
Path('/work/py_sum.txt').write_text(str(sum(nums)))
print(f'py_sum={sum(nums)}')
`,
    });

    const res = await cell.exec(`
      echo "===NODE_E==="
      node -e 'console.log(JSON.stringify({ x: 21 * 2 }))' | jq .x
      echo "===NODE_P==="
      node -p '1 + 2'
      echo "===QJS_TS==="
      qjs /work/double.ts | sort -n
      echo "===NODE_STDIN==="
      printf "hello" | node -e 'console.log(stdin.toUpperCase())'
      echo "===PY_C==="
      python3 -c "import json; print(json.dumps({'ok': True}))" | jq -r .ok
      echo "===PY_FILE==="
      python3 /work/sum_py.py
      echo "===PY_STDIN==="
      printf "1,2,3,4" | python3 -c 'print(sum(int(x) for x in stdin_text.split(",")))'
      echo "===POLICY==="
      node -e 'fs.readFile("/work/secrets/key.txt")' 2>/dev/null || echo "NODE_DENY_OK"
      python3 -c 'from pathlib import Path; Path("/work/secrets/key.txt").read_text()' 2>/dev/null || echo "PY_DENY_OK"
    `);

    expect(res.runtime).toBe('bash');
    expect(cell.os.booted).toBe(false);
    expect(res.exitCode).toBe(0);
    expect(res.stdout).toContain('===NODE_E===\n42\n');
    expect(res.stdout).toContain('===NODE_P===\n3\n');
    expect(res.stdout).toContain('===QJS_TS===\n20\n40\n60\n');
    expect(res.stdout).toContain('===NODE_STDIN===\nHELLO\n');
    expect(res.stdout).toContain('===PY_C===\ntrue\n');
    expect(res.stdout).toContain('===PY_FILE===\npy_sum=60\n');
    expect(res.stdout).toContain('===PY_STDIN===\n10\n');
    expect(res.stdout).toContain('NODE_DENY_OK\n');
    expect(res.stdout).toContain('PY_DENY_OK\n');
    expect(res.stdout).not.toContain('NO_LEAK');
    expect(cell.fs.readTextFile('py_sum.txt')).toBe('60');
  });

  it.runIf(supportsOsSandbox)(
    'escalates unknown Core Sandbox commands automatically to OS Sandbox when runtime is auto',
    async () => {
      await using cell = createNanocell();
      // `busybox` is not registered in the Core Sandbox toolbox and not in static regex -> bash returns 127 -> auto-escalates to OS Sandbox!
      const res = await cell.exec('busybox echo escalated-ok');
      expect(res.exitCode).toBe(0);
      expect(res.runtime).toBe('os');
      expect(res.escalatedFrom).toBe('bash');
      expect(res.stdout.trim()).toBe('escalated-ok');
    },
    30_000
  );

  it.runIf(supportsOsSandbox)(
    'enforces identical PolicyVfs rules and atomic timeout rollback across QuickJS, Bash, and OS Sandbox',
    async () => {
      await using cell = createNanocell({
        policy: {
          rules: [
            { prefix: '/work/secrets', access: 'deny' },
            { prefix: '/work/ro', access: 'ro' },
          ],
        },
      }).seedFiles({
        'secrets/key.txt': 'SUPER_SECRET\n',
        'ro/spec.txt': 'v1\n',
        'state.txt': 'clean\n',
      });

      // Policy blocked identically in QuickJS
      const tsPol = await cell.exec(
        `
        let deny = false, ro = false;
        try { fs.readFile('/work/secrets/key.txt'); } catch { deny = true; }
        try { fs.writeFile('/work/ro/spec.txt', 'x'); } catch { ro = true; }
        return { deny, ro };
        `,
        { runtime: 'ts' }
      );
      expect(tsPol.value).toEqual({ deny: true, ro: true });

      // Policy blocked identically in Bash
      const bashPol = await cell.exec(
        `
        cat /work/secrets/key.txt 2>/dev/null || echo "BASH_DENY"
        echo bad > /work/ro/spec.txt 2>/dev/null || echo "BASH_RO"
        `,
        { runtime: 'bash' }
      );
      expect(bashPol.stdout).toContain('BASH_DENY');
      expect(bashPol.stdout).toContain('BASH_RO');
      expect(bashPol.stdout).not.toContain('SUPER_SECRET');

      // Policy blocked identically in OS Sandbox
      const osPol = await cell.exec(
        `
        cat /work/secrets/key.txt 2>/dev/null || echo "OS_DENY"
        echo bad > /work/ro/spec.txt 2>/dev/null || echo "OS_RO"
        `,
        { runtime: 'os' }
      );
      expect(osPol.stdout).toContain('OS_DENY');
      expect(osPol.stdout).toContain('OS_RO');
      expect(osPol.stdout).not.toContain('SUPER_SECRET');

      // Atomic rollback on timeout in QuickJS, Bash, and OS Sandbox
      await expect(
        cell.exec(`fs.writeFile('/work/state.txt', 'ts-dirty'); while (true) {}`, {
          runtime: 'ts',
          timeoutMs: 60,
          atomic: true,
        })
      ).rejects.toThrow(HostTimeoutError);
      expect(cell.fs.readTextFile('state.txt')).toBe('clean\n');

      await expect(
        cell.exec('echo bash-dirty > /work/state.txt; sleep 3600', {
          runtime: 'bash',
          timeoutMs: 80,
          atomic: true,
        })
      ).rejects.toThrow(HostTimeoutError);
      expect(cell.fs.readTextFile('state.txt')).toBe('clean\n');

      await expect(
        cell.exec('echo os-dirty > /work/state.txt; sleep 30', {
          runtime: 'os',
          timeoutMs: 300,
          atomic: true,
        })
      ).rejects.toThrow(HostTimeoutError);
      expect(cell.fs.readTextFile('state.txt')).toBe('clean\n');

      expect(cell.fs.readTextFile('ro/spec.txt')).toBe('v1\n');
    },
    30_000
  );

  it('mounts real hostDir via CoW OverlayVfs at /work, keeps host clean until explicit commitToHost()', async () => {
    const hostDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-core-overlay-'));
    try {
      fs.writeFileSync(path.join(hostDir, 'config.json'), '{"env":"dev"}\n');
      fs.writeFileSync(path.join(hostDir, 'obsolete.txt'), 'remove\n');

      await using cell = createNanocell({ hostDir });

      // Edit with QuickJS, then mutate with Brush
      await cell.execJs(`
        const cfg = JSON.parse(fs.readFile('/work/config.json'));
        cfg.env = 'prod';
        fs.writeFile('/work/config.json', JSON.stringify(cfg) + '\\n');
      `);
      const bashRes = await cell.exec(`
        rm /work/obsolete.txt
        echo "generated" > /work/out.txt
        jq -r .env /work/config.json
      `);
      expect(bashRes.exitCode).toBe(0);
      expect(bashRes.stdout.trim()).toBe('prod');

      // Real host directory is still completely untouched
      expect(fs.readFileSync(path.join(hostDir, 'config.json'), 'utf8')).toBe('{"env":"dev"}\n');
      expect(fs.existsSync(path.join(hostDir, 'obsolete.txt'))).toBe(true);
      expect(fs.existsSync(path.join(hostDir, 'out.txt'))).toBe(false);

      const diffs = cell.diffFromHost().map((d) => `${d.kind}:${d.path}`);
      expect(diffs).toEqual(['modified:/config.json', 'deleted:/obsolete.txt', 'added:/out.txt']);

      // Explicit commit writes changes safely back to hostDir
      const committed = cell.commitToHost();
      expect(committed).toEqual({ added: 1, modified: 1, deleted: 1 });
      expect(fs.readFileSync(path.join(hostDir, 'config.json'), 'utf8')).toBe('{"env":"prod"}\n');
      expect(fs.existsSync(path.join(hostDir, 'obsolete.txt'))).toBe(false);
      expect(fs.readFileSync(path.join(hostDir, 'out.txt'), 'utf8')).toBe('generated\n');
    } finally {
      fs.rmSync(hostDir, { recursive: true, force: true });
    }
  });

  it('supports Core Sandbox only mode (`os: false` or uninstalled `@nanocell/runtime-wasm-os`)', async () => {
    // 1. Explicit runtime opt-out: `os: false`
    await using minimal = createNanocell({ os: false });
    expect(minimal.os.available).toBe(false);
    expect(minimal.os.booted).toBe(false);

    // Core Sandbox JS/TS, Python, and Bash + WASI toolbox all work normally
    const jsRes = await minimal.execJs('return 6 * 7;');
    expect(jsRes.value).toBe(42);
    const pyRes = await minimal.execPy('sum([10, 20, 12])');
    expect(pyRes.value).toBe(42);

    // Heuristic OS Sandbox commands (like `uname`) stay on Bash instead of trying to boot unkernel
    const autoUname = await minimal.exec('uname -s; echo still-core');
    expect(autoUname.runtime).toBe('bash');
    expect(autoUname.stdout).toContain('still-core\n');
    expect(minimal.os.booted).toBe(false);

    // Pure-Rust WASI `find`, `tar -czf/-xzf`, and `strings` run natively in Core Sandbox without OS Sandbox!
    minimal.vfs.mkdir('/work/sub', { recursive: true });
    minimal.vfs.writeFile('/work/sub/hello.txt', 'hello-tar-find\n');
    minimal.vfs.writeFile(
      '/work/sub/blob.bin',
      new Uint8Array([0x00, 0xff, ...Buffer.from('wasm-strings-ok'), 0x00, 0x01])
    );
    const findTar = await minimal.exec(`
      find /work/sub -name '*.txt' -type f
      strings /work/sub/blob.bin
      tar -czf /work/sub.tar.gz -C /work sub
      rm -rf /work/sub
      tar -xzf /work/sub.tar.gz -C /work
      cat /work/sub/hello.txt
    `);
    expect(findTar.runtime).toBe('bash');
    expect(findTar.exitCode).toBe(0);
    expect(findTar.stdout).toBe('/work/sub/hello.txt\nwasm-strings-ok\nhello-tar-find\n');
    expect(minimal.os.booted).toBe(false);

    // Unknown commands return Bash exit 127 directly without attempting OS Sandbox escalation
    const missingCmd = await minimal.exec('busybox echo nope');
    expect(missingCmd.runtime).toBe('bash');
    expect(missingCmd.exitCode).toBe(127);
    expect(missingCmd.escalatedFrom).toBeUndefined();
    expect(minimal.os.booted).toBe(false);

    // Explicit OS Sandbox requests fail fast with typed `OsSandboxUnavailableError` (`disabled`)
    await expect(minimal.exec('uname -s', { runtime: 'os' })).rejects.toMatchObject({
      name: 'OsSandboxUnavailableError',
      reason: 'disabled',
    });
    await expect(minimal.os.exec('uname -s')).rejects.toBeInstanceOf(OsSandboxUnavailableError);

    // 2. Simulating an npm install where `@nanocell/runtime-wasm-os` is not installed
    await using noPkg = createNanocell({
      os: { moduleSpecifier: '@nanocell/not-installed-runtime-wasm-os' },
    });
    expect(noPkg.os.available).toBe(false);
    const coreOnly = await noPkg.exec('printf "b\\na\\n" | sort');
    expect(coreOnly.runtime).toBe('bash');
    expect(coreOnly.stdout).toBe('a\nb\n');

    await expect(noPkg.os.exec('uname -s')).rejects.toMatchObject({
      name: 'OsSandboxUnavailableError',
      reason: 'not-installed',
    });
  });

  it('provides virtual /dev/* devices, custom host devices, and streaming <(...)/(>(...)) process substitution in Core Sandbox', async () => {
    await using cell = createNanocell({
      os: false,
      runtime: { deviceOptions: { randomSeed: 42 } },
    });

    cell.registerDevice('/dev/greeting', {
      type: 'character-device',
      open() {
        return {
          type: 'character-device',
          read: () => new TextEncoder().encode('HELLO_FROM_DEVFS\n'),
        };
      },
    });

    cell.vfs.writeFile('/work/a.txt', 'b\na\n');
    cell.vfs.writeFile('/work/b.txt', 'a\nb\n');

    const res = await cell.exec(`
      cat /dev/null | wc -c
      head -c 16 /dev/zero | wc -c
      head -c 16 /dev/urandom | base64
      echo hi > /dev/full 2>/dev/null || echo "FULL_ENOSPC"
      cat /dev/tty 2>/dev/null || echo "TTY_ENXIO"
      printf "via-stdin\\n" | cat /dev/stdin
      cat /dev/greeting
      cat <(echo procsub-ok)
      cat <(cat <(echo deep-procsub))
      diff <(sort /work/a.txt) <(sort /work/b.txt) && echo "DIFF_EQUAL"
      cat <(echo in) > >(sed 's/in/OUT/')
    `);

    expect(res.runtime).toBe('bash');
    expect(cell.os.booted).toBe(false);
    expect(res.exitCode).toBe(0);
    expect(res.stdout).toContain('0\n');
    expect(res.stdout).toContain('16\n');
    expect(res.stdout).toContain('lW7rLyYy170D8WayM+PvKA==\n');
    expect(res.stdout).toContain('FULL_ENOSPC\n');
    expect(res.stdout).toContain('TTY_ENXIO\n');
    expect(res.stdout).toContain('via-stdin\n');
    expect(res.stdout).toContain('HELLO_FROM_DEVFS\n');
    expect(res.stdout).toContain('procsub-ok\n');
    expect(res.stdout).toContain('deep-procsub\n');
    expect(res.stdout).toContain('DIFF_EQUAL\n');
    expect(res.stdout).toContain('OUT\n');
  });

  it('supports advanced Core Sandbox Bash pipes (coproc, exec 3> >(), builtin loop SIGPIPE, xargs, gzip/gunzip/zcat)', async () => {
    await using cell = createNanocell({ os: false });
    cell.registerTool('tag', (req) => ({
      exitCode: 0,
      stdout: `TAG(${req.args.join(',')})\n`,
    }));

    const res = await cell.exec(`
      echo "===SIGPIPE==="
      while true; do echo loop-x; done | head -n 3
      echo "PS=\${PIPESTATUS[*]}"

      echo "===COPROC==="
      coproc UPPER { tr a-z A-Z; }
      echo hello-coproc >&"\${UPPER[1]}"
      eval "exec \${UPPER[1]}>&-"
      cat <&"\${UPPER[0]}"

      echo "===EXEC_PSUB==="
      exec 3> >(tr a-z A-Z > /work/psub3.txt)
      echo hello-exec-psub >&3
      exec 3>&-
      sleep 0.05
      cat /work/psub3.txt

      echo "===XARGS==="
      mkdir -p /work/xf
      touch "/work/xf/a b.txt" /work/xf/c.txt
      find /work/xf -type f -print0 | xargs -0 -n 1 basename | sort
      printf "x\\ny\\nz\\n" | xargs -P 3 -I{} tag {} | sort
      printf "" | xargs -r echo NEVER_PRINTED

      echo "===GZIP==="
      echo compressed-pipe-ok | gzip | gunzip
      echo file-gz-ok > /work/g.txt
      gzip -k /work/g.txt
      zcat /work/g.txt.gz
      rm /work/g.txt
      gunzip /work/g.txt.gz
      cat /work/g.txt
    `);

    expect(res.runtime).toBe('bash');
    expect(cell.os.booted).toBe(false);
    expect(res.exitCode).toBe(0);
    expect(res.stdout).toContain('===SIGPIPE===\nloop-x\nloop-x\nloop-x\nPS=141 0\n');
    expect(res.stdout).toContain('===COPROC===\nHELLO-COPROC\n');
    expect(res.stdout).toContain('===EXEC_PSUB===\nHELLO-EXEC-PSUB\n');
    expect(res.stdout).toContain('===XARGS===\na b.txt\nc.txt\nTAG(x)\nTAG(y)\nTAG(z)\n');
    expect(res.stdout).not.toContain('NEVER_PRINTED');
    expect(res.stdout).toContain('===GZIP===\ncompressed-pipe-ok\nfile-gz-ok\nfile-gz-ok\n');
  });

  it('runs a full agent workflow using seedFiles, cell.fs, cell.mount({ ro }), cell.atomic(), JS/Py, and Bash pipes', async () => {
    const refDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-e2e-ref-'));
    try {
      fs.writeFileSync(path.join(refDir, 'weights.json'), '{"alpha":3,"beta":5}\n');

      await using cell = createNanocell({
        os: false,
        policy: {
          rules: [
            { prefix: '/work/ro', access: 'ro' },
            { prefix: '/work/private', access: 'deny' },
          ],
        },
      }).seedFiles({
        'ro/schema.json': '{"version":1}\n',
        'private/token.txt': 'HOST_ONLY_TOKEN\n',
      });

      // Dynamically mount reference data read-only and verify writes are rejected
      cell.mount({ hostDir: refDir, guestPath: '/mnt/ref', ro: true });
      expect(cell.fs.readTextFile('/mnt/ref/weights.json').trim()).toBe('{"alpha":3,"beta":5}');
      expect(cell.fs.exists('private/token.txt')).toBe(false);
      expect(cell.fs.privileged.readTextFile('private/token.txt').trim()).toBe('HOST_ONLY_TOKEN');

      // Seed additional input data via chainable cell.seedFiles
      cell.seedFiles({
        'events.ndjson': '{"k":"alpha","n":2}\n{"k":"beta","n":4}\n{"k":"alpha","n":1}\n',
      });

      // Successful multi-step atomic workflow combining Python + JS + Bash + gzip
      const summary = await cell.atomic(async (tx) => {
        const py = await tx.execPy(`
import json
from pathlib import Path
weights = json.loads(Path('/mnt/ref/weights.json').read_text())
totals = {}
for line in Path('/work/events.ndjson').read_text().splitlines():
    row = json.loads(line)
    totals[row['k']] = totals.get(row['k'], 0) + row['n'] * weights[row['k']]
Path('/work/totals.json').write_text(json.dumps(totals))
totals
`);
        expect(py.exitCode).toBe(0);
        expect(py.value).toEqual({ alpha: 9, beta: 20 });

        const js = await tx.execJs(`
          const totals = JSON.parse(fs.readFile('/work/totals.json'));
          const schema = JSON.parse(fs.readFile('/work/ro/schema.json'));
          const out = { v: schema.version, sum: totals.alpha + totals.beta };
          fs.writeFile('/work/report.json', JSON.stringify(out) + '\\n');
          return out.sum;
        `);
        expect(js.exitCode).toBe(0);
        expect(js.value).toBe(29);

        const sh = await tx.exec(`
          gzip -k /work/report.json
          zcat /work/report.json.gz | jq -r '"v=" + (.v|tostring) + ",sum=" + (.sum|tostring)'
        `);
        expect(sh.exitCode).toBe(0);
        return sh.stdout.trim();
      });

      expect(summary).toBe('v=1,sum=29');
      expect(cell.fs.exists('report.json.gz')).toBe(true);

      // Failed atomic transaction rolls back changes across JS + Bash cleanly
      await expect(
        cell.atomic(async (tx) => {
          tx.fs.writeFile('report.json', '{"corrupted":true}\n');
          await tx.exec('rm /work/report.json.gz');
          throw new Error('simulated-agent-failure');
        })
      ).rejects.toThrow('simulated-agent-failure');

      expect(cell.fs.exists('report.json.gz')).toBe(true);
      expect(JSON.parse(cell.fs.readTextFile('report.json'))).toEqual({ v: 1, sum: 29 });

      cell.unmount('/mnt/ref');
      expect(cell.listMounts()).toEqual([]);
    } finally {
      fs.rmSync(refDir, { recursive: true, force: true });
    }
  });

  it('provides du/df/chmod/tree/file/xxd/zip/unzip/which/sh/bash in Core Sandbox and mounts all Core/OS CLIs in read-only /usr/bin', async () => {
    // 1. Router keeps zip/unzip in Core Sandbox even when OS Sandbox is available
    expect(selectShellRuntime('zip -r out.zip dir && unzip -l out.zip', 'auto', { osAvailable: true })).toBe('bash');

    // 2. Core Sandbox only (`os: false`) mounts Core CLIs in /usr/bin and omits OS-only CLIs
    await using cell = createNanocell({ os: false }).seedFiles({
      'notes.txt': 'hello nanocell\n',
      'sub/data.json': '{"ok":true}\n',
      'run.sh': '#!/bin/sh\necho "FROM_SH:$1"\n',
    });
    cell.registerTool('my-custom-cli', (req) => ({
      exitCode: 0,
      stdout: `CUSTOM:${req.args.join(',')}\n`,
    }));

    const binNames = cell.fs.listDir('/usr/bin').map((e) => e.name);
    for (const expected of [
      'node',
      'qjs',
      'python3',
      'my-custom-cli',
      'du',
      'df',
      'chmod',
      'tree',
      'file',
      'xxd',
      'zip',
      'unzip',
      'which',
      'sh',
      'bash',
      'brush',
      'jq',
      'rg',
      'tar',
      'gzip',
      'curl',
      'git',
    ]) {
      expect(binNames).toContain(expected);
    }
    expect(binNames).not.toContain('apt');
    expect(binNames).not.toContain('ps');

    // Stub metadata identifies backing runtime(s)
    expect(cell.fs.readTextFile('/usr/bin/node')).toContain('# runtime: core');
    expect(cell.fs.readTextFile('/usr/bin/jq')).toContain('# runtime: core');
    expect(cell.fs.readTextFile('/usr/bin/curl')).toContain('# runtime: core');
    expect(cell.fs.readTextFile('/usr/bin/git')).toContain('# runtime: core');
    expect(cell.fs.readTextFile('/usr/bin/python3')).toContain('# runtime: core');
    expect(cell.fs.readTextFile('/usr/bin/my-custom-cli')).toContain('# runtime: core');

    // /usr/bin is strictly read-only and does not pollute snapshot diffs
    expect(() => cell.fs.writeFile('/usr/bin/evil', 'nope')).toThrow();
    const snap = cell.snapshot('before-ops');

    const res = await cell.exec(`
      set -e
      ls /usr/bin | grep -E '^(node|jq|unzip|which|bash|du|df|tree|file|xxd)$' | sort
      which node jq unzip bash my-custom-cli
      command -v jq
      du -sb /work/notes.txt
      df -h /work
      chmod +x /work/run.sh
      tree -L 2 --noreport /work
      file -b --mime-type /work/sub/data.json
      printf 'hi' | xxd -p
      zip -rq /work/pkg.zip notes.txt sub
      unzip -q /work/pkg.zip -d /work/out
      cat /work/out/sub/data.json
      bash -c 'echo "BASH_OK:$1"' _ world
      sh /work/run.sh ok
      my-custom-cli a b
      if touch /usr/bin/nope 2>/dev/null; then echo "WRITABLE_BUG"; exit 1; else echo "RO_OK"; fi
    `);
    expect(res.runtime).toBe('bash');
    expect(res.exitCode).toBe(0);
    expect(res.stdout).toContain('/usr/bin/node\n/usr/bin/jq\n/usr/bin/unzip\n/usr/bin/bash\n/usr/bin/my-custom-cli\n');
    expect(res.stdout).toContain('application/json\n');
    expect(res.stdout).toContain('6869\n');
    expect(res.stdout).toContain('BASH_OK:world\n');
    expect(res.stdout).toContain('FROM_SH:ok\n');
    expect(res.stdout).toContain('CUSTOM:a,b\n');
    expect(res.stdout).toContain('RO_OK\n');

    const diffs = cell.diff(snap.id);
    expect(diffs.some((d) => d.path.startsWith('/usr/bin'))).toBe(false);

    // 3. OS Sandbox enabled sandbox advertises OS distro CLIs in /usr/bin lazily without booting OS Sandbox
    const mockOsFactory = async () => ({
      booted: false,
      exec: async () => ({ exitCode: 0, signal: null, stdout: '', stderr: '', durationMs: 1 }),
      stop: async () => {},
    });
    await using debianCell = createNanocell({
      os: { distro: 'debian', factory: mockOsFactory },
    });
    expect(debianCell.os.booted).toBe(false);
    const debianBins = debianCell.fs.listDir('/usr/bin').map((e) => e.name);
    expect(debianBins).toContain('apt');
    expect(debianBins).toContain('curl');
    expect(debianBins).toContain('git');
    expect(debianBins).toContain('node');
    expect(debianBins).toContain('unzip');
    expect(debianCell.fs.readTextFile('/usr/bin/git')).toContain('# runtime: core, os');
    expect(debianCell.fs.readTextFile('/usr/bin/curl')).toContain('# runtime: core, os');
    expect(debianCell.fs.readTextFile('/usr/bin/apt')).toContain('# runtime: os');
    expect(debianCell.os.booted).toBe(false);

    await using alpineCell = createNanocell({
      os: { distro: 'alpine', factory: mockOsFactory },
    });
    const alpineBins = alpineCell.fs.listDir('/usr/bin').map((e) => e.name);
    expect(alpineBins).toContain('apk');
    expect(alpineBins).toContain('git');
    expect(alpineBins).not.toContain('apt');
    expect(alpineCell.os.booted).toBe(false);
  });

  it('runs curl and read-only git in Core Sandbox and automatically escalates unsupported invocations to OS Sandbox with snapshot rollback', async () => {
    // 1. Router keeps curl and read-only git in Core Sandbox, while routing write/network git directly to OS Sandbox
    expect(selectShellRuntime('curl -s https://example.com', 'auto', { osAvailable: true })).toBe('bash');
    expect(selectShellRuntime('git status -s && git log --oneline', 'auto', { osAvailable: true })).toBe('bash');
    expect(selectShellRuntime('git diff HEAD~1', 'auto', { osAvailable: true })).toBe('bash');
    expect(selectShellRuntime('git grep -n foo && git show-ref --heads && git for-each-ref', 'auto', { osAvailable: true })).toBe('bash');
    expect(selectShellRuntime('git symbolic-ref --short HEAD && git describe --tags --always', 'auto', { osAvailable: true })).toBe('bash');
    expect(selectShellRuntime('git shortlog -sn && git diff-tree --name-only -r HEAD && git merge-base main feat', 'auto', { osAvailable: true })).toBe('bash');
    expect(selectShellRuntime('git merge feat', 'auto', { osAvailable: true })).toBe('os');
    expect(selectShellRuntime('git commit -m "hi"', 'auto', { osAvailable: true })).toBe('os');
    expect(selectShellRuntime('git push origin main', 'auto', { osAvailable: true })).toBe('os');

    // 2. Start a local HTTP server for Core Sandbox curl verification
    const server = http.createServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end(`HELLO_CORE_CURL:${req.method}:${req.url}\n`);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;

    // 3. Create a real temporary git repo so Core Sandbox gitoxide can inspect it and trigger OS fallback
    const gitRepoDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nc-core-git-'));
    const gitEnv = {
      ...process.env,
      GIT_AUTHOR_NAME: 'Tester',
      GIT_AUTHOR_EMAIL: 'tester@example.com',
      GIT_COMMITTER_NAME: 'Tester',
      GIT_COMMITTER_EMAIL: 'tester@example.com',
    };
    execFileSync('git', ['init', '-b', 'main'], { cwd: gitRepoDir, env: gitEnv });
    fs.writeFileSync(path.join(gitRepoDir, 'checkpoint.txt'), 'clean\n');
    execFileSync('git', ['add', 'checkpoint.txt'], { cwd: gitRepoDir, env: gitEnv });
    execFileSync('git', ['commit', '-m', 'init repo'], { cwd: gitRepoDir, env: gitEnv });

    // 4. Create a mock OS Sandbox runtime to verify seamless Core -> OS escalation + VFS rollback
    const osCalls: string[] = [];
    const mockOsFactory = async () => ({
      booted: true,
      exec: async (cmd: string | readonly [string, ...string[]]) => {
        const text = Array.isArray(cmd) ? cmd.join(' ') : String(cmd);
        osCalls.push(text);
        return {
          exitCode: 0,
          signal: null,
          stdout: `OS_HANDLED:${text}\n`,
          stderr: '',
          durationMs: 1,
        };
      },
      stop: async () => {},
    });

    try {
      await using cell = createNanocell({
        hostDir: gitRepoDir,
        os: { factory: mockOsFactory },
      });

      // Normal HTTP GET stays completely in Core Sandbox (0 OS calls!)
      const okCurl = await cell.exec(`curl -s http://127.0.0.1:${port}/ping`, {
        networkPolicy: { blockPrivateNetworks: false },
      });
      expect(okCurl.runtime).toBe('bash');
      expect(okCurl.exitCode).toBe(0);
      expect(okCurl.stdout).toBe('HELLO_CORE_CURL:GET:/ping\n');
      expect(osCalls).toHaveLength(0);

      // Unsupported curl option (--proxy) mutates file first, fails in Core Sandbox, rolls back VFS, and escalates to OS Sandbox!
      const fallbackCurl = await cell.exec(
        `echo dirty > checkpoint.txt && curl --proxy http://127.0.0.1:9999 http://127.0.0.1:${port}/ping`
      );
      expect(fallbackCurl.runtime).toBe('os');
      expect(fallbackCurl.escalatedFrom).toBe('bash');
      expect(fallbackCurl.exitCode).toBe(0);
      expect(fallbackCurl.stdout).toContain('OS_HANDLED:');
      expect(cell.fs.readTextFile('checkpoint.txt')).toBe('clean\n');

      // Read-only git commands stay in Core Sandbox (gitoxide WASI 0.3)
      const gitRead = await cell.exec('git --version && git log --oneline -n 1 && git branch');
      expect(gitRead.runtime).toBe('bash');
      expect(gitRead.exitCode).toBe(0);
      expect(gitRead.stdout).toContain('nanocell-gitoxide');
      expect(gitRead.stdout).toContain('init repo');
      expect(gitRead.stdout).toContain('* main');

      // Unsupported git write-flag (`git branch -d foo` starts in Core Sandbox because `branch` can be read-only)
      // hits sentinel -> rolls back VFS -> automatically escalates to OS Sandbox!
      const fallbackGit = await cell.exec(
        `echo dirty > checkpoint.txt && git branch -d feature-x`
      );
      expect(fallbackGit.runtime).toBe('os');
      expect(fallbackGit.escalatedFrom).toBe('bash');
      expect(fallbackGit.exitCode).toBe(0);
      expect(fallbackGit.stdout).toContain('OS_HANDLED:');
      expect(cell.fs.readTextFile('checkpoint.txt')).toBe('clean\n');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(gitRepoDir, { recursive: true, force: true });
    }
  });

  it.runIf(supportsOsSandbox)(
    'rolls back partial VFS writes on Monty/QuickJS unsupported features and handles real OS Sandbox fallback gracefully',
    async () => {
      await using cell = createNanocell().seedFiles({ 'checkpoint.txt': 'clean\n' });

      // Monty hits ModuleNotFoundError on `import sqlite3` after mutating /work/checkpoint.txt.
      // Nanocell rolls back the partial write before escalating to OS Sandbox (and if the minimal OS image
      // has no python3 binary, cleanly preserves the original Monty error without leaving dirty VFS state).
      const pyRes = await cell.exec(
        `from pathlib import Path\nPath('/work/checkpoint.txt').write_text('dirty')\nimport sqlite3\n`,
        { runtime: 'py' }
      );
      expect(cell.fs.readTextFile('checkpoint.txt')).toBe('clean\n');
      expect(cell.os.booted).toBe(true);
      if (pyRes.runtime === 'os') {
        expect(pyRes.escalatedFrom).toBe('py');
        expect(pyRes.exitCode).toBe(0);
      } else {
        expect(pyRes.runtime).toBe('py');
        expect(pyRes.exitCode).toBe(1);
        expect(pyRes.error).toContain('ModuleNotFoundError');
      }

      // QuickJS hits unsupported Node built-in `node:os` after mutating /work/checkpoint.txt -> rolled back cleanly.
      const jsRes = await cell.exec(
        `fs.writeFile('/work/checkpoint.txt', 'dirty'); return require('node:os').platform();`,
        { runtime: 'ts' }
      );
      expect(cell.fs.readTextFile('checkpoint.txt')).toBe('clean\n');
      if (jsRes.runtime === 'os') {
        expect(jsRes.escalatedFrom).toBe('ts');
        expect(jsRes.exitCode).toBe(0);
      } else {
        expect(jsRes.runtime).toBe('ts');
        expect(jsRes.exitCode).toBe(1);
        expect(jsRes.error).toContain('node:os');
      }
    },
    30_000
  );

  it('validates runtime/os.backend, enforces directive word boundaries, supports runtime js, and preserves defaults on JS VFS fallback', async () => {
    // 1. Router word-boundary checks & invalid runtime/backend rejection
    expect(selectShellRuntime('#!osascript\necho hi', 'auto', { osAvailable: true })).toBe('bash');
    expect(selectShellRuntime('#!coreutils\necho hi', 'auto', { osAvailable: true })).toBe('bash');
    expect(selectShellRuntime('# @runtime osascript\necho hi', 'auto', { osAvailable: true })).toBe('bash');
    expect(selectShellRuntime('#!os\necho hi', 'auto', { osAvailable: true })).toBe('os');
    expect(selectShellRuntime('# @runtime os\necho hi', 'auto', { osAvailable: true })).toBe('os');
    expect(() => selectShellRuntime('echo hi', 'l3' as never)).toThrow(/Invalid runtime/);
    expect(() => resolveOsSandboxBackend('l3' as never)).toThrow(/Invalid OS Sandbox backend/);

    // 2. Explicit `runtime: 'js'` and invalid runtime rejection on `cell.exec`
    await using cell = createNanocell({ os: false });
    const jsRes = await cell.exec('return 20 + 22;', { runtime: 'js' });
    expect(jsRes.runtime).toBe('js');
    expect(jsRes.exitCode).toBe(0);
    expect(jsRes.value).toBe(42);
    await expect(cell.exec('echo hi', { runtime: 'l1' as never })).rejects.toThrow(/Invalid runtime/);

    // 3. Pure-JS VFS fallback forwards `args` and does not let `allowNetwork: undefined` override `os: { network: false }`
    const jsVfs = new MemoryVfs();
    await using jsVfsCell = createNanocell({
      runtime: { vfs: jsVfs },
      os: { network: false },
    });
    const argsRes = await jsVfsCell.exec('printf "%s:%s" "$1" "$2"', {
      runtime: 'bash',
      args: ['alpha', 'beta'],
    });
    expect(argsRes.exitCode).toBe(0);
    expect(argsRes.stdout).toBe('alpha:beta');

    const netRes = await jsVfsCell.exec('curl -sS http://127.0.0.1:1/', {
      runtime: 'bash',
      allowNetwork: undefined,
    });
    expect(netRes.exitCode).not.toBe(0);
    expect(netRes.stderr.toLowerCase()).toMatch(/network|blocked|denied|disabled|connect/);
  });
});
