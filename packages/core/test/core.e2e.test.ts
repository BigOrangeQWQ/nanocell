import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import { HostTimeoutError, L3UnavailableError, createNanocell } from '../src/index.js';

const supportsL3 =
  Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10) >= 24 &&
  'Suspending' in WebAssembly;

describe('@nanocell/core End-to-End (L1 QuickJS + L2 Brush/RIIR + L3 unkernel)', () => {
  it.runIf(supportsL3)(
    'collaborates seamlessly across L1 -> L2 -> L3 on identical /work/* paths and shared HostCommandBus',
    async () => {
      await using cell = createNanocell();

      // Register ONE host tool usable identically across L1, L2, and L3!
      cell.registerTool('sign-tag', (req) => ({
        exitCode: 0,
        stdout: `SIG[${req.args.join('-')}]\n`,
      }));

      // 1. L1 (QuickJS TS): generate structured data + invoke HostCommandBus
      const l1 = await cell.exec(
        `
        interface Record { item: string; score: number }
        const rows: Record[] = [
          { item: 'zeta', score: 10 },
          { item: 'alpha', score: 95 },
          { item: 'alpha', score: 88 },
          { item: 'beta', score: 70 },
        ];
        const sig = await tools.call('sign-tag', ['L1']);
        fs.writeFile('/work/raw.json', JSON.stringify({ sig: sig.stdout.trim(), rows }));
        return rows.length;
        `,
        { tier: 'l1' }
      );
      expect(l1.tier).toBe('l1');
      expect(l1.exitCode).toBe(0);
      expect(l1.value).toBe(4);
      // L3 VM must STILL be dormant after L1
      expect(cell.l3Booted).toBe(false);

      // 2. L2 (Brush + RIIR jq/sort/uniq/awk + HostCommandBus): stays on L2 (`tier: 'auto'`)
      const l2 = await cell.exec(`
        jq -r '.rows[] | select(.score >= 70) | .item' /work/raw.json | sort | uniq -c | awk '{print $1 ":" $2}' > /work/top.txt
        sign-tag L2 >> /work/top.txt
        cat /work/top.txt
      `);
      expect(l2.tier).toBe('l2');
      expect(l2.exitCode).toBe(0);
      expect(l2.stdout).toBe('2:alpha\n1:beta\nSIG[L2]\n');
      // Still zero L3 VM boot for fast L2 RIIR commands!
      expect(cell.l3Booted).toBe(false);

      // 3. L3 (unkernel real Wasm-Linux): auto-routed because of `tar`!
      // Reads /work/top.txt, archives it with real Linux tar+gzip, extracts it, and invokes `sign-tag`!
      const l3 = await cell.exec(`
        uname -s
        tar -czf /work/bundle.tar.gz -C /work top.txt
        mkdir -p /work/extracted
        tar -xzf /work/bundle.tar.gz -C /work/extracted
        cat /work/extracted/top.txt
        sign-tag L3
      `);
      expect(l3.tier).toBe('l3');
      expect(cell.l3Booted).toBe(true);
      expect(l3.exitCode).toBe(0);
      expect(l3.stdout).toContain('Linux\n');
      expect(l3.stdout).toContain('2:alpha\n1:beta\nSIG[L2]\n');
      expect(l3.stdout).toContain('SIG[L3]\n');

      // 4. Back in VFS / cell.fs: artifacts created inside Linux are immediately visible in SQLite VFS
      expect(cell.fs.exists('bundle.tar.gz')).toBe(true);
      expect(cell.fs.stat('bundle.tar.gz').size).toBeGreaterThan(20);
      expect(cell.fs.readTextFile('extracted/top.txt')).toBe('2:alpha\n1:beta\nSIG[L2]\n');
      expect(cell.audit.byKind('tool.call')).toHaveLength(3);
    },
    30_000
  );

  it('triggers L1 QuickJS (`node`/`qjs`) and L1 Monty (`python3`) directly inside bash pipelines without booting L3', async () => {
    await using cell = createNanocell({
      policy: {
        rules: [{ prefix: '/work/secrets', access: 'deny' }],
      },
      files: {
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
      },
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

    expect(res.tier).toBe('l2');
    expect(cell.l3Booted).toBe(false);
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

  it.runIf(supportsL3)(
    'escalates unknown L2 commands automatically to L3 when tier is auto',
    async () => {
      await using cell = createNanocell();
      // `busybox` is not registered in L2 RIIR toolbox and not in static regex -> L2 returns 127 -> auto-escalates to L3!
      const res = await cell.exec('busybox echo escalated-ok');
      expect(res.exitCode).toBe(0);
      expect(res.tier).toBe('l3');
      expect(res.escalatedFrom).toBe('l2');
      expect(res.stdout.trim()).toBe('escalated-ok');
    },
    30_000
  );

  it.runIf(supportsL3)(
    'enforces identical PolicyVfs rules and atomic timeout rollback across L1, L2, and L3',
    async () => {
      await using cell = createNanocell({
        policy: {
          rules: [
            { prefix: '/work/secrets', access: 'deny' },
            { prefix: '/work/ro', access: 'ro' },
          ],
        },
        files: {
          'secrets/key.txt': 'SUPER_SECRET\n',
          'ro/spec.txt': 'v1\n',
          'state.txt': 'clean\n',
        },
      });

      // Policy blocked identically in L1
      const l1Pol = await cell.exec(
        `
        let deny = false, ro = false;
        try { fs.readFile('/work/secrets/key.txt'); } catch { deny = true; }
        try { fs.writeFile('/work/ro/spec.txt', 'x'); } catch { ro = true; }
        return { deny, ro };
        `,
        { tier: 'l1' }
      );
      expect(l1Pol.value).toEqual({ deny: true, ro: true });

      // Policy blocked identically in L2
      const l2Pol = await cell.exec(
        `
        cat /work/secrets/key.txt 2>/dev/null || echo "L2_DENY"
        echo bad > /work/ro/spec.txt 2>/dev/null || echo "L2_RO"
        `,
        { tier: 'l2' }
      );
      expect(l2Pol.stdout).toContain('L2_DENY');
      expect(l2Pol.stdout).toContain('L2_RO');
      expect(l2Pol.stdout).not.toContain('SUPER_SECRET');

      // Policy blocked identically in L3
      const l3Pol = await cell.exec(
        `
        cat /work/secrets/key.txt 2>/dev/null || echo "L3_DENY"
        echo bad > /work/ro/spec.txt 2>/dev/null || echo "L3_RO"
        `,
        { tier: 'l3' }
      );
      expect(l3Pol.stdout).toContain('L3_DENY');
      expect(l3Pol.stdout).toContain('L3_RO');
      expect(l3Pol.stdout).not.toContain('SUPER_SECRET');

      // Atomic rollback on timeout in L1, L2, and L3
      await expect(
        cell.exec(`fs.writeFile('/work/state.txt', 'l1-dirty'); while (true) {}`, {
          tier: 'l1',
          timeoutMs: 60,
          atomic: true,
        })
      ).rejects.toThrow(HostTimeoutError);
      expect(cell.fs.readTextFile('state.txt')).toBe('clean\n');

      await expect(
        cell.exec('echo l2-dirty > /work/state.txt; sleep 3600', {
          tier: 'l2',
          timeoutMs: 80,
          atomic: true,
        })
      ).rejects.toThrow(HostTimeoutError);
      expect(cell.fs.readTextFile('state.txt')).toBe('clean\n');

      await expect(
        cell.exec('echo l3-dirty > /work/state.txt; sleep 30', {
          tier: 'l3',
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

      // Edit with L1 QuickJS, then mutate with L2 Brush
      await cell.execJs(`
        const cfg = JSON.parse(fs.readFile('/work/config.json'));
        cfg.env = 'prod';
        fs.writeFile('/work/config.json', JSON.stringify(cfg) + '\\n');
      `);
      const l2 = await cell.execBash(`
        rm /work/obsolete.txt
        echo "generated" > /work/out.txt
        jq -r .env /work/config.json
      `);
      expect(l2.exitCode).toBe(0);
      expect(l2.stdout.trim()).toBe('prod');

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

  it('supports minimal deployment without L3 (`l3: false` or uninstalled `@nanocell/runtime-wasm-os`)', async () => {
    // 1. Explicit runtime opt-out: `l3: false`
    await using minimal = createNanocell({ l3: false });
    expect(minimal.l3Available).toBe(false);
    expect(minimal.l3Booted).toBe(false);

    // L1 JS/TS, L1 Python, and L2 Bash + RIIR all work normally
    const jsRes = await minimal.execJs('return 6 * 7;');
    expect(jsRes.value).toBe(42);
    const pyRes = await minimal.execPy('sum([10, 20, 12])');
    expect(pyRes.value).toBe(42);

    // Heuristic L3 commands (like `uname`) stay on L2 instead of trying to boot unkernel
    const autoUname = await minimal.exec('uname -s; echo still-l2');
    expect(autoUname.tier).toBe('l2');
    expect(autoUname.stdout).toContain('still-l2\n');
    expect(minimal.l3Booted).toBe(false);

    // Pure-Rust WASI `find`, `tar -czf/-xzf`, and `strings` run natively on L2 without L3!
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
    expect(findTar.tier).toBe('l2');
    expect(findTar.exitCode).toBe(0);
    expect(findTar.stdout).toBe('/work/sub/hello.txt\nwasm-strings-ok\nhello-tar-find\n');
    expect(minimal.l3Booted).toBe(false);

    // Unknown commands return L2's exit 127 directly without attempting L3 escalation
    const missingCmd = await minimal.exec('busybox echo nope');
    expect(missingCmd.tier).toBe('l2');
    expect(missingCmd.exitCode).toBe(127);
    expect(missingCmd.escalatedFrom).toBeUndefined();
    expect(minimal.l3Booted).toBe(false);

    // Explicit L3 requests fail fast with typed `L3UnavailableError` (`disabled`)
    await expect(minimal.exec('uname -s', { tier: 'l3' })).rejects.toMatchObject({
      name: 'L3UnavailableError',
      reason: 'disabled',
    });
    await expect(minimal.execLinux('uname -s')).rejects.toBeInstanceOf(L3UnavailableError);

    // 2. Simulating a minimal npm install where `@nanocell/runtime-wasm-os` is not installed
    await using noPkg = createNanocell({
      l3: { moduleSpecifier: '@nanocell/not-installed-runtime-wasm-os' },
    });
    expect(noPkg.l3Available).toBe(false);
    const l2Only = await noPkg.exec('printf "b\\na\\n" | sort');
    expect(l2Only.tier).toBe('l2');
    expect(l2Only.stdout).toBe('a\nb\n');

    await expect(noPkg.execLinux('uname -s')).rejects.toMatchObject({
      name: 'L3UnavailableError',
      reason: 'not-installed',
    });
  });

  it('provides virtual /dev/* devices, custom host devices, and streaming <(...)/(>(...)) process substitution on L2 without L3', async () => {
    await using cell = createNanocell({
      l3: false,
      deviceOptions: { randomSeed: 42 },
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

    expect(res.tier).toBe('l2');
    expect(cell.l3Booted).toBe(false);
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

  it('supports advanced L2 Bash pipes (coproc, exec 3> >(), builtin loop SIGPIPE, xargs, gzip/gunzip/zcat) without L3', async () => {
    await using cell = createNanocell({ l3: false });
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

    expect(res.tier).toBe('l2');
    expect(cell.l3Booted).toBe(false);
    expect(res.exitCode).toBe(0);
    expect(res.stdout).toContain('===SIGPIPE===\nloop-x\nloop-x\nloop-x\nPS=141 0\n');
    expect(res.stdout).toContain('===COPROC===\nHELLO-COPROC\n');
    expect(res.stdout).toContain('===EXEC_PSUB===\nHELLO-EXEC-PSUB\n');
    expect(res.stdout).toContain('===XARGS===\na b.txt\nc.txt\nTAG(x)\nTAG(y)\nTAG(z)\n');
    expect(res.stdout).not.toContain('NEVER_PRINTED');
    expect(res.stdout).toContain('===GZIP===\ncompressed-pipe-ok\nfile-gz-ok\nfile-gz-ok\n');
  });

  it('runs a full agent workflow using seedFiles, cell.fs, cell.mount({ ro }), cell.atomic(), L1 JS/Py, and L2 pipes', async () => {
    const refDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-e2e-ref-'));
    try {
      fs.writeFileSync(path.join(refDir, 'weights.json'), '{"alpha":3,"beta":5}\n');

      await using cell = createNanocell({
        l3: false,
        policy: {
          rules: [
            { prefix: '/work/ro', access: 'ro' },
            { prefix: '/work/private', access: 'deny' },
          ],
        },
        files: {
          'ro/schema.json': '{"version":1}\n',
          'private/token.txt': 'HOST_ONLY_TOKEN\n',
        },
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

      // Successful multi-step atomic workflow combining L1 Py + L1 JS + L2 Bash + gzip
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

        const sh = await tx.execBash(`
          gzip -k /work/report.json
          zcat /work/report.json.gz | jq -r '"v=" + (.v|tostring) + ",sum=" + (.sum|tostring)'
        `);
        expect(sh.exitCode).toBe(0);
        return sh.stdout.trim();
      });

      expect(summary).toBe('v=1,sum=29');
      expect(cell.fs.exists('report.json.gz')).toBe(true);

      // Failed atomic transaction rolls back changes across L1 + L2 cleanly
      await expect(
        cell.atomic(async (tx) => {
          tx.fs.writeFile('report.json', '{"corrupted":true}\n');
          await tx.execBash('rm /work/report.json.gz');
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

  it.runIf(supportsL3)(
    'rolls back partial VFS writes on L1 Monty/QuickJS unsupported features and handles real L3 fallback gracefully',
    async () => {
      await using cell = createNanocell({
        files: { 'checkpoint.txt': 'clean\n' },
      });

      // Monty hits ModuleNotFoundError on `import sqlite3` after mutating /work/checkpoint.txt.
      // Nanocell rolls back the partial write before escalating to L3 (and if the minimal L3 image
      // has no python3 binary, cleanly preserves the original Monty error without leaving dirty VFS state).
      const pyRes = await cell.exec(
        `from pathlib import Path\nPath('/work/checkpoint.txt').write_text('dirty')\nimport sqlite3\n`,
        { tier: 'py' }
      );
      expect(cell.fs.readTextFile('checkpoint.txt')).toBe('clean\n');
      expect(cell.l3Booted).toBe(true);
      if (pyRes.tier === 'l3') {
        expect(pyRes.escalatedFrom).toBe('py');
        expect(pyRes.exitCode).toBe(0);
      } else {
        expect(pyRes.tier).toBe('py');
        expect(pyRes.exitCode).toBe(1);
        expect(pyRes.error).toContain('ModuleNotFoundError');
      }

      // QuickJS hits Node global `process` after mutating /work/checkpoint.txt -> rolled back cleanly.
      const jsRes = await cell.exec(
        `fs.writeFile('/work/checkpoint.txt', 'dirty'); return process.version;`,
        { tier: 'l1' }
      );
      expect(cell.fs.readTextFile('checkpoint.txt')).toBe('clean\n');
      if (jsRes.tier === 'l3') {
        expect(jsRes.escalatedFrom).toBe('l1');
        expect(jsRes.exitCode).toBe(0);
      } else {
        expect(jsRes.tier).toBe('l1');
        expect(jsRes.exitCode).toBe(1);
        expect(jsRes.error).toContain('process');
      }
    },
    30_000
  );
});
