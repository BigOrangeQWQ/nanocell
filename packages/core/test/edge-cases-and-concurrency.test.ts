import { describe, expect, it } from 'vitest';
import {
  HostAbortedError,
  HostTimeoutError,
  PtcReply,
  VfsError,
  createNanocell,
} from '../src/index.js';

describe('Shebang edge cases (inline, VFS executables, CRLF, stdin, args, concurrency)', () => {
  it(
    'executes inline shebangs for python3, node, tsx, and bash with CRLF, stdin, and special args',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      // 1. CRLF (\r\n) inline python3 shebang with stdin + tricky positional args
      const crlfPy = await cell.exec(
        '#!/usr/bin/env python3\r\nimport json\r\nprint(json.dumps({"stdin": stdin_text.strip(), "args": argv[1:]}))\r\n',
        {
          runtime: 'bash',
          stdin: 'hello-from-stdin\n',
          args: ['simple', 'with spaces', "quote's", '$HOME', 'line1\nline2'],
        }
      );
      expect(crlfPy.exitCode).toBe(0);
      expect(JSON.parse(crlfPy.stdout.trim())).toEqual({
        stdin: 'hello-from-stdin',
        args: ['simple', 'with spaces', "quote's", '$HOME', 'line1\nline2'],
      });

      // 2. Inline tsx & node shebangs with TypeScript syntax + stdin + positional args
      // Note: Node/tsx argv follows Node.js convention (`[prog, scriptPath, ...args]`)
      const tsxRes = await cell.exec(
        '#!/usr/bin/env tsx\nconst items: string[] = argv.slice(2);\nconsole.log(JSON.stringify({ stdin: stdin.trim(), items }));\n',
        { runtime: 'bash', stdin: 'ts-in\n', args: ['a', 'b c'] }
      );
      expect(tsxRes.exitCode).toBe(0);
      expect(JSON.parse(tsxRes.stdout.trim())).toEqual({
        stdin: 'ts-in',
        items: ['a', 'b c'],
      });

      const nodeRes = await cell.exec(
        '#!/usr/bin/env node\nconsole.log(argv.slice(2).join("|"));\n',
        { runtime: 'bash', args: ['x', 'y'] }
      );
      expect(nodeRes.exitCode).toBe(0);
      expect(nodeRes.stdout.trim()).toBe('x|y');

      // 3. Executable VFS scripts with CRLF and LF shebangs chained in a Bash pipeline
      cell.fs.writeFile(
        '/work/step1.py',
        '#!/usr/bin/env python3\r\nfor line in stdin_text.splitlines():\r\n    print(line.upper())\r\n',
        { mode: 0o755 }
      );
      cell.fs.writeFile(
        '/work/step2.ts',
        '#!/usr/bin/env tsx\nconst prefix: string = argv[2] ?? "";\nfor (const line of stdin.trim().split("\\n")) console.log(prefix + line);\n',
        { mode: 0o755 }
      );
      const piped = await cell.exec(
        `printf "alpha\\nbeta\\n" | /work/step1.py | /work/step2.ts "OUT:"`,
        { runtime: 'bash' }
      );
      expect(piped.exitCode).toBe(0);
      expect(piped.stdout).toBe('OUT:ALPHA\nOUT:BETA\n');

      // 4. `mkdir -p /tmp` from `cwd=/work` creates real `/tmp` (never `/work/tmp`)
      expect(cell.fs.exists('/tmp')).toBe(true);
      expect(cell.fs.exists('/work/tmp')).toBe(false);

      // 5. Unknown interpreter shebang fails with exit 127 and cleans up its temp wrapper file
      const unknownInterp = await cell.exec(
        '#!/usr/bin/env no_such_interpreter_xyz\nprint(1)\n',
        { runtime: 'bash' }
      );
      expect(unknownInterp.exitCode).toBe(127);

      const leftovers = cell.fs.exists('/tmp')
        ? cell.fs.listDir('/tmp').filter((e) => e.name.startsWith('nanocell-sb-'))
        : [];
      expect(leftovers).toEqual([]);
    }
  );

  it(
    'runs 8 concurrent inline shebang scripts on the same cell without temp-file collisions or leaks',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      const results = await Promise.all(
        Array.from({ length: 8 }, (_, idx) =>
          cell.exec(
            idx % 2 === 0
              ? `#!/usr/bin/env python3\nprint(f"py:{argv[1]}")\n`
              : `#!/usr/bin/env tsx\nconst id: string = argv[2];\nconsole.log("ts:" + id);\n`,
            { runtime: 'bash', args: [String(idx)] }
          )
        )
      );

      for (let i = 0; i < results.length; i++) {
        expect(results[i]!.exitCode).toBe(0);
        const expected = i % 2 === 0 ? `py:${i}` : `ts:${i}`;
        expect(results[i]!.stdout.trim()).toBe(expected);
      }

      const leftovers = cell.fs.exists('/tmp')
        ? cell.fs.listDir('/tmp').filter((e) => e.name.startsWith('nanocell-sb-'))
        : [];
      expect(leftovers).toEqual([]);
    }
  );
});

describe('Concurrency, multi-cell isolation, PTC backpressure, and scoped PolicyVfs', () => {
  it(
    'handles concurrent mixed-runtime (Bash + QuickJS + Monty) executions on the same cell cleanly',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      const tasks = [
        ...Array.from({ length: 4 }, (_, i) =>
          cell
            .exec(`echo "bash-${i}" > /work/bash_${i}.txt && cat /work/bash_${i}.txt`, {
              runtime: 'bash',
            })
            .then((r) => ({ kind: 'bash', i, exitCode: r.exitCode, out: r.stdout.trim() }))
        ),
        ...Array.from({ length: 4 }, (_, i) =>
          cell
            .execJs(
              `fs.writeFile('/work/js_${i}.txt', 'js-${i}'); return fs.readFile('/work/js_${i}.txt');`
            )
            .then((r) => ({ kind: 'js', i, exitCode: r.exitCode, out: String(r.value) }))
        ),
        ...Array.from({ length: 4 }, (_, i) =>
          cell
            .execPy(
              `from pathlib import Path\nPath('/work/py_${i}.txt').write_text('py-${i}')\nPath('/work/py_${i}.txt').read_text()`
            )
            .then((r) => ({ kind: 'py', i, exitCode: r.exitCode, out: String(r.value) }))
        ),
      ];

      const settled = await Promise.all(tasks);
      for (const item of settled) {
        expect(item.exitCode).toBe(0);
        expect(item.out).toBe(`${item.kind}-${item.i}`);
      }

      // Every file persisted intact into the shared SQLite VFS
      for (let i = 0; i < 4; i++) {
        expect(cell.fs.readTextFile(`/work/bash_${i}.txt`).trim()).toBe(`bash-${i}`);
        expect(cell.fs.readTextFile(`/work/js_${i}.txt`)).toBe(`js-${i}`);
        expect(cell.fs.readTextFile(`/work/py_${i}.txt`)).toBe(`py-${i}`);
      }
    }
  );

  it(
    'enforces maxConcurrentPtc backpressure across concurrent QuickJS, Monty, and Bash interpreter calls',
    { timeout: 60_000 },
    async () => {
      let inFlight = 0;
      let peakInFlight = 0;

      await using cell = createNanocell({
        os: false,
        maxConcurrentPtc: 2,
        ptcTools: [
          {
            name: 'slow_echo',
            description: 'Echoes id after a short delay',
            parameters: {
              type: 'object',
              properties: { id: { type: 'string' } },
              required: ['id'],
            },
            execute: async ({ id }: { id: string }) => {
              inFlight += 1;
              if (inFlight > peakInFlight) peakInFlight = inFlight;
              await new Promise((r) => setTimeout(r, 35));
              inFlight -= 1;
              return { echoed: id };
            },
          },
        ],
      });

      const runs = await Promise.all([
        cell.execJs(`return (await ptc.slow_echo({ id: 'js-0' })).data.echoed;`),
        cell.execJs(`return (await ptc.slow_echo({ id: 'js-1' })).data.echoed;`),
        cell.execPy(`(await ptc.slow_echo(id="py-0"))["data"]["echoed"]`),
        cell.execPy(`(await ptc.slow_echo(id="py-1"))["data"]["echoed"]`),
        cell.exec(`python3 -c 'import ptc; print((await ptc.slow_echo(id="bpy-0"))["data"]["echoed"])'`, {
          runtime: 'bash',
        }),
        cell.exec(`node -e 'console.log((await ptc.slow_echo({ id: "bjs-0" })).data.echoed)'`, {
          runtime: 'bash',
        }),
      ]);

      expect(runs[0]!.exitCode).toBe(0);
      expect((runs[0] as { value: unknown }).value).toBe('js-0');
      expect((runs[1] as { value: unknown }).value).toBe('js-1');
      expect((runs[2] as { value: unknown }).value).toBe('py-0');
      expect((runs[3] as { value: unknown }).value).toBe('py-1');
      expect(runs[4]!.stdout.trim()).toBe('bpy-0');
      expect(runs[5]!.stdout.trim()).toBe('bjs-0');

      expect(inFlight).toBe(0);
      expect(peakInFlight).toBeGreaterThanOrEqual(2);
      expect(peakInFlight).toBeLessThanOrEqual(2);
    }
  );

  it(
    'isolates multiple concurrent Nanocell cells sharing one NativeWasmEngine with zero VFS/env/policy leakage',
    { timeout: 60_000 },
    async () => {
      const cells = Array.from({ length: 6 }, (_, i) =>
        createNanocell({
          os: false,
          files: {
            'id.txt': `cell-${i}\n`,
            'secret/token.txt': `secret-${i}\n`,
          },
          policy: {
            defaultAccess: 'rw',
            rules: i % 2 === 0 ? [{ prefix: '/work/secret', access: 'deny' }] : [],
          },
          ptcTools: [
            {
              name: 'whoami',
              execute: () => ({ cellId: i }),
            },
          ],
        })
      );

      try {
        const results = await Promise.all(
          cells.map(async (cell, i) => {
            const [bash, js, py] = await Promise.all([
              cell.exec(
                `ID=$(cat /work/id.txt); SEC=$(cat /work/secret/token.txt 2>/dev/null || echo DENIED); echo "$ID|$SEC|$TAG"`,
                { runtime: 'bash', env: { TAG: `env-${i}` } }
              ),
              cell.execJs(
                `const me = (await ptc.whoami()).data.cellId; return { me, id: fs.readFile('/work/id.txt').trim() };`
              ),
              cell.execPy(
                `from pathlib import Path\n{"me": (await ptc.whoami())["data"]["cellId"], "id": Path("/work/id.txt").read_text().strip()}`
              ),
            ]);
            return { i, bash, js, py };
          })
        );

        for (const { i, bash, js, py } of results) {
          expect(bash.exitCode).toBe(0);
          const expectedSec = i % 2 === 0 ? 'DENIED' : `secret-${i}`;
          expect(bash.stdout.trim()).toBe(`cell-${i}|${expectedSec}|env-${i}`);
          expect(js.exitCode).toBe(0);
          expect(js.value).toEqual({ me: i, id: `cell-${i}` });
          expect(py.exitCode).toBe(0);
          expect(py.value).toEqual({ me: i, id: `cell-${i}` });
        }
      } finally {
        await Promise.all(cells.map((c) => c.close()));
      }
    }
  );

  it(
    'isolates concurrent withPolicy() views on the same cell',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({
        os: false,
        files: {
          'public/info.txt': 'open\n',
          'private/key.txt': 'top-secret\n',
        },
      });

      const roPublic = cell.withPolicy({
        defaultAccess: 'deny',
        rules: [{ prefix: '/work/public', access: 'ro' }],
      });
      const rwAll = cell.withPolicy({
        defaultAccess: 'rw',
        rules: [],
      });

      const [r1, r2, r3, rDeniedCwd] = await Promise.all([
        roPublic.exec(`cat /work/public/info.txt; cat /work/private/key.txt 2>/dev/null; echo "PRIV=$?"`, {
          cwd: '/work/public',
        }),
        roPublic.exec(`echo hack > /work/public/info.txt 2>/dev/null; echo "WR=$?"`, {
          cwd: '/work/public',
        }),
        rwAll.exec(`cat /work/private/key.txt && echo ok > /work/public/written.txt`),
        roPublic.exec(`cat /work/public/info.txt`), // default cwd `/work` is denied
      ]);

      expect(r1.stdout).toContain('open\n');
      expect(r1.stdout).toContain('PRIV=1');
      expect(r2.stdout).toContain('WR=1');
      expect(r3.exitCode).toBe(0);
      expect(r3.stdout.trim()).toBe('top-secret');
      expect(rDeniedCwd.exitCode).not.toBe(0);
      expect(cell.fs.readTextFile('/work/public/written.txt').trim()).toBe('ok');
    }
  );
});

describe('AbortSignal, timeouts, atomic rollback, and VM fault recovery', () => {
  it(
    'rejects pre-aborted AbortSignal before executing or mutating VFS across Bash, QuickJS, and Monty',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      const ac = new AbortController();
      ac.abort('already-cancelled');

      await expect(
        cell.exec('echo nope > /work/should-not-exist.txt', { runtime: 'bash', signal: ac.signal })
      ).rejects.toThrow(HostAbortedError);
      await expect(
        cell.execJs(`fs.writeFile('/work/should-not-exist.txt', 'no');`, { signal: ac.signal })
      ).rejects.toThrow(HostAbortedError);
      await expect(
        cell.execPy(`from pathlib import Path\nPath('/work/should-not-exist.txt').write_text('no')`, {
          signal: ac.signal,
        })
      ).rejects.toThrow(HostAbortedError);

      expect(cell.fs.exists('/work/should-not-exist.txt')).toBe(false);
    }
  );

  it(
    'aborts one in-flight execution via AbortSignal without disturbing a concurrent sibling execution',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      // Warm up engine AOT so timing is deterministic
      await cell.exec('true', { runtime: 'bash' });

      const ac = new AbortController();
      const timer = setTimeout(() => ac.abort('cancel-spinner'), 120);

      try {
        const [spinnerOutcome, siblingOutcome] = await Promise.allSettled([
          cell.execJs(`while (true) {}`, { signal: ac.signal }),
          cell.exec(`echo sibling-ok`, { runtime: 'bash' }),
        ]);

        expect(spinnerOutcome.status).toBe('rejected');
        if (spinnerOutcome.status === 'rejected') {
          expect(spinnerOutcome.reason).toBeInstanceOf(HostAbortedError);
        }
        expect(siblingOutcome.status).toBe('fulfilled');
        if (siblingOutcome.status === 'fulfilled') {
          expect(siblingOutcome.value.exitCode).toBe(0);
          expect(siblingOutcome.value.stdout.trim()).toBe('sibling-ok');
        }
      } finally {
        clearTimeout(timer);
      }
    }
  );

  it(
    'enforces hard timeouts with atomic VFS rollback and keeps the cell healthy after OOM/recursion faults',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({
        os: false,
        files: { 'state.txt': 'initial\n' },
      });
      await cell.exec('true', { runtime: 'bash' });

      // 1. Bash timeout + atomic rollback
      await expect(
        cell.exec(`echo corrupted > /work/state.txt; while true; do :; done`, {
          runtime: 'bash',
          timeoutMs: 250,
          atomic: true,
        })
      ).rejects.toThrow(HostTimeoutError);
      expect(cell.fs.readTextFile('/work/state.txt')).toBe('initial\n');

      // 2. QuickJS timeout + atomic rollback
      await expect(
        cell.execJs(`fs.writeFile('/work/state.txt', 'js-dirty'); while (true) {}`, {
          timeoutMs: 150,
          atomic: true,
        })
      ).rejects.toThrow(HostTimeoutError);
      expect(cell.fs.readTextFile('/work/state.txt')).toBe('initial\n');

      // 3. Monty timeout + atomic rollback
      await expect(
        cell.execPy(
          `from pathlib import Path\nPath('/work/state.txt').write_text('py-dirty')\nwhile True:\n    pass`,
          { timeoutMs: 150, atomic: true }
        )
      ).rejects.toThrow(HostTimeoutError);
      expect(cell.fs.readTextFile('/work/state.txt')).toBe('initial\n');

      // 4. QuickJS OOM + Monty RecursionError do not poison the cell
      const jsOom = await cell.execJs(
        `const a = []; while (true) a.push(new Uint8Array(1024 * 1024));`,
        { memoryLimitBytes: 4 * 1024 * 1024 }
      );
      expect(jsOom.exitCode).toBe(1);

      const pyRec = await cell.execPy(`def f(n): return f(n + 1)\nf(0)`, {
        maxRecursionDepth: 40,
      });
      expect(pyRec.exitCode).toBe(1);
      expect(pyRec.error).toMatch(/RecursionError|recursion/i);

      // Cell still executes cleanly across all runtimes afterwards
      expect((await cell.execJs('return 1 + 1;')).value).toBe(2);
      expect((await cell.execPy('2 + 2')).value).toBe(4);
      expect((await cell.exec('echo alive', { runtime: 'bash' })).stdout.trim()).toBe('alive');
    }
  );
});

describe('Binary payloads, large streaming, UTF-8 truncation, Unicode paths, and PTC limits', () => {
  it(
    'preserves large (>8 KiB) binary stdin/stdout with NUL bytes and matches micro-batched streaming chunks byte-for-byte',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      // 1. 12 KiB binary payload (> 4 KiB N-API zero-copy pinned threshold) with NULs & 0x80..0xff
      const bin = new Uint8Array(12 * 1024);
      for (let i = 0; i < bin.length; i++) {
        bin[i] = i % 256;
      }
      const echoBin = await cell.exec('cat', { runtime: 'bash', stdin: bin });
      expect(echoBin.exitCode).toBe(0);
      expect(echoBin.stdoutBytes).toBeDefined();
      expect(Buffer.compare(Buffer.from(echoBin.stdoutBytes!), Buffer.from(bin))).toBe(0);

      // 2. > 64 KiB stdout (> 16 KiB micro-batch threshold): streamed chunks equal final stdoutBytes
      const streamed: Uint8Array[] = [];
      const bigStream = await cell.exec(
        `python3 -c 'print("0123456789abcdef" * 4096, end="")'`,
        {
          runtime: 'bash',
          maxOutputBytes: 128 * 1024,
          onStdoutChunk: (chunk) => streamed.push(Uint8Array.from(chunk)),
        }
      );
      expect(bigStream.exitCode).toBe(0);
      expect(bigStream.stdoutTruncated).toBe(false);
      const combined = Buffer.concat(streamed.map((c) => Buffer.from(c)));
      expect(combined.byteLength).toBe(65536);
      expect(Buffer.compare(combined, Buffer.from(bigStream.stdoutBytes!))).toBe(0);
    }
  );

  it(
    'truncates multi-byte UTF-8 (CJK + 4-byte emoji) cleanly on character boundaries across Bash, QuickJS, and Monty',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      const limit = 25; // Intentionally not divisible by 3 (CJK) or 4 (emoji)

      const bash = await cell.exec(`printf '🚀你好世界🔥测试🎉数据%.0s' 1 2 3 4`, {
        runtime: 'bash',
        maxOutputBytes: limit,
      });
      expect(bash.stdoutTruncated).toBe(true);
      expect(Buffer.byteLength(bash.stdout, 'utf8')).toBeLessThanOrEqual(limit);
      expect(bash.stdout).not.toContain('\uFFFD');

      const js = await cell.execJs(`console.log('🚀你好世界🔥测试🎉数据'.repeat(4));`, {
        maxOutputBytes: limit,
      });
      expect(js.stdoutTruncated).toBe(true);
      expect(Buffer.byteLength(js.stdout, 'utf8')).toBeLessThanOrEqual(limit);
      expect(js.stdout).not.toContain('\uFFFD');

      const py = await cell.execPy(`print('🚀你好世界🔥测试🎉数据' * 4)`, {
        maxOutputBytes: limit,
      });
      expect(py.stdoutTruncated).toBe(true);
      expect(Buffer.byteLength(py.stdout, 'utf8')).toBeLessThanOrEqual(limit);
      expect(py.stdout).not.toContain('\uFFFD');
    }
  );

  it(
    'handles Unicode/special filenames, symlink policy escapes, virtual layer overrides, and PTC binary caps',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({
        os: false,
        files: {
          'secret/pw.txt': 'hunter2\n',
        },
        policy: {
          defaultAccess: 'deny',
          rules: [
            { prefix: '/work/open', access: 'rw' },
            // Explicitly deny one virtual file to verify user deny overrides auto-allow
            { prefix: '/usr/lib/nanocell/js/nanoid.js', access: 'deny' },
          ],
        },
        ptcTools: [
          {
            name: 'no_bin',
            maxBinaryInputBytes: 0,
            execute: () => ({ ok: true }),
          },
          {
            name: 'small_bin',
            maxBinaryInputBytes: 4,
            execute: (_args, req) => PtcReply.json({ len: req.binaryInput?.byteLength ?? 0 }),
          },
          {
            name: 'boom',
            execute: () => {
              throw new Error('host-tool-failed');
            },
          },
        ],
      });

      // 1. Unicode & quote-heavy filenames across Bash, QuickJS, and Monty
      const specialName = `/work/open/你好 '世界' $1.txt`;
      cell.fs.writeFile(specialName, 'unicode-ok\n', { recursive: true });

      const bashRead = await cell.exec(`cat "$1"`, {
        runtime: 'bash',
        cwd: '/work/open',
        args: [specialName],
      });
      expect(bashRead.exitCode).toBe(0);
      expect(bashRead.stdout).toBe('unicode-ok\n');

      const jsRead = await cell.execJs(`return fs.readFile(${JSON.stringify(specialName)});`);
      expect(jsRead.exitCode).toBe(0);
      expect(jsRead.value).toBe('unicode-ok\n');

      const pyRead = await cell.execPy(
        `from pathlib import Path\nPath(${JSON.stringify(specialName)}).read_text()`
      );
      expect(pyRead.exitCode).toBe(0);
      expect(pyRead.value).toBe('unicode-ok\n');

      // 2. Symlink escape to denied `/work/secret/pw.txt` is blocked across Bash, QuickJS, and Monty
      cell.fs.symlink('/work/secret/pw.txt', '/work/open/escape.txt', { privileged: true });
      const bashEsc = await cell.exec(`cat /work/open/escape.txt`, {
        runtime: 'bash',
        cwd: '/work/open',
      });
      expect(bashEsc.exitCode).not.toBe(0);
      expect(bashEsc.stdout).not.toContain('hunter2');

      const jsEsc = await cell.execJs(`return fs.readFile('/work/open/escape.txt');`);
      expect(jsEsc.exitCode).toBe(1);

      const pyEsc = await cell.execPy(`from pathlib import Path\nPath('/work/open/escape.txt').read_text()`);
      expect(pyEsc.exitCode).toBe(1);

      // 3. Explicit deny rule overrides auto-allowed virtual stdlib while sibling virtual files stay readable
      expect(cell.fs.readTextFile('/usr/lib/nanocell/js/path.js')).toContain('export');
      expect(() => cell.fs.readTextFile('/usr/lib/nanocell/js/nanoid.js')).toThrow(VfsError);
      expect(() => cell.fs.writeFile('/usr/lib/nanocell/js/path.js', 'x')).toThrow(VfsError);

      // 4. PTC binary input caps (`0` and `4` bytes) and thrown host tool errors
      const ptcEdgeJs = await cell.execJs(`
        const rNoBin = await ptc.no_bin({}, new Uint8Array([1]));
        const rSmallOk = await ptc.small_bin({}, new Uint8Array([1, 2, 3, 4]));
        const rSmallTooBig = await ptc.small_bin({}, new Uint8Array([1, 2, 3, 4, 5]));
        const rBoom = await ptc.boom({});
        return {
          noBinOk: rNoBin.ok,
          smallOk: rSmallOk.ok ? rSmallOk.data : null,
          smallBigOk: rSmallTooBig.ok,
          boomOk: rBoom.ok,
          boomErr: rBoom.error,
        };
      `);
      expect(ptcEdgeJs.exitCode).toBe(0);
      expect(ptcEdgeJs.value).toMatchObject({
        noBinOk: false,
        smallOk: { len: 4 },
        smallBigOk: false,
        boomOk: false,
      });
      expect(String((ptcEdgeJs.value as { boomErr: string }).boomErr)).toContain(
        'host-tool-failed'
      );
    }
  );
});
