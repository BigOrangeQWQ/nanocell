import { describe, expect, it } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { MemoryVfs, MountVfs, OverlayVfs, SqliteVfs } from '@nanocell/vfs';
import { MemoryAuditLog, createWasiHost } from '@nanocell/wasi-host';
import { BrushRuntime } from '../src/index.js';

describe('E2E: brush (wasm32-wasip3) mounted on @nanocell/vfs', () => {
  it('runs bash functions, env vars, and preserves exact non-zero exit codes (WASI 0.3 exit-with-code)', async () => {
    const vfs = new SqliteVfs();
    const brush = new BrushRuntime(vfs);
    try {
      const res = await brush.exec(
        `
        greet() { echo "hello $1 from $AGENT_NAME"; }
        greet world
        `,
        { env: { AGENT_NAME: 'nanocell' } }
      );
      expect(res.exitCode).toBe(0);
      expect(res.stdout.trim()).toBe('hello world from nanocell');
      expect(res.stderr).toBe('');

      // WASI 0.3 exit-with-code preserves exact exit status 42 (unlike WASI 0.2 clamping to 1)
      const failRes = await brush.exec('echo "before exit"; exit 42');
      expect(failRes.exitCode).toBe(42);
      expect(failRes.stdout.trim()).toBe('before exit');
    } finally {
      vfs.close();
    }
  });

  it('reads and writes files directly through SqliteVfs with pipelines and redirections', async () => {
    const vfs = new SqliteVfs();
    const brush = new BrushRuntime(vfs);
    try {
      vfs.mkdir('/work', { recursive: true });
      vfs.writeFile('/work/logs.txt', 'INFO boot\nERROR disk full\nINFO ok\nERROR timeout\n');

      const res = await brush.exec(
        `
        cat /work/logs.txt | grep ERROR > /work/errors.txt
        cat /work/errors.txt | wc -l > /work/count.txt
        cat /work/errors.txt
        `
      );

      expect(res.exitCode).toBe(0);
      expect(res.stdout).toBe('ERROR disk full\nERROR timeout\n');
      expect(vfs.readTextFile('/work/errors.txt')).toBe('ERROR disk full\nERROR timeout\n');
      expect(vfs.readTextFile('/work/count.txt').trim()).toBe('2');
      expect(vfs.getChangesSince(0).some((c) => c.path === '/work/errors.txt')).toBe(true);
    } finally {
      vfs.close();
    }
  });

  it('executes directory & file tree operations (mkdir, touch, cp, mv, ls, head, tail, rm) on SqliteVfs', async () => {
    const vfs = new SqliteVfs();
    const brush = new BrushRuntime(vfs);
    try {
      const res = await brush.exec(`
        mkdir -p /proj/src
        printf "line1\\nline2\\nline3\\nline4\\n" > /proj/src/data.txt
        cp /proj/src/data.txt /proj/src/copy.txt
        mv /proj/src/copy.txt /proj/src/moved.txt
        touch /proj/src/empty.txt
        ls /proj/src
        echo "---head---"
        head -n 2 /proj/src/moved.txt
        echo "---tail---"
        tail -n 1 /proj/src/moved.txt
        rm -rf /proj/src/empty.txt
      `);

      expect(res.exitCode).toBe(0);
      expect(res.stdout).toContain('data.txt\nempty.txt\nmoved.txt\n');
      expect(res.stdout).toContain('---head---\nline1\nline2\n');
      expect(res.stdout).toContain('---tail---\nline4\n');
      expect(vfs.exists('/proj/src/empty.txt')).toBe(false);
      expect(vfs.exists('/proj/src/moved.txt')).toBe(true);
    } finally {
      vfs.close();
    }
  });

  it('routes unresolved external commands through HostCommandBus via WIT nanocell:host/process', async () => {
    const vfs = new SqliteVfs();
    const brush = new BrushRuntime(vfs);
    brush.host.commandBus.register('nanocell-ping', (req) => ({
      exitCode: 0,
      stdout: req.args.length === 0 ? 'pong\n' : `pong: ${req.args.join(' ')}\n`,
    }));
    try {
      // `nanocell-ping` is a JS tool registered on HostCommandBus, piped into RIIR `grep` (`ripgrep`)
      const pingRes = await brush.exec('nanocell-ping hello from agent | grep pong');
      expect(pingRes.exitCode).toBe(0);
      expect(pingRes.stdout.trim()).toBe('pong: hello from agent');

      // Truly unknown command still yields standard POSIX 127
      const missingRes = await brush.exec('definitely_nonexistent_cmd_xyz');
      expect(missingRes.exitCode).toBe(127);
    } finally {
      vfs.close();
    }
  });

  it('runs real upstream RIIR toolbox pipelines (coreutils, rg, sed, awk, diff, jq) on SqliteVfs', async () => {
    using vfs = new SqliteVfs();
    const brush = new BrushRuntime(vfs);
    vfs.mkdir('/data', { recursive: true });
    vfs.writeFile('/data/a.txt', 'banana\napple\ncherry\napple\n');
    vfs.writeFile('/data/b.txt', 'banana\napricot\ncherry\napple\n');
    vfs.writeFile('/data/users.json', '{"users":[{"name":"alice","role":"admin"},{"name":"bob","role":"dev"}]}\n');
    vfs.writeFile('/data/app.ts', 'export function answer() {\n  return 42;\n}\n');

    const res = await brush.exec(`
      echo "===SORT==="
      cat /data/a.txt | sort | uniq -c | awk '{print $1 ":" $2}'
      echo "===SED==="
      sed -E 's/apple/ORANGE/g' /data/a.txt | head -n 2
      echo "===JQ==="
      jq -r '.users[] | select(.role=="admin") | .name' /data/users.json
      echo "===RG==="
      rg -n "return 42" /data/app.ts
      echo "===DIFF==="
      diff -u /data/a.txt /data/b.txt || echo "DIFF_EXIT=$?"
      echo "===B64==="
      printf "nanocell" | base64 | tr -d '\\n'; echo ""
    `);

    expect(res.exitCode).toBe(0);
    expect(res.stdout).toContain('===SORT===\n2:apple\n1:banana\n1:cherry\n');
    expect(res.stdout).toContain('===SED===\nbanana\nORANGE\n');
    expect(res.stdout).toContain('===JQ===\nalice\n');
    expect(res.stdout).toContain('===RG===\n2:  return 42;\n');
    expect(res.stdout).toContain('-apple\n+apricot\n');
    expect(res.stdout).toContain('DIFF_EXIT=1\n');
    expect(res.stdout).toContain('===B64===\nbmFub2NlbGw=\n');
    expect(res.stats.leakedHandlesAfterTeardown).toBe(0);
    expect(res.stats.leakedTimersAfterTeardown).toBe(0);
  });

  it('integrates SqliteVfs snapshot & rollback seamlessly across brush executions', async () => {
    const vfs = new SqliteVfs();
    const brush = new BrushRuntime(vfs);
    try {
      vfs.writeFile('/config.json', '{"safe":true}\n');
      const snap = vfs.snapshot('before-agent');

      // Agent runs destructive bash commands
      const badRun = await brush.exec(`
        echo '{"safe":false}' > /config.json
        echo "junk" > /junk.txt
      `);
      expect(badRun.exitCode).toBe(0);
      expect(vfs.readTextFile('/config.json')).toBe('{"safe":false}\n');
      expect(vfs.exists('/junk.txt')).toBe(true);

      // Rollback SQLite VFS in milliseconds
      vfs.rollback(snap.id);

      // Next brush invocation sees pristine pre-snapshot state
      const verify = await brush.exec('cat /config.json; ls /');
      expect(verify.exitCode).toBe(0);
      expect(verify.stdout).toBe('{"safe":true}\nconfig.json\ndev\n');
    } finally {
      vfs.close();
    }
  });

  it('isolates bash edits over a real host directory via OverlayVfs until explicit commitToHost', async () => {
    const hostDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-brush-overlay-'));
    try {
      fs.writeFileSync(path.join(hostDir, 'app.ts'), 'export const version = 1;\n');
      fs.writeFileSync(path.join(hostDir, 'drop.txt'), 'remove me\n');

      const overlay = new OverlayVfs({ lowerDir: hostDir });
      const brush = new BrushRuntime(overlay);

      const res = await brush.exec(`
        echo 'export const version = 2;' > /app.ts
        echo 'created by brush' > /notes.md
        rm /drop.txt
        cat /app.ts
      `);

      expect(res.exitCode).toBe(0);
      expect(res.stdout).toBe('export const version = 2;\n');

      // Real host directory is still completely untouched
      expect(fs.readFileSync(path.join(hostDir, 'app.ts'), 'utf8')).toBe('export const version = 1;\n');
      expect(fs.existsSync(path.join(hostDir, 'drop.txt'))).toBe(true);
      expect(fs.existsSync(path.join(hostDir, 'notes.md'))).toBe(false);

      // Diff accurately reflects bash mutations
      const diffs = overlay.diffFromLower().map((d) => `${d.kind}:${d.path}`);
      expect(diffs).toEqual(['modified:/app.ts', 'deleted:/drop.txt', 'added:/notes.md']);

      // Commit staged changes to host
      overlay.commitToHost();
      expect(fs.readFileSync(path.join(hostDir, 'app.ts'), 'utf8')).toBe('export const version = 2;\n');
      expect(fs.existsSync(path.join(hostDir, 'drop.txt'))).toBe(false);
      expect(fs.readFileSync(path.join(hostDir, 'notes.md'), 'utf8')).toBe('created by brush\n');

      overlay.close();
    } finally {
      fs.rmSync(hostDir, { recursive: true, force: true });
    }
  });

  it('truncates runaway stdout cleanly to protect LLM context windows', async () => {
    const vfs = new SqliteVfs();
    const brush = new BrushRuntime(vfs);
    try {
      const res = await brush.exec('for i in 1 2 3 4 5 6 7 8 9 10; do echo "0123456789abcdef"; done', {
        maxOutputBytes: 40,
      });
      expect(res.exitCode).toBe(0);
      expect(res.stdoutTruncated).toBe(true);
      expect(Buffer.byteLength(res.stdout)).toBe(40);
      expect(res.stats.leakedHandlesAfterTeardown).toBe(0);
    } finally {
      vfs.close();
    }
  });

  it('combines MountVfs + PolicyVfs + WasiHost live streaming and audit log end-to-end', async () => {
    const rootSqlite = new SqliteVfs();
    const tmpMem = new MemoryVfs();
    const mounted = new MountVfs({ '/': rootSqlite, '/tmp': tmpMem });
    const audit = new MemoryAuditLog();

    try {
      rootSqlite.mkdir('/secrets', { recursive: true });
      rootSqlite.writeFile('/secrets/api.key', 'SECRET_DO_NOT_LEAK\n');
      rootSqlite.mkdir('/readonly', { recursive: true });
      rootSqlite.writeFile('/readonly/spec.txt', 'v1-immutable\n');

      const host = createWasiHost({
        vfs: mounted,
        policy: {
          rules: [
            { prefix: '/secrets', access: 'deny' },
            { prefix: '/readonly', access: 'ro' },
          ],
        },
        onAudit: audit.sink,
      });
      const brush = new BrushRuntime(host);

      const streamed: string[] = [];
      const res = await brush.exec(
        `
        ls /
        cat /readonly/spec.txt
        echo "ephemeral" > /tmp/scratch.txt
        cp /tmp/scratch.txt /persisted.txt
        cat /secrets/api.key 2>/dev/null || echo "SECRET_BLOCKED"
        echo "tamper" > /readonly/spec.txt 2>/dev/null || echo "RO_BLOCKED"
        `,
        { onStdoutChunk: (chunk) => streamed.push(new TextDecoder().decode(chunk)) }
      );

      expect(res.exitCode).toBe(0);
      expect(res.stdout).not.toContain('secrets');
      expect(res.stdout).not.toContain('SECRET_DO_NOT_LEAK');
      expect(res.stdout).toContain('v1-immutable\n');
      expect(res.stdout).toContain('SECRET_BLOCKED\n');
      expect(res.stdout).toContain('RO_BLOCKED\n');
      expect(streamed.join('')).toBe(res.stdout);

      // Cross-mount persistence verified
      expect(tmpMem.readTextFile('/scratch.txt')).toBe('ephemeral\n');
      expect(rootSqlite.readTextFile('/persisted.txt')).toBe('ephemeral\n');
      expect(rootSqlite.readTextFile('/readonly/spec.txt')).toBe('v1-immutable\n');

      // Audit log captured exec lifecycle & policy denials, zero leaked handles
      expect(res.stats.leakedHandlesAfterTeardown).toBe(0);
      expect(audit.byKind('fs.denied').length).toBeGreaterThanOrEqual(2);
      expect(audit.byKind('exec.start')).toHaveLength(1);
      expect(audit.byKind('exec.end')).toHaveLength(1);
    } finally {
      mounted.close();
    }
  });

  it('supports GNU grep parity (-h, -c, -L, (standard input), --include) and jq (--arg, --argjson, --args, -R)', async () => {
    const vfs = new SqliteVfs();
    try {
      vfs.mkdir('/work', { recursive: true });
      vfs.writeFile('/work/m1.txt', 'hello world\n');
      vfs.writeFile('/work/n1.txt', 'nothing here\n');
      vfs.writeFile('/work/raw.txt', 'line1\nline2\n');

      const brush = new BrushRuntime(vfs);
      const res = await brush.exec(
        `
        grep -h hello m1.txt n1.txt
        grep -c hello m1.txt n1.txt
        grep -L hello m1.txt n1.txt
        printf 'hello stdin\\n' | grep hello m1.txt -
        jq -cn --arg k v --argjson n 42 '$ARGS' --args x y
        printf 'a\\nb\\n' | jq -Rs '.'
        `,
        { cwd: '/work' }
      );
      expect(res.exitCode).toBe(0);
      expect(res.stdout).toBe(
        [
          'hello world',
          'm1.txt:1',
          'n1.txt:0',
          'n1.txt',
          'm1.txt:hello world',
          '(standard input):hello stdin',
          '{"positional":["x","y"],"named":{"k":"v","n":42}}',
          '"a\\nb\\n"',
          '',
        ].join('\n')
      );
    } finally {
      vfs.close();
    }
  });

  it('runs pure-Rust WASI `strings` with GNU parity (-n/-<N>, -t o/d/x, -o, -f, -e, -w, -s, stdin, errors)', async () => {
    using vfs = new SqliteVfs();
    vfs.mkdir('/work', { recursive: true });
    vfs.writeFile(
      '/work/sample.bin',
      new Uint8Array([
        0x00, 0x01,
        ...Buffer.from('ab'),
        0x00,
        ...Buffer.from('hello'),
        0x00, 0x00,
        ...Buffer.from('world123'),
        0x00,
      ])
    );
    vfs.writeFile(
      '/work/utf16le.bin',
      new Uint8Array([0x00, 0x00, 0x54, 0x00, 0x65, 0x00, 0x73, 0x00, 0x74, 0x00])
    );
    vfs.writeFile(
      '/work/utf16be.bin',
      new Uint8Array([0x00, 0x4e, 0x00, 0x61, 0x00, 0x6e, 0x00, 0x6f])
    );
    vfs.writeFile(
      '/work/ws.bin',
      new Uint8Array([...Buffer.from('ab\ncd'), 0x00])
    );

    const brush = new BrushRuntime(vfs);
    const res = await brush.exec(
      `
      echo "===BASIC==="
      strings sample.bin
      echo "===MIN2==="
      strings -n 2 sample.bin
      echo "===LEGACY6==="
      strings -6 sample.bin
      echo "===RADIX_D_F==="
      strings -f -t d sample.bin
      echo "===RADIX_X==="
      strings -t x sample.bin
      echo "===OCTAL==="
      strings -o sample.bin
      echo "===UTF16LE==="
      strings -e l -t d utf16le.bin
      echo "===UTF16BE==="
      strings -e b utf16be.bin
      echo "===WHITESPACE==="
      strings -w -n 4 ws.bin
      echo "===SEP==="
      strings -s '|' sample.bin; echo ""
      echo "===STDIN_F==="
      printf '\\x00\\x01from_stdin\\x00' | strings -f -
      echo "===ERR_CONTINUE==="
      strings missing.bin sample.bin 2>/dev/null; echo "EXIT=$?"
      `,
      { cwd: '/work' }
    );

    expect(res.exitCode).toBe(0);
    expect(res.stdout).toBe(
      [
        '===BASIC===',
        'hello',
        'world123',
        '===MIN2===',
        'ab',
        'hello',
        'world123',
        '===LEGACY6===',
        'world123',
        '===RADIX_D_F===',
        'sample.bin:       5 hello',
        'sample.bin:      12 world123',
        '===RADIX_X===',
        '      5 hello',
        '      c world123',
        '===OCTAL===',
        '      5 hello',
        '     14 world123',
        '===UTF16LE===',
        '      2 Test',
        '===UTF16BE===',
        'Nano',
        '===WHITESPACE===',
        'ab',
        'cd',
        '===SEP===',
        'hello|world123|',
        '===STDIN_F===',
        '{standard input}: from_stdin',
        '===ERR_CONTINUE===',
        'hello',
        'world123',
        'EXIT=1',
        '',
      ].join('\n')
    );
    expect(res.stats.leakedHandlesAfterTeardown).toBe(0);
    expect(res.stats.leakedTimersAfterTeardown).toBe(0);
  });
});
