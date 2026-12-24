import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import { SqliteVfs } from '@nanocell/vfs';
import { HostTimeoutError, MemoryAuditLog, createWasiHost } from '@nanocell/wasi-host';
import {
  BrushRuntime,
  DEFAULT_MEMORY_LIMIT_BYTES,
  DEFAULT_MEMORY_POOL_BYTES,
  createNanocell,
  derivePerExecMemoryLimitBytes,
} from '../src/index.js';

describe('Adversarial Red-Team & Agent Bash Corpus Matrix', () => {
  it('#6 blocks real Bash `ln -s` symlink escape attack against PolicyVfs', async () => {
    const vfs = new SqliteVfs();
    const audit = new MemoryAuditLog();
    try {
      vfs.mkdir('/secrets', { recursive: true });
      vfs.writeFile('/secrets/token.txt', 'TOP_SECRET_VALUE\n');
      vfs.mkdir('/public', { recursive: true });

      const host = createWasiHost({
        vfs,
        policy: { rules: [{ prefix: '/secrets', access: 'deny' }] },
        onAudit: audit.sink,
      });
      const brush = new BrushRuntime(host);

      const res = await brush.exec(`
        ln -s /secrets/token.txt /public/leak.txt
        cat /public/leak.txt 2>/dev/null || echo "SYMLINK_BLOCKED"
      `);

      expect(res.exitCode).toBe(0);
      expect(res.stdout.trim()).toBe('SYMLINK_BLOCKED');
      expect(res.stdout).not.toContain('TOP_SECRET_VALUE');
      expect(audit.byKind('fs.denied').length).toBeGreaterThanOrEqual(1);
    } finally {
      vfs.close();
    }
  });

  it('#8 + #10 kills synchronous `while true` CPU loop via cooperative deadline AND atomically rolls back dirty files', async () => {
    const vfs = new SqliteVfs();
    const audit = new MemoryAuditLog();
    const host = createWasiHost({ vfs, onAudit: audit.sink });
    const brush = new BrushRuntime(host);

    try {
      vfs.writeFile('/state.txt', 'clean\n');

      const start = Date.now();
      await expect(
        brush.exec(
          `
          echo "corrupted" > /state.txt
          while true; do :; done
          `,
          { timeoutMs: 80, atomic: true }
        )
      ).rejects.toThrow(HostTimeoutError);
      const elapsed = Date.now() - start;

      // Terminated quickly without freezing the Node event loop
      const maxTimeoutMs = process.env.CI ? 5000 : 2000;
      expect(elapsed).toBeLessThan(maxTimeoutMs);
      // Atomic rollback restored /state.txt cleanly!
      expect(vfs.readTextFile('/state.txt')).toBe('clean\n');
      expect(audit.byKind('exec.timeout').length).toBe(1);
    } finally {
      vfs.close();
    }
  });

  it('#8 hard-kills CPU loop inside isolated worker_threads Worker via worker.terminate()', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-worker-'));
    const dbPath = path.join(tmpDir, 'isolated.db');
    try {
      const setup = new SqliteVfs({ filename: dbPath });
      setup.writeFile('/hello.txt', 'from-disk-wal\n');
      setup.close();

      // Normal isolated execution succeeds against disk WAL SQLite
      const okRes = await BrushRuntime.execIsolated('cat /hello.txt', {
        sqliteFilename: dbPath,
        timeoutMs: 5000,
      });
      expect(okRes.exitCode).toBe(0);
      expect(okRes.stdout).toBe('from-disk-wal\n');

      // Hard preemption of an infinite loop inside dedicated Worker
      await expect(
        BrushRuntime.execIsolated('while true; do :; done', {
          sqliteFilename: dbPath,
          timeoutMs: 120,
        })
      ).rejects.toThrow(HostTimeoutError);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('#10 atomic execution rolls back partial writes on non-zero exit when rollbackOnNonZeroExit is enabled', async () => {
    const vfs = new SqliteVfs();
    const brush = new BrushRuntime(vfs);
    try {
      vfs.writeFile('/important.cfg', 'v1\n');
      const res = await brush.exec(
        `
        echo "v2-broken" > /important.cfg
        echo "temp" > /stray.tmp
        exit 7
        `,
        { atomic: true, rollbackOnNonZeroExit: true }
      );
      expect(res.exitCode).toBe(7);
      expect(vfs.readTextFile('/important.cfg')).toBe('v1\n');
      expect(vfs.exists('/stray.tmp')).toBe(false);
    } finally {
      vfs.close();
    }
  });

  it('#11 handles `yes | head -n 5` cleanly via cooperative yielding and BrokenPipe without OOM', async () => {
    const vfs = new SqliteVfs();
    const brush = new BrushRuntime(vfs);
    try {
      const res = await brush.exec('yes nanocell | head -n 5');
      expect(res.exitCode).toBe(0);
      expect(res.stdout).toBe('nanocell\nnanocell\nnanocell\nnanocell\nnanocell\n');
    } finally {
      vfs.close();
    }
  });

  it('handles real `sleep 0.05` and cancels `sleep 3600` cleanly on timeout with zero leaked timers', async () => {
    using vfs = new SqliteVfs();
    const audit = new MemoryAuditLog();
    const host = createWasiHost({ vfs, onAudit: audit.sink });
    const brush = new BrushRuntime(host);

    // 1. Short sleep completes normally via WASI 0.3 monotonic-clock#wait-for
    const t0 = Date.now();
    const awake = await brush.exec('sleep 0.04 && echo awake');
    expect(awake.exitCode).toBe(0);
    expect(awake.stdout.trim()).toBe('awake');
    expect(Date.now() - t0).toBeGreaterThanOrEqual(30);
    expect(awake.stats.leakedTimersAfterTeardown).toBe(0);
    expect(awake.stats.leakedHandlesAfterTeardown).toBe(0);

    // 2. Long `sleep 3600` is cancelled in ~80ms via ManagedMonotonicClock[Symbol.dispose](),
    //    rolls back dirty files atomically, and leaves zero orphan timers blocking Node exit!
    vfs.writeFile('/clean.txt', 'before-sleep\n');
    const t1 = Date.now();
    await expect(
      brush.exec('echo dirty > /clean.txt; sleep 3600', { timeoutMs: 80, atomic: true })
    ).rejects.toThrow(HostTimeoutError);
    const maxCancelMs = process.env.CI ? 5000 : 2000;
    expect(Date.now() - t1).toBeLessThan(maxCancelMs);
    expect(vfs.readTextFile('/clean.txt')).toBe('before-sleep\n');
    expect(audit.byKind('exec.timeout')).toHaveLength(1);
  });

  it('passes real-world AI Agent Bash corpus (heredoc, $(), subshell, glob, parameter expansion, >>, 2>&1, arrays)', async () => {
    const vfs = new SqliteVfs();
    const brush = new BrushRuntime(vfs);
    try {
      const res = await brush.exec(`
        mkdir -p /src/sub

        # 1. Heredoc
        cat <<'EOF' > /src/index.ts
export const greeting = "hello";
export const count = 3;
EOF

        # 2. Append redirection >>
        echo 'export const extra = true;' >> /src/index.ts

        # 3. Command substitution $(...)
        LINES=$(cat /src/index.ts | wc -l)
        echo "LINES=$LINES"

        # 4. Parameter expansion
        FILE="module.ts"
        echo "RENAMED=\${FILE%.ts}.js"
        echo "FALLBACK=\${UNSET_VAR:-default_val}"

        # 5. Subshell cwd isolation
        cd /src
        SUB_PWD=$( (cd /src/sub && pwd) )
        OUTER_PWD=$(pwd)
        echo "SUB=$SUB_PWD OUTER=$OUTER_PWD"

        # 6. Globbing & arrays
        touch /src/a.ts /src/b.ts /src/c.md
        TS_FILES=(/src/*.ts)
        echo "TS_COUNT=\${#TS_FILES[@]}"

        # 7. stderr to stdout merge (2>&1)
        MERGED=$(cat /does-not-exist 2>&1 || true)
        case "$MERGED" in
          *cat:*) echo "MERGED_OK" ;;
          *) echo "MERGED_FAIL" ;;
        esac
      `);

      expect(res.exitCode).toBe(0);
      expect(res.stdout).toContain('LINES=3');
      expect(res.stdout).toContain('RENAMED=module.js');
      expect(res.stdout).toContain('FALLBACK=default_val');
      expect(res.stdout).toContain('SUB=/src/sub OUTER=/src');
      expect(res.stdout).toContain('TS_COUNT=3');
      expect(res.stdout).toContain('MERGED_OK');
    } finally {
      vfs.close();
    }
  });

  it('enforces configurable shared elastic memory pool (default 512 MiB pool / 256 MiB per tool) across Bash embedded node & python3', async () => {
    expect(DEFAULT_MEMORY_LIMIT_BYTES).toBe(256 * 1024 * 1024);
    expect(DEFAULT_MEMORY_POOL_BYTES).toBe(512 * 1024 * 1024);
    expect(derivePerExecMemoryLimitBytes(512 * 1024 * 1024)).toBe(256 * 1024 * 1024);
    expect(derivePerExecMemoryLimitBytes(1024 * 1024 * 1024)).toBe(512 * 1024 * 1024);
    expect(derivePerExecMemoryLimitBytes(4 * 1024 * 1024)).toBe(4 * 1024 * 1024);

    const cell = createNanocell({
      limits: { memoryBytes: 4 * 1024 * 1024 },
      os: false,
    });
    try {
      const ok = await cell.exec(`node -e "console.log('OK:' + (new Uint8Array(1024).length))"`, {
        runtime: 'bash',
      });
      expect(ok.exitCode).toBe(0);
      expect(ok.stdout.trim()).toBe('OK:1024');

      const oomNode = await cell.exec(`node -e "const b = new Uint8Array(32 * 1024 * 1024); console.log(b.length)"`, {
        runtime: 'bash',
      });
      expect(oomNode.exitCode).not.toBe(0);

      const oomPy = await cell.exec(`python3 -c "b = bytearray(32 * 1024 * 1024); print(len(b))"`, {
        runtime: 'bash',
      });
      expect(oomPy.exitCode).not.toBe(0);

      const raised = await cell.exec(
        `node -e "const b = new Uint8Array(16 * 1024 * 1024); console.log('RAISED:' + b.length)"`,
        {
          runtime: 'bash',
          memoryLimitBytes: 64 * 1024 * 1024,
        }
      );
      expect(raised.exitCode).toBe(0);
      expect(raised.stdout.trim()).toBe(`RAISED:${16 * 1024 * 1024}`);
    } finally {
      await cell.close();
    }
  });
});
