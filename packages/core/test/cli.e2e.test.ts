import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../dist/cli.js');
const supportsL3 = Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10) >= 24;

function runCli(args: string[]) {
  // Intentionally invoke plain `node dist/cli.js` WITHOUT `--experimental-wasm-jspi`
  // to prove transparent JSPI auto-bootstrap works for global `npm install -g` users!
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: 'utf8',
    timeout: 25_000,
  });
}

describe('nanocell CLI end-to-end (plain node without manual JSPI flags)', () => {
  it('runs `info`, `js` (L1), `exec` (L2 RIIR), `linux` (L3 unkernel), and `--dir --commit`', () => {
    // 1. info
    const infoRes = runCli(['info']);
    expect(infoRes.status).toBe(0);
    const info = JSON.parse(infoRes.stdout);
    expect(info.tiers.l1).toContain('QuickJS');
    expect(info.tiers.l2).toContain('RIIR');
    expect(info.tiers.l3).toContain('unkernel');

    // 2. L1 TypeScript execution
    const jsRes = runCli(['js', '--json', 'const n: number = 21 * 2; console.log("ok"); return n;']);
    expect(jsRes.status).toBe(0);
    const jsJson = JSON.parse(jsRes.stdout);
    expect(jsJson.tier).toBe('l1');
    expect(jsJson.value).toBe(42);
    expect(jsJson.stdout).toBe('ok\n');

    // 2b. L1 Python (@pydantic/monty) execution
    const pyRes = runCli(['py', '--json', 'print("hi-py"); sum(x * x for x in range(5))']);
    expect(pyRes.status).toBe(0);
    const pyJson = JSON.parse(pyRes.stdout);
    expect(pyJson.tier).toBe('py');
    expect(pyJson.value).toBe(30);
    expect(pyJson.stdout).toBe('hi-py\n');

    // 3. L2 Bash + RIIR pipeline + shell-triggered `node` & `python3` (native Wasmtime 51, no JSPI required)
    const l2Res = runCli([
      'exec',
      '--json',
      `printf "b\\na\\nb\\n" | sort | uniq -c | awk '{print $1 ":" $2}'; node -p "6*7"; python3 -c "print(6*7)"`,
    ]);
    expect(l2Res.status).toBe(0);
    const l2Json = JSON.parse(l2Res.stdout);
    expect(l2Json.tier).toBe('l2');
    expect(l2Json.stdout).toBe('1:a\n2:b\n42\n42\n');

    // 4. L3 unkernel Wasm-Linux (auto-bootstraps JSPI transparently on Node 24+)
    if (supportsL3) {
      const l3Res = runCli(['linux', 'uname -s']);
      expect(l3Res.status).toBe(0);
      expect(l3Res.stdout.trim()).toBe('Linux');
    }

    // 4b. Minimal mode (`--no-l3`): disables L3 cleanly in `info`, `exec`, and `linux`
    const minInfoRes = runCli(['info', '--no-l3']);
    expect(minInfoRes.status).toBe(0);
    const minInfo = JSON.parse(minInfoRes.stdout);
    expect(minInfo.l3Available).toBe(false);
    expect(minInfo.tiers.l3).toContain('disabled');

    const minExecRes = runCli(['exec', '--no-l3', '--json', 'echo minimal-ok']);
    expect(minExecRes.status).toBe(0);
    expect(JSON.parse(minExecRes.stdout).tier).toBe('l2');

    const minLinuxRes = runCli(['linux', '--no-l3', 'uname -s']);
    expect(minLinuxRes.status).toBe(1);
    expect(minLinuxRes.stderr).toContain('disabled');

    // 5. Safe --dir CoW overlay + --commit
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-cli-dir-'));
    try {
      fs.writeFileSync(path.join(tmpDir, 'msg.txt'), 'before\n');

      // Without --commit: host dir untouched
      const dryRes = runCli(['exec', '--dir', tmpDir, 'echo after > /work/msg.txt']);
      expect(dryRes.status).toBe(0);
      expect(fs.readFileSync(path.join(tmpDir, 'msg.txt'), 'utf8')).toBe('before\n');

      // With --commit: host dir updated
      const commitRes = runCli(['exec', '--dir', tmpDir, '--commit', 'echo after > /work/msg.txt']);
      expect(commitRes.status).toBe(0);
      expect(fs.readFileSync(path.join(tmpDir, 'msg.txt'), 'utf8')).toBe('after\n');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }, 30_000);
});
