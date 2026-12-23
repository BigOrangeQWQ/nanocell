import { describe, expect, it } from 'vitest';
import { createNanocell, getToolboxMetadata, selectShellRuntime } from '../src/index.js';

/**
 * Build a minimal valid uncompressed ZIP archive whose single entry uses raw (non-UTF-8)
 * filename bytes (e.g. GBK-encoded Chinese filename with general purpose bit 11 cleared,
 * matching archives created by Windows Explorer on Chinese locales).
 */
function buildRawFilenameZip(rawNameBytes: Uint8Array, contentBytes: Uint8Array): Uint8Array {
  const crcTable = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    crcTable[n] = c >>> 0;
  }
  let crc = 0xffffffff;
  for (let i = 0; i < contentBytes.length; i++) {
    crc = crcTable[(crc ^ contentBytes[i]!) & 0xff]! ^ (crc >>> 8);
  }
  crc = (crc ^ 0xffffffff) >>> 0;

  const localHeaderLen = 30 + rawNameBytes.length;
  const centralHeaderLen = 46 + rawNameBytes.length;
  const eocdLen = 22;
  const totalLen = localHeaderLen + contentBytes.length + centralHeaderLen + eocdLen;
  const buf = new Uint8Array(totalLen);
  const view = new DataView(buf.buffer);

  // Local file header (flag bit 11 = 0 -> legacy non-UTF-8 OEM/GBK name)
  let off = 0;
  view.setUint32(off, 0x04034b50, true);
  view.setUint16(off + 4, 20, true); // version needed
  view.setUint16(off + 6, 0x0000, true); // flags (UTF-8 bit cleared!)
  view.setUint16(off + 8, 0, true); // stored
  view.setUint32(off + 14, crc, true);
  view.setUint32(off + 18, contentBytes.length, true);
  view.setUint32(off + 22, contentBytes.length, true);
  view.setUint16(off + 26, rawNameBytes.length, true);
  buf.set(rawNameBytes, off + 30);
  off += localHeaderLen;

  buf.set(contentBytes, off);
  off += contentBytes.length;

  const cdOffset = off;
  view.setUint32(off, 0x02014b50, true);
  view.setUint16(off + 4, 20, true);
  view.setUint16(off + 6, 20, true);
  view.setUint16(off + 8, 0x0000, true); // flags (UTF-8 bit cleared!)
  view.setUint16(off + 10, 0, true);
  view.setUint32(off + 16, crc, true);
  view.setUint32(off + 20, contentBytes.length, true);
  view.setUint32(off + 24, contentBytes.length, true);
  view.setUint16(off + 28, rawNameBytes.length, true);
  view.setUint32(off + 42, 0, true); // local header offset
  buf.set(rawNameBytes, off + 46);
  off += centralHeaderLen;

  view.setUint32(off, 0x06054b50, true);
  view.setUint16(off + 8, 1, true);
  view.setUint16(off + 10, 1, true);
  view.setUint32(off + 12, centralHeaderLen, true);
  view.setUint32(off + 16, cdOffset, true);

  return buf;
}

describe('Universal Core Sandbox archive.wasm toolbox & upgraded zip/unzip', () => {
  it('registers archive.wasm commands and keeps bzip2/xz/7z/zstd/ouch/unar on Core Sandbox', () => {
    const meta = getToolboxMetadata();
    expect(meta.wasmFiles).toContain('archive.wasm');
    expect(meta.wasmFiles).not.toContain('tar.wasm');
    for (const cmd of [
      'tar',
      'zip',
      'unzip',
      'gzip',
      'gunzip',
      'zcat',
      '7z',
      '7za',
      'zstd',
      'unzstd',
      'zstdcat',
      'xz',
      'unxz',
      'xzcat',
      'bzip2',
      'bunzip2',
      'bzcat',
      'ouch',
      'unar',
      'lsar',
    ]) {
      expect(meta.wasmToolboxCommands).toContain(cmd);
      expect(selectShellRuntime(`${cmd} --help`, 'auto', { osAvailable: true })).toBe('bash');
    }
  });

  it(
    'handles tar (gz/bz2/xz/zst/bsdtar), 7z (with AES-256 password), zstd/xz/bzip2 streams, and ouch',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      await cell.seedFiles({
        '/work/src/hello.txt': 'hello archive world\n',
        '/work/src/sub/data.json': '{"ok":true,"n":42}\n',
      });

      // 1. tar with gzip, bzip2, xz, and zstd
      const tarAll = await cell.exec(
        [
          'tar -czf /work/a.tar.gz -C /work src',
          'tar -cjf /work/a.tar.bz2 -C /work src',
          'tar -cJf /work/a.tar.xz -C /work src',
          'tar --zstd -cf /work/a.tar.zst -C /work src',
          'mkdir -p /work/ex_bz2 /work/ex_xz /work/ex_zst',
          'tar -xf /work/a.tar.bz2 -C /work/ex_bz2',
          'tar -xf /work/a.tar.xz -C /work/ex_xz',
          'tar -xf /work/a.tar.zst -C /work/ex_zst',
          'cat /work/ex_bz2/src/hello.txt',
          'cat /work/ex_xz/src/sub/data.json',
          'cat /work/ex_zst/src/hello.txt',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(tarAll.exitCode, tarAll.stderr).toBe(0);
      expect(tarAll.stdout).toBe(
        'hello archive world\n{"ok":true,"n":42}\nhello archive world\n'
      );

      // 2. 7z create + AES-256 encrypted 7z + wrong password rejected + bsdtar extract
      const sevenZ = await cell.exec(
        [
          '7z a /work/plain.7z /work/src',
          '7z a -pTopSecret99 /work/secret.7z /work/src',
          '7z l --json /work/plain.7z | jq -r ".format"',
          '7z x -pTopSecret99 -o/work/ex_7z /work/secret.7z',
          'cat /work/ex_7z/work/src/hello.txt',
          'mkdir -p /work/ex_bsdtar && tar -xf /work/plain.7z -C /work/ex_bsdtar',
          'cat /work/ex_bsdtar/work/src/sub/data.json',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(sevenZ.exitCode, sevenZ.stderr).toBe(0);
      expect(sevenZ.stdout).toBe('7z\nhello archive world\n{"ok":true,"n":42}\n');

      const bad7z = await cell.exec('7z x -pWrongPwd -o/work/bad7z /work/secret.7z', {
        runtime: 'bash',
      });
      expect(bad7z.exitCode).not.toBe(0);

      // 3. Single-stream CLI pipes: zstd, xz, bzip2
      const streams = await cell.exec(
        [
          'printf "zstd-stream-ok" | zstd -c | zstdcat',
          'echo ""',
          'printf "xz-stream-ok" | xz -c | xzcat',
          'echo ""',
          'printf "bz2-stream-ok" | bzip2 -c | bzcat',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(streams.exitCode, streams.stderr).toBe(0);
      expect(streams.stdout).toBe('zstd-stream-ok\nxz-stream-ok\nbz2-stream-ok');

      // 4. ouch: magic-byte format detection even on renamed `.bin`, plus `ouch cat`
      const ouchRes = await cell.exec(
        [
          'cp /work/a.tar.zst /work/mystery.bin',
          'ouch l --json /work/mystery.bin | jq -r ".format"',
          'ouch cat /work/mystery.bin src/sub/data.json',
          'ouch d /work/mystery.bin -d /work/ex_ouch',
          'cat /work/ex_ouch/src/hello.txt',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(ouchRes.exitCode, ouchRes.stderr).toBe(0);
      expect(ouchRes.stdout).toBe('tar.zst\n{"ok":true,"n":42}\nhello archive world\n');
    }
  );

  it(
    'repairs GBK Chinese ZIP filenames automatically in both native unzip and unar/lsar, and supports zip/unzip -P encryption',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      // GBK bytes for "测试报告.txt": 测(B2 E2) 试(CA D4) 报(B1 A8) 告(B8 E6) .txt
      const gbkName = Uint8Array.from([
        0xb2, 0xe2, 0xca, 0xd4, 0xb1, 0xa8, 0xb8, 0xe6, 0x2e, 0x74, 0x78, 0x74,
      ]);
      const payload = new TextEncoder().encode('中文内容 OK\n');
      const gbkZip = buildRawFilenameZip(gbkName, payload);
      cell.fs.writeFile('/work/win_gbk.zip', gbkZip);

      // 1. Native `unzip` auto-detects GBK and also accepts `-O gbk`
      const nativeUnzip = await cell.exec(
        [
          'unzip -l /work/win_gbk.zip',
          'unzip -q /work/win_gbk.zip -d /work/u1',
          'cat /work/u1/测试报告.txt',
          'unzip -q -O gbk /work/win_gbk.zip -d /work/u2',
          'cat /work/u2/测试报告.txt',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(nativeUnzip.exitCode, nativeUnzip.stderr).toBe(0);
      expect(nativeUnzip.stdout).toContain('测试报告.txt');
      expect(nativeUnzip.stdout).toContain('中文内容 OK');

      // 2. `lsar` and `unar` auto-detect GBK encoding too
      const unarRes = await cell.exec(
        [
          `lsar --json /work/win_gbk.zip | jq -r '.entries[0].encoding + ":" + .entries[0].name'`,
          'unar -q -o /work/u3 /work/win_gbk.zip',
          'cat /work/u3/测试报告.txt',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(unarRes.exitCode, unarRes.stderr).toBe(0);
      expect(unarRes.stdout).toBe('GB18030:测试报告.txt\n中文内容 OK\n');

      // 3. Native `zip -P` + `unzip -P` AES-256 encryption & listing without password
      await cell.seedFiles({ '/work/secret.txt': 'classified-payload\n' });
      const encZip = await cell.exec(
        [
          'zip -q -P MyPass123 /work/enc.zip secret.txt',
          'unzip -l /work/enc.zip',
          'unzip -q -P MyPass123 /work/enc.zip -d /work/u_enc',
          'cat /work/u_enc/secret.txt',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(encZip.exitCode, encZip.stderr).toBe(0);
      expect(encZip.stdout).toContain('secret.txt');
      expect(encZip.stdout).toContain('classified-payload');

      const noPwd = await cell.exec('unzip -q /work/enc.zip -d /work/u_fail', { runtime: 'bash' });
      expect(noPwd.exitCode).not.toBe(0);
      expect(noPwd.stderr).toContain('-P');
    }
  );
});

describe('Native time-awareness builtins (date, cal, dadd, ddiff) and session timezone', () => {
  it('registers date, cal, dadd, ddiff as native engine builtins', () => {
    const meta = getToolboxMetadata();
    for (const cmd of ['date', 'cal', 'dadd', 'ddiff']) {
      expect(meta.nativeBuiltinCommands).toContain(cmd);
    }
  });

  it(
    'supports full IANA TZ, GNU -d parsing, Excel serial dates, --json snapshot, and session timezone',
    { timeout: 30_000 },
    async () => {
      await using cell = createNanocell({ os: false, timezone: 'Asia/Tokyo' });
      await cell.seedFiles({ '/work/stamp.txt': 'hi\n' });

      // 1. Session timezone default (`Asia/Tokyo` +09:00) and per-command `TZ=` override
      // 1766392200 = 2025-12-22T08:30:00Z
      const tzRes = await cell.exec(
        [
          'date -d "@1766392200" +%Y-%m-%dT%H:%M:%S%:z',
          'TZ=Asia/Shanghai date -d "@1766392200" +%Y-%m-%dT%H:%M:%S%:z',
          'TZ=America/New_York date -d "@1766392200" +%Y-%m-%dT%H:%M:%S%:z',
          'date -u -d "@1766392200" -Iseconds',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(tzRes.exitCode, tzRes.stderr).toBe(0);
      expect(tzRes.stdout.trim().split('\n')).toEqual([
        '2025-12-22T17:30:00+09:00',
        '2025-12-22T16:30:00+08:00',
        '2025-12-22T03:30:00-05:00',
        '2025-12-22T08:30:00+00:00',
      ]);

      // 2. Per-exec env.TZ overrides session timezone
      const overrideRes = await cell.exec('date -d "@1766392200" +%Z', {
        runtime: 'bash',
        env: { TZ: 'UTC' },
      });
      expect(overrideRes.exitCode, overrideRes.stderr).toBe(0);
      expect(overrideRes.stdout.trim()).toBe('UTC');

      // 3. Excel serial date & structured --json snapshot & -r VFS file mtime
      const jsonRes = await cell.exec('date -u -d "excel:46013.5" --json', { runtime: 'bash' });
      expect(jsonRes.exitCode, jsonRes.stderr).toBe(0);
      const snap = JSON.parse(jsonRes.stdout);
      expect(snap.date).toBe('2025-12-22');
      expect(snap.time).toBe('12:00:00');
      expect(snap.weekday).toBe('Monday');
      expect(snap.quarter).toBe(4);
      expect(snap.isWorkday).toBe(true);
      expect(snap.excelSerial).toBe(46013.5);

      const refRes = await cell.exec('date -u -r /work/stamp.txt +%Y', { runtime: 'bash' });
      expect(refRes.exitCode, refRes.stderr).toBe(0);
      expect(Number(refRes.stdout.trim())).toBeGreaterThanOrEqual(2025);
    }
  );

  it(
    'supports cal, dadd (with business days & month alignment), and ddiff',
    { timeout: 30_000 },
    async () => {
      await using cell = createNanocell({ os: false, timezone: 'Asia/Shanghai' });

      // 1. cal text + monday/week flags + JSON
      const calRes = await cell.exec('cal -m -w 12 2026', { runtime: 'bash' });
      expect(calRes.exitCode, calRes.stderr).toBe(0);
      expect(calRes.stdout).toContain('December 2026');
      expect(calRes.stdout).toContain('Wk Mo Tu We Th Fr Sa Su');
      expect(calRes.stdout).toContain('31');

      const calJsonRes = await cell.exec('cal 12 2026 --json', { runtime: 'bash' });
      expect(calJsonRes.exitCode, calJsonRes.stderr).toBe(0);
      const calJson = JSON.parse(calJsonRes.stdout);
      expect(calJson.year).toBe(2026);
      expect(calJson.month).toBe(12);
      expect(calJson.daysInMonth).toBe(31);
      expect(calJson.firstWeekday).toBe('Tuesday');

      // 2. dadd: business days, month-end clamping, stdin pipe
      const daddRes = await cell.exec(
        [
          'dadd 2026-12-22 +5b',
          'dadd 2026-01-31 +1m',
          'echo 2026-12-22 | dadd - +2w',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(daddRes.exitCode, daddRes.stderr).toBe(0);
      expect(daddRes.stdout.trim().split('\n')).toEqual([
        '2026-12-29',
        '2026-02-28',
        '2027-01-05',
      ]);

      // 3. ddiff: calendar days, business days, JSON breakdown
      const ddiffRes = await cell.exec(
        [
          'ddiff 2026-12-22 2026-12-29',
          'ddiff -f %b 2026-12-22 2026-12-29',
          'ddiff --json 2026-12-22 2026-12-29 | jq -r ".days,.businessDays,.weeks"',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(ddiffRes.exitCode, ddiffRes.stderr).toBe(0);
      expect(ddiffRes.stdout.trim().split('\n')).toEqual(['7', '5', '7', '5', '1']);
    }
  );
});

describe('Native sleep and timeout builtins', () => {
  it('registers sleep and timeout as native engine builtins', () => {
    const meta = getToolboxMetadata();
    expect(meta.nativeBuiltinCommands).toContain('sleep');
    expect(meta.nativeBuiltinCommands).toContain('timeout');
  });

  it(
    'supports native sleep (zero, fractional, multi-operand, and error validation)',
    { timeout: 30_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      // Warm up brush before timing checks
      await cell.exec('true', { runtime: 'bash' });

      const t0 = Date.now();
      const ok = await cell.exec('sleep 0 && sleep 0.03 0.02s && echo done', { runtime: 'bash' });
      const elapsed = Date.now() - t0;
      expect(ok.exitCode, ok.stderr).toBe(0);
      expect(ok.stdout.trim()).toBe('done');
      expect(elapsed).toBeGreaterThanOrEqual(40);

      const missing = await cell.exec('sleep', { runtime: 'bash' });
      expect(missing.exitCode).toBe(1);
      expect(missing.stderr).toContain('missing operand');

      const bad = await cell.exec('sleep 10 bogus', { runtime: 'bash' });
      expect(bad.exitCode).toBe(1);
      expect(bad.stderr).toContain('invalid time interval');
    }
  );

  it(
    'supports timeout normal completion, flag passthrough, pipes, shebangs, and 0/inf disable',
    { timeout: 30_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      await cell.seedFiles({
        '/work/greet.sh': '#!/bin/sh\necho "hello $1"\n',
      });

      // Normal completion + command flags (`-la` must not be parsed by timeout) + exit code preservation
      const res = await cell.exec(
        [
          'timeout 5s echo -n ok && echo ""',
          'echo "piped" | timeout 5s cat',
          'timeout 0 sleep 0.02 && echo zero-ok',
          'timeout inf sleep 0.02 && echo inf-ok',
          'chmod +x /work/greet.sh && timeout 5s /work/greet.sh world',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(res.exitCode, res.stderr).toBe(0);
      expect(res.stdout.trim().split('\n')).toEqual([
        'ok',
        'piped',
        'zero-ok',
        'inf-ok',
        'hello world',
      ]);

      // Non-zero child exit status is preserved when command finishes before timeout
      const childErr = await cell.exec('timeout 5s sh -c "exit 42"', { runtime: 'bash' });
      expect(childErr.exitCode).toBe(42);
    }
  );

  it(
    'terminates timed-out sleep, nested shells, and JS/Python loops with GNU exit codes',
    { timeout: 30_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      // Warm up brush before timed assertions
      await cell.exec('true', { runtime: 'bash' });

      // 1. Standard timeout -> exit 124
      const t0 = Date.now();
      const timedOut = await cell.exec('timeout 0.1s sleep 10', { runtime: 'bash' });
      expect(timedOut.exitCode).toBe(124);
      expect(Date.now() - t0).toBeLessThan(3_000);

      // 2. Nested subshell with child sleep is aborted cleanly on timeout
      const nested = await cell.exec('timeout 0.1s bash -c "sleep 10; echo never"', {
        runtime: 'bash',
      });
      expect(nested.exitCode).toBe(124);
      expect(nested.stdout).toBe('');

      // 3. --preserve-status, -s/--signal, -k/--kill-after, --foreground, -v/--verbose
      const preserveDefault = await cell.exec('timeout --preserve-status 0.08s sleep 10', {
        runtime: 'bash',
      });
      expect(preserveDefault.exitCode).toBe(143); // 128 + SIGTERM(15)

      const preserveKill = await cell.exec(
        'timeout --foreground -v -k 1s -s KILL --preserve-status 0.08s sleep 10',
        { runtime: 'bash' }
      );
      expect(preserveKill.exitCode).toBe(137); // 128 + SIGKILL(9)
      expect(preserveKill.stderr).toContain("sending signal KILL to command 'sleep'");

      // 4. Embedded QuickJS & Monty infinite loops are preempted cleanly
      const jsLoop = await cell.exec('timeout 0.15s node -e "while (true) {}"', {
        runtime: 'bash',
      });
      expect(jsLoop.exitCode).toBe(124);

      const pyLoop = await cell.exec('timeout 0.15s python3 -c "while True: pass"', {
        runtime: 'bash',
      });
      expect(pyLoop.exitCode).toBe(124);

      // 5. GNU error exit codes: 125 (usage/arg error) and 127 (command not found)
      const missingArg = await cell.exec('timeout 1s', { runtime: 'bash' });
      expect(missingArg.exitCode).toBe(125);

      const badDur = await cell.exec('timeout -- -1s echo hi', { runtime: 'bash' });
      expect(badDur.exitCode).toBe(125);

      const badSig = await cell.exec('timeout -s NOTASIG 1s echo hi', { runtime: 'bash' });
      expect(badSig.exitCode).toBe(125);

      const notFound = await cell.exec('timeout 1s definitely_no_such_cmd_xyz', {
        runtime: 'bash',
      });
      expect(notFound.exitCode).toBe(127);
    }
  );
});
