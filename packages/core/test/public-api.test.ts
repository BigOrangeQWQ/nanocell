import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  VfsError,
  createNanocell,
  isMontyUnsupportedError,
  isQuickJsUnsupportedError,
  type L3RuntimeLike,
  type MountRequest,
} from '../src/index.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('Nanocell Public API (Style 1 namespaces, exec*, fs, seedFiles, mount ro)', () => {
  it('unifies execution methods under exec* and removes legacy runJs/runPy', async () => {
    await using cell = createNanocell({ l3: false });

    expect('runJs' in cell).toBe(false);
    expect('runPy' in cell).toBe(false);
    expect(typeof cell.exec).toBe('function');
    expect(typeof cell.execBash).toBe('function');
    expect(typeof cell.execJs).toBe('function');
    expect(typeof cell.execPy).toBe('function');
    expect(typeof cell.execLinux).toBe('function');

    const js = await cell.execJs('const n: number = 6 * 7; return n;');
    expect(js.tier).toBe('l1');
    expect(js.exitCode).toBe(0);
    expect(js.value).toBe(42);

    const jsErr = await cell.execJs('throw new Error("boom-js")');
    expect(jsErr.tier).toBe('l1');
    expect(jsErr.exitCode).toBe(1);
    expect(jsErr.error).toContain('boom-js');

    const py = await cell.execPy('sum([1, 2, 3, 4])');
    expect(py.tier).toBe('py');
    expect(py.exitCode).toBe(0);
    expect(py.value).toBe(10);

    const pyErr = await cell.execPy('1 / 0');
    expect(pyErr.tier).toBe('py');
    expect(pyErr.exitCode).toBe(1);
    expect(pyErr.error).toBeTruthy();

    const sh = await cell.execBash('echo hello-exec');
    expect(sh.tier).toBe('l2');
    expect(sh.exitCode).toBe(0);
    expect(sh.stdout).toBe('hello-exec\n');
  });

  it('supports cell.fs.* with relative/absolute paths and privileged option toggling PolicyVfs', async () => {
    await using cell = createNanocell({
      l3: false,
      excludeSecrets: true,
      policy: {
        rules: [
          { prefix: '/work/ro', access: 'ro' },
          { prefix: '/work/secret', access: 'deny' },
        ],
      },
    });

    // Normal relative & absolute operations on rw paths
    cell.fs.mkdir('sub/nested', { recursive: true });
    cell.fs.writeFile('sub/nested/hello.txt', 'hello');
    cell.fs.appendFile('sub/nested/hello.txt', ' world\n');
    expect(cell.fs.exists('sub/nested/hello.txt')).toBe(true);
    expect(cell.fs.readTextFile('sub/nested/hello.txt')).toBe('hello world\n');
    expect(Buffer.from(cell.fs.readFile('/work/sub/nested/hello.txt')).toString('utf8')).toBe(
      'hello world\n'
    );
    expect(cell.fs.stat('sub/nested/hello.txt').size).toBe(12);

    cell.fs.copyFile('sub/nested/hello.txt', 'sub/nested/copy.txt');
    cell.fs.rename('sub/nested/copy.txt', 'sub/nested/moved.txt');
    expect(cell.fs.listDir('sub/nested').map((e) => e.name).sort()).toEqual([
      'hello.txt',
      'moved.txt',
    ]);
    cell.fs.rm('sub/nested/moved.txt');
    expect(cell.fs.exists('sub/nested/moved.txt')).toBe(false);

    // Privileged write into policy-restricted (ro, deny, secret) paths succeeds
    cell.fs.writeFile('ro/spec.txt', 'v1\n', { recursive: true, privileged: true });
    cell.fs.writeFile('secret/token.txt', 'TOP_SECRET\n', { recursive: true, privileged: true });
    cell.fs.writeFile('.env', 'API_KEY=123\n', { privileged: true });

    // Default (privileged: false) enforces PolicyVfs + excludeSecrets
    expect(cell.fs.readTextFile('ro/spec.txt')).toBe('v1\n');
    expect(() => cell.fs.writeFile('ro/spec.txt', 'mutated')).toThrow(VfsError);
    expect(() => cell.fs.appendFile('ro/spec.txt', 'x')).toThrow(VfsError);
    expect(() => cell.fs.rm('ro/spec.txt')).toThrow(VfsError);

    expect(cell.fs.exists('secret/token.txt')).toBe(false);
    expect(() => cell.fs.readTextFile('secret/token.txt')).toThrow(VfsError);
    expect(cell.fs.exists('.env')).toBe(false);
    expect(() => cell.fs.readTextFile('.env')).toThrow(VfsError);
    expect(cell.fs.listDir().map((e) => e.name)).not.toContain('.env');
    expect(cell.fs.listDir().map((e) => e.name)).not.toContain('secret');

    // Passing { privileged: true } bypasses PolicyVfs + excludeSecrets
    expect(cell.fs.exists('secret/token.txt', { privileged: true })).toBe(true);
    expect(cell.fs.readTextFile('secret/token.txt', { privileged: true })).toBe('TOP_SECRET\n');
    expect(cell.fs.exists('.env', { privileged: true })).toBe(true);
    expect(cell.fs.readTextFile('.env', { privileged: true })).toBe('API_KEY=123\n');
    expect(cell.fs.listDir(undefined, { privileged: true }).map((e) => e.name)).toContain('.env');
    cell.fs.writeFile('ro/spec.txt', 'v2\n', { privileged: true });
    expect(cell.fs.readTextFile('ro/spec.txt')).toBe('v2\n');
    cell.fs.rm('secret/token.txt', { privileged: true });
    expect(cell.fs.exists('secret/token.txt', { privileged: true })).toBe(false);
  });

  it('supports cell.seedFiles and cell.fs.seedFiles with privileged default true and opt-in policy enforcement', async () => {
    await using cell = createNanocell({
      l3: false,
      excludeSecrets: true,
      policy: {
        rules: [{ prefix: '/work/ro', access: 'ro' }],
      },
    });

    // Chainable cell.seedFiles defaults to privileged: true (can seed ro & absolute paths)
    const ret = cell.seedFiles({
      'ro/readme.md': '# Read Only\n',
      'bin/data.bin': new Uint8Array([1, 2, 3, 4]),
      '/etc/app.conf': 'mode=test\n',
    });
    expect(ret).toBe(cell);

    expect(cell.fs.readTextFile('ro/readme.md')).toBe('# Read Only\n');
    expect(Array.from(cell.fs.readFile('bin/data.bin'))).toEqual([1, 2, 3, 4]);
    expect(cell.fs.readTextFile('/etc/app.conf')).toBe('mode=test\n');

    // cell.fs.seedFiles with custom baseDir
    cell.fs.seedFiles(
      { 'a.txt': 'alpha\n', 'nested/b.txt': 'beta\n' },
      { baseDir: '/work/fixtures' }
    );
    expect(cell.fs.readTextFile('/work/fixtures/a.txt')).toBe('alpha\n');
    expect(cell.fs.readTextFile('/work/fixtures/nested/b.txt')).toBe('beta\n');

    // Opt-in policy enforcement (`privileged: false`) rejects writes into ro and secret paths
    expect(() =>
      cell.seedFiles({ 'ro/blocked.txt': 'nope' }, { privileged: false })
    ).toThrow(VfsError);
    expect(() =>
      cell.fs.seedFiles({ '.env': 'SECRET=1' }, { privileged: false })
    ).toThrow(VfsError);
    expect(cell.fs.exists('ro/blocked.txt', { privileged: true })).toBe(false);
    expect(cell.fs.exists('.env', { privileged: true })).toBe(false);

    // Works seamlessly with snapshots & diff
    const snap = cell.snapshot('seeded');
    cell.fs.writeFile('fixtures/a.txt', 'alpha-v2\n');
    expect(cell.diff(snap.id).map((d) => `${d.kind}:${d.path}`)).toEqual([
      'modified:/work/fixtures/a.txt',
    ]);
    cell.rollback(snap.id);
    expect(cell.fs.readTextFile('fixtures/a.txt')).toBe('alpha\n');
  });

  it('supports ro?: boolean shorthand on mount(), mounts config, and requestMount(), rejecting mode/ro conflicts', async () => {
    const dirRo = makeTempDir('nanocell-api-ro-');
    const dirCow = makeTempDir('nanocell-api-cow-');
    const dirInit = makeTempDir('nanocell-api-init-');
    try {
      fs.writeFileSync(path.join(dirRo, 'ro.txt'), 'readonly\n');
      fs.writeFileSync(path.join(dirCow, 'cow.txt'), 'editable\n');
      fs.writeFileSync(path.join(dirInit, 'init.txt'), 'startup-ro\n');

      const seen: MountRequest[] = [];
      await using cell = createNanocell({
        l3: false,
        mounts: [{ hostDir: dirInit, guestPath: '/mnt/init', ro: true }],
        onMountRequest: (req) => {
          seen.push(req);
          return { decision: req.mode };
        },
      });

      // Startup mount with `ro: true`
      expect(cell.listMounts()).toEqual([
        { guestPath: '/mnt/init', hostDir: dirInit, mode: 'ro' },
      ]);
      expect(cell.fs.readTextFile('/mnt/init/init.txt')).toBe('startup-ro\n');
      expect(() => cell.fs.writeFile('/mnt/init/init.txt', 'nope')).toThrow(VfsError);

      // Dynamic mount with `ro: true` and `ro: false`
      const mRo = cell.mount({ hostDir: dirRo, guestPath: '/mnt/ro', ro: true });
      const mCow = cell.mount({ hostDir: dirCow, guestPath: '/mnt/cow', ro: false });
      expect(mRo.mode).toBe('ro');
      expect(mCow.mode).toBe('cow');

      expect(() => cell.fs.writeFile('/mnt/ro/ro.txt', 'nope')).toThrow(VfsError);
      cell.fs.writeFile('/mnt/cow/cow.txt', 'edited-in-cow\n');
      expect(cell.fs.readTextFile('/mnt/cow/cow.txt')).toBe('edited-in-cow\n');
      expect(fs.readFileSync(path.join(dirCow, 'cow.txt'), 'utf8')).toBe('editable\n');

      // Consistent mode + ro combination is allowed
      cell.unmount('/mnt/ro');
      const mConsistent = cell.mount({
        hostDir: dirRo,
        guestPath: '/mnt/ro',
        mode: 'ro',
        ro: true,
      });
      expect(mConsistent.mode).toBe('ro');

      // Conflicting mode + ro throws
      expect(() =>
        cell.mount({ hostDir: dirRo, guestPath: '/mnt/bad', mode: 'cow', ro: true })
      ).toThrow(/Conflicting mount options/);
      expect(() =>
        cell.mount({ hostDir: dirRo, guestPath: '/mnt/bad', mode: 'ro', ro: false })
      ).toThrow(/Conflicting mount options/);

      // requestMount with `ro: true` and `ro: false`
      cell.unmount('/mnt/ro');
      cell.unmount('/mnt/cow');

      const reqRo = await cell.requestMount({
        hostDir: dirRo,
        guestPath: '/mnt/req-ro',
        ro: true,
      });
      expect(reqRo).toMatchObject({ granted: true, mode: 'ro', guestPath: '/mnt/req-ro' });

      const reqCow = await cell.requestMount({
        hostDir: dirCow,
        guestPath: '/mnt/req-cow',
        ro: false,
      });
      expect(reqCow).toMatchObject({ granted: true, mode: 'cow', guestPath: '/mnt/req-cow' });
      expect(seen.map((r) => r.mode)).toEqual(['ro', 'cow']);

      // Conflicting mode + ro on requestMount rejects
      await expect(
        cell.requestMount({ hostDir: dirRo, guestPath: '/mnt/bad', mode: 'ro', ro: false })
      ).rejects.toThrow(/Conflicting mount options/);

      // JSON host.requestMount tool also supports `ro` and rejects conflicts
      cell.unmount('/mnt/req-cow');
      const l1Tool = await cell.execJs(`
        const ok = await tools.call("host.requestMount", [JSON.stringify({
          hostDir: ${JSON.stringify(dirCow)},
          guestPath: "/mnt/tool-cow",
          ro: false
        })]);
        const conflict = await tools.call("host.requestMount", [JSON.stringify({
          hostDir: ${JSON.stringify(dirRo)},
          guestPath: "/mnt/tool-bad",
          mode: "cow",
          ro: true
        })]);
        return {
          okExit: ok.exitCode,
          okPayload: JSON.parse(ok.stdout),
          conflictExit: conflict.exitCode,
          conflictErr: conflict.stderr
        };
      `);
      expect(l1Tool.exitCode).toBe(0);
      expect(l1Tool.value).toMatchObject({
        okExit: 0,
        okPayload: { granted: true, mode: 'cow', guestPath: '/mnt/tool-cow' },
        conflictExit: 2,
      });
      expect((l1Tool.value as { conflictErr: string }).conflictErr).toContain(
        'Conflicting mount options'
      );
    } finally {
      fs.rmSync(dirRo, { recursive: true, force: true });
      fs.rmSync(dirCow, { recursive: true, force: true });
      fs.rmSync(dirInit, { recursive: true, force: true });
    }
  });

  it('supports createNanocell({ files }) with mode, cell.fs.privileged view, and POSIX meta/symlink ops', async () => {
    await using cell = createNanocell({
      l3: false,
      excludeSecrets: true,
      policy: {
        rules: [
          { prefix: '/work/ro', access: 'ro' },
          { prefix: '/work/secret', access: 'deny' },
        ],
      },
      files: {
        'ro/config.json': '{"v":1}\n',
        'secret/api.key': 'KEY_XYZ\n',
        '.env': 'TOKEN=abc\n',
        'bin/hello.sh': {
          content: '#!/bin/sh\necho seeded-exec-ok\n',
          mode: 0o755,
        },
      },
    });

    // Declarative startup seeding + mode preserved
    expect(cell.fs.readTextFile('ro/config.json')).toBe('{"v":1}\n');
    expect(cell.fs.stat('bin/hello.sh').mode & 0o777).toBe(0o755);

    const runScript = await cell.execBash('test -x /work/bin/hello.sh && source /work/bin/hello.sh');
    expect(runScript.exitCode).toBe(0);
    expect(runScript.stdout.trim()).toBe('seeded-exec-ok');

    // cell.fs.privileged.* bypasses PolicyVfs + excludeSecrets without per-call options
    expect(cell.fs.exists('secret/api.key')).toBe(false);
    expect(cell.fs.exists('.env')).toBe(false);
    expect(cell.fs.privileged.exists('secret/api.key')).toBe(true);
    expect(cell.fs.privileged.readTextFile('secret/api.key')).toBe('KEY_XYZ\n');
    expect(cell.fs.privileged.readTextFile('.env')).toBe('TOKEN=abc\n');
    cell.fs.privileged.writeFile('ro/config.json', '{"v":2}\n');
    expect(cell.fs.readTextFile('ro/config.json')).toBe('{"v":2}\n');
    // Explicit { privileged: false } still overrides the privileged view
    expect(() => cell.fs.privileged.readTextFile('.env', { privileged: false })).toThrow(VfsError);

    // POSIX metadata & symlink helpers on cell.fs
    cell.fs.chmod('bin/hello.sh', 0o644);
    expect(cell.fs.stat('bin/hello.sh').mode & 0o777).toBe(0o644);
    expect(() => cell.fs.chmod('ro/config.json', 0o600)).toThrow(VfsError);
    cell.fs.privileged.chmod('ro/config.json', 0o600);
    expect(cell.fs.stat('ro/config.json').mode & 0o777).toBe(0o600);

    cell.fs.writeFile('target.txt', 'link-target\n');
    cell.fs.symlink('target.txt', 'alias.txt');
    expect(cell.fs.lstat('alias.txt').type).toBe('symlink');
    expect(cell.fs.stat('alias.txt').type).toBe('file');
    expect(cell.fs.readlink('alias.txt')).toBe('target.txt');
    expect(cell.fs.realpath('alias.txt')).toBe('/work/target.txt');
    expect(cell.fs.readTextFile('alias.txt')).toBe('link-target\n');
  });

  it('supports multi-step cell.atomic() transactions with rollback and nested checkpoints', async () => {
    await using cell = createNanocell({
      l3: false,
      files: { 'state.txt': 'v0\n' },
    });

    // Successful atomic workflow commits all changes and cleans up temporary snapshot
    const out = await cell.atomic(async (c) => {
      await c.execJs(`fs.writeFile('/work/state.txt', 'v1\\n');`);
      await c.execBash(`echo extra > /work/extra.txt`);
      return c.fs.readTextFile('state.txt').trim();
    });
    expect(out).toBe('v1');
    expect(cell.fs.readTextFile('state.txt')).toBe('v1\n');
    expect(cell.fs.readTextFile('extra.txt')).toBe('extra\n');
    expect(cell.listSnapshots()).toHaveLength(0);

    // Failed multi-step workflow rolls back every mutation across L1 + L2 + fs
    await expect(
      cell.atomic(async (c) => {
        c.fs.writeFile('state.txt', 'dirty\n');
        await c.execBash('echo temp > /work/temp.txt && rm /work/extra.txt');
        throw new Error('abort-tx');
      })
    ).rejects.toThrow('abort-tx');

    expect(cell.fs.readTextFile('state.txt')).toBe('v1\n');
    expect(cell.fs.exists('temp.txt')).toBe(false);
    expect(cell.fs.readTextFile('extra.txt')).toBe('extra\n');
    expect(cell.listSnapshots()).toHaveLength(0);

    // Nested atomic: inner failure can be caught without reverting outer step
    await cell.atomic(async (outer) => {
      outer.fs.writeFile('state.txt', 'outer-ok\n');
      await expect(
        outer.atomic(async (inner) => {
          inner.fs.writeFile('state.txt', 'inner-bad\n');
          throw new Error('inner-fail');
        })
      ).rejects.toThrow('inner-fail');
      expect(outer.fs.readTextFile('state.txt')).toBe('outer-ok\n');
    });
    expect(cell.fs.readTextFile('state.txt')).toBe('outer-ok\n');
    expect(cell.listSnapshots()).toHaveLength(0);
  });

  it('supports hostDirRo and hostDirMode on createNanocell() in native and JS modes', async () => {
    const dir = makeTempDir('nanocell-hostdir-ro-');
    try {
      fs.writeFileSync(path.join(dir, 'doc.txt'), 'immutable-host\n');

      // Native mode with hostDirRo: true
      await using nativeRo = createNanocell({ hostDir: dir, hostDirRo: true, l3: false });
      expect(nativeRo.listMounts()).toEqual([
        { guestPath: '/work', hostDir: dir, mode: 'ro' },
      ]);
      expect(nativeRo.fs.readTextFile('doc.txt')).toBe('immutable-host\n');
      expect(() => nativeRo.fs.writeFile('doc.txt', 'nope')).toThrow(VfsError);
      const bashRes = await nativeRo.execBash(
        'cat /work/doc.txt; echo nope > /work/doc.txt 2>/dev/null; echo "RC=$?"'
      );
      expect(bashRes.stdout).toContain('immutable-host');
      expect(bashRes.stdout).toContain('RC=1');

      // Non-native (JS) mode with hostDirMode: 'ro'
      await using jsRo = createNanocell({
        hostDir: dir,
        hostDirMode: 'ro',
        useNative: false,
        l3: false,
      });
      expect(jsRo.listMounts()).toEqual([{ guestPath: '/work', hostDir: dir, mode: 'ro' }]);
      expect(jsRo.fs.readTextFile('doc.txt')).toBe('immutable-host\n');
      expect(() => jsRo.fs.writeFile('doc.txt', 'nope')).toThrow(VfsError);

      // Conflicting hostDirMode + hostDirRo throws
      expect(() =>
        createNanocell({ hostDir: dir, hostDirMode: 'cow', hostDirRo: true, l3: false })
      ).toThrow(/Conflicting mount options/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('escalates Monty ModuleNotFoundError / NotImplementedError and QuickJS Node/ESM errors to L3 with pre-snapshot rollback', async () => {
    expect(isMontyUnsupportedError("ModuleNotFoundError: No module named 'sqlite3'")).toBe(true);
    expect(isMontyUnsupportedError('NotImplementedError: yield not supported')).toBe(true);
    expect(isMontyUnsupportedError('ZeroDivisionError: division by zero')).toBe(false);

    expect(
      isQuickJsUnsupportedError("'import', and 'export' cannot be used outside of module code")
    ).toBe(true);
    expect(isQuickJsUnsupportedError("ReferenceError: 'require' is not defined")).toBe(true);
    expect(isQuickJsUnsupportedError("ReferenceError: 'process' is not defined")).toBe(true);
    expect(isQuickJsUnsupportedError("ReferenceError: 'myTypo' is not defined")).toBe(false);

    // 1. Mock L3 runtime with real `python3` and `node` available
    const l3Calls: Array<{
      cmd: string | readonly [string, ...string[]];
      pathEnv?: string;
    }> = [];
    const mockL3: L3RuntimeLike = {
      booted: true,
      async exec(cmd, opts) {
        l3Calls.push({ cmd, pathEnv: opts?.env?.PATH });
        const argv = Array.isArray(cmd) ? cmd : ['/bin/sh', '-c', cmd];
        return {
          exitCode: 0,
          stdout: `L3_OK:${argv[0]}:${argv.slice(1).join('|')}\n`,
          stderr: '',
          durationMs: 1,
        };
      },
      async stop() {},
    };

    await using cell = createNanocell({
      l3: mockL3,
      files: { 'marker.txt': 'clean\n' },
    });

    // 1a. L1 Monty ModuleNotFoundError (`import sqlite3`) -> rolls back partial VFS writes & escalates to L3
    const pyNoMod = await cell.exec(
      `from pathlib import Path\nPath('/work/marker.txt').write_text('dirty')\nimport sqlite3\n`,
      { tier: 'py' }
    );
    expect(pyNoMod.tier).toBe('l3');
    expect(pyNoMod.escalatedFrom).toBe('py');
    expect(pyNoMod.exitCode).toBe(0);
    expect(pyNoMod.stdout).toContain('L3_OK:python3:-c|');
    expect(cell.fs.readTextFile('marker.txt')).toBe('clean\n');
    expect(l3Calls.at(-1)?.pathEnv).not.toContain('/run/kw/bin');

    // 1b. L1 Monty NotImplementedError (`yield`) -> escalates to L3
    const pyNotImpl = await cell.exec(`def g():\n    yield 1\n`, { tier: 'py' });
    expect(pyNotImpl.tier).toBe('l3');
    expect(pyNotImpl.escalatedFrom).toBe('py');
    expect(pyNotImpl.exitCode).toBe(0);

    // 1c. Normal Python error (ZeroDivisionError) does NOT escalate to L3
    const callsBeforeZeroDiv = l3Calls.length;
    const pyZeroDiv = await cell.exec('1 / 0', { tier: 'py' });
    expect(pyZeroDiv.tier).toBe('py');
    expect(pyZeroDiv.exitCode).toBe(1);
    expect(pyZeroDiv.escalatedFrom).toBeUndefined();
    expect(l3Calls.length).toBe(callsBeforeZeroDiv);

    // 1d. fallbackToL3: false keeps Monty error on L1 without calling L3
    const pyNoFb = await cell.exec('import sqlite3', { tier: 'py', fallbackToL3: false });
    expect(pyNoFb.tier).toBe('py');
    expect(pyNoFb.exitCode).toBe(1);
    expect(pyNoFb.error).toContain('ModuleNotFoundError');
    expect(l3Calls.length).toBe(callsBeforeZeroDiv);

    // 1e. L2 Bash running `python3 -c 'import sqlite3'` -> escalates to L3 (`escalatedFrom: 'l2'`)
    const l2PyEsc = await cell.exec(`python3 -c "import sqlite3"`);
    expect(l2PyEsc.tier).toBe('l3');
    expect(l2PyEsc.escalatedFrom).toBe('l2');
    expect(l2PyEsc.exitCode).toBe(0);

    // 1f. L1 QuickJS ESM import & Node.js globals -> escalate to L3 `node`
    const jsEsm = await cell.exec(`import os from 'node:os'; console.log(os.platform());`, {
      tier: 'l1',
    });
    expect(jsEsm.tier).toBe('l3');
    expect(jsEsm.escalatedFrom).toBe('l1');
    expect(jsEsm.stdout).toContain('L3_OK:node:--input-type=module|-e|');

    const jsReq = await cell.exec(`const os = require('node:os'); console.log(os.platform());`, {
      tier: 'l1',
    });
    expect(jsReq.tier).toBe('l3');
    expect(jsReq.escalatedFrom).toBe('l1');
    expect(jsReq.stdout).toContain('L3_OK:node:-e|');

    // 1g. Normal JS error does NOT escalate to L3
    const callsBeforeJsErr = l3Calls.length;
    const jsBug = await cell.exec(`return myNonExistentVar + 1;`, { tier: 'l1' });
    expect(jsBug.tier).toBe('l1');
    expect(jsBug.exitCode).toBe(1);
    expect(jsBug.escalatedFrom).toBeUndefined();
    expect(l3Calls.length).toBe(callsBeforeJsErr);

    // 2. Graceful fallback when L3 image lacks python3/node (returns exit 127):
    //    preserves the original Monty / QuickJS error cleanly instead of returning 127.
    const minimalL3: L3RuntimeLike = {
      booted: true,
      async exec() {
        return { exitCode: 127, stdout: '', stderr: 'sh: python3: not found\n', durationMs: 1 };
      },
      async stop() {},
    };
    await using minimalCell = createNanocell({ l3: minimalL3 });
    const pyOrig = await minimalCell.exec('import sqlite3', { tier: 'py' });
    expect(pyOrig.tier).toBe('py');
    expect(pyOrig.exitCode).toBe(1);
    expect(pyOrig.escalatedFrom).toBeUndefined();
    expect(pyOrig.error).toContain('ModuleNotFoundError');

    const jsOrig = await minimalCell.exec('return process.version;', { tier: 'l1' });
    expect(jsOrig.tier).toBe('l1');
    expect(jsOrig.exitCode).toBe(1);
    expect(jsOrig.escalatedFrom).toBeUndefined();
    expect(jsOrig.error).toContain('process');
  });
});
