import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  VfsError,
  createNanocell,
  isMontyUnsupportedError,
  isQuickJsUnsupportedError,
  resetSharedNativeEngine,
  type OsSandboxRuntimeLike,
  type MountRequest,
} from '../src/index.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('Nanocell Public API (Style 1 namespaces, exec*, fs, seedFiles, mount ro)', () => {
  it('unifies execution methods under exec* and removes legacy runJs/runPy', async () => {
    await using cell = createNanocell({ os: false });

    expect('runJs' in cell).toBe(false);
    expect('runPy' in cell).toBe(false);
    expect(typeof cell.exec).toBe('function');
    expect((cell as unknown as Record<string, unknown>).execBash).toBeUndefined();
    expect(typeof cell.execJs).toBe('function');
    expect(typeof cell.execPy).toBe('function');
    expect(typeof cell.os.exec).toBe('function');
    expect(typeof cell.os.runtime).toBe('function');
    expect(typeof cell.os.available).toBe('boolean');
    expect(typeof cell.os.booted).toBe('boolean');

    const js = await cell.execJs('const n: number = 6 * 7; return n;');
    expect(js.runtime).toBe('ts');
    expect(js.exitCode).toBe(0);
    expect(js.value).toBe(42);

    const jsErr = await cell.execJs('throw new Error("boom-js")');
    expect(jsErr.runtime).toBe('ts');
    expect(jsErr.exitCode).toBe(1);
    expect(jsErr.error).toContain('boom-js');

    const py = await cell.execPy('sum([1, 2, 3, 4])');
    expect(py.runtime).toBe('py');
    expect(py.exitCode).toBe(0);
    expect(py.value).toBe(10);

    const pyErr = await cell.execPy('1 / 0');
    expect(pyErr.runtime).toBe('py');
    expect(pyErr.exitCode).toBe(1);
    expect(pyErr.error).toBeTruthy();

    const sh = await cell.exec('echo hello-exec');
    expect(sh.runtime).toBe('bash');
    expect(sh.exitCode).toBe(0);
    expect(sh.stdout).toBe('hello-exec\n');
  });

  it('recreates the shared native engine without invalidating existing cells', async () => {
    await using cell = createNanocell({ os: false });

    const before = await cell.exec('echo before-reset');
    expect(before.exitCode).toBe(0);
    expect(before.stdout).toBe('before-reset\n');

    resetSharedNativeEngine();

    const after = await cell.exec('echo after-reset');
    expect(after.exitCode).toBe(0);
    expect(after.stdout).toBe('after-reset\n');
  });

  it('supports cell.fs.* with relative/absolute paths and privileged option toggling PolicyVfs', async () => {
    await using cell = createNanocell({
      os: false,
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

    // Privileged write into policy-restricted (ro, deny) paths succeeds
    cell.fs.writeFile('ro/spec.txt', 'v1\n', { recursive: true, privileged: true });
    cell.fs.writeFile('secret/token.txt', 'TOP_SECRET\n', { recursive: true, privileged: true });

    // Default (privileged: false) enforces PolicyVfs
    expect(cell.fs.readTextFile('ro/spec.txt')).toBe('v1\n');
    expect(() => cell.fs.writeFile('ro/spec.txt', 'mutated')).toThrow(VfsError);
    expect(() => cell.fs.appendFile('ro/spec.txt', 'x')).toThrow(VfsError);
    expect(() => cell.fs.rm('ro/spec.txt')).toThrow(VfsError);

    expect(cell.fs.exists('secret/token.txt')).toBe(false);
    expect(() => cell.fs.readTextFile('secret/token.txt')).toThrow(VfsError);
    expect(cell.fs.listDir().map((e) => e.name)).not.toContain('secret');

    // Passing { privileged: true } bypasses PolicyVfs
    expect(cell.fs.exists('secret/token.txt', { privileged: true })).toBe(true);
    expect(cell.fs.readTextFile('secret/token.txt', { privileged: true })).toBe('TOP_SECRET\n');
    expect(cell.fs.listDir(undefined, { privileged: true }).map((e) => e.name)).toContain(
      'secret'
    );
    cell.fs.writeFile('ro/spec.txt', 'v2\n', { privileged: true });
    expect(cell.fs.readTextFile('ro/spec.txt')).toBe('v2\n');
    cell.fs.rm('secret/token.txt', { privileged: true });
    expect(cell.fs.exists('secret/token.txt', { privileged: true })).toBe(false);
  });

  it('supports cell.seedFiles and cell.fs.seedFiles with privileged default true and opt-in policy enforcement', async () => {
    await using cell = createNanocell({
      os: false,
      policy: {
        rules: [
          { prefix: '/work/ro', access: 'ro' },
          { prefix: '/work/denied', access: 'deny' },
        ],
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

    // Opt-in policy enforcement (`privileged: false`) rejects writes into ro and deny paths
    expect(() =>
      cell.seedFiles({ 'ro/blocked.txt': 'nope' }, { privileged: false })
    ).toThrow(VfsError);
    expect(() =>
      cell.fs.seedFiles({ 'denied/blocked.txt': 'nope' }, { privileged: false })
    ).toThrow(VfsError);
    expect(cell.fs.exists('ro/blocked.txt', { privileged: true })).toBe(false);
    expect(cell.fs.exists('denied/blocked.txt', { privileged: true })).toBe(false);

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
        os: false,
        mountApproval: (req) => {
          seen.push(req);
          return { decision: req.mode };
        },
      }).mount(dirInit, '/mnt/init', { ro: true });

      // Startup mount with `ro: true`
      expect(cell.listMounts()).toEqual([
        { guestPath: '/mnt/init', hostDir: dirInit, mode: 'ro' },
      ]);
      expect(cell.fs.readTextFile('/mnt/init/init.txt')).toBe('startup-ro\n');
      expect(() => cell.fs.writeFile('/mnt/init/init.txt', 'nope')).toThrow(VfsError);

      // Dynamic chainable mount with `ro: true` and `ro: false`
      expect(
        cell
          .mount({ hostDir: dirRo, guestPath: '/mnt/ro', ro: true })
          .mount(dirCow, '/mnt/cow', { ro: false })
      ).toBe(cell);
      expect(cell.listMounts()).toEqual([
        { guestPath: '/mnt/cow', hostDir: dirCow, mode: 'cow' },
        { guestPath: '/mnt/init', hostDir: dirInit, mode: 'ro' },
        { guestPath: '/mnt/ro', hostDir: dirRo, mode: 'ro' },
      ]);

      expect(() => cell.fs.writeFile('/mnt/ro/ro.txt', 'nope')).toThrow(VfsError);
      cell.fs.writeFile('/mnt/cow/cow.txt', 'edited-in-cow\n');
      expect(cell.fs.readTextFile('/mnt/cow/cow.txt')).toBe('edited-in-cow\n');
      expect(fs.readFileSync(path.join(dirCow, 'cow.txt'), 'utf8')).toBe('editable\n');

      // Consistent mode + ro combination is allowed
      cell.unmount('/mnt/ro').mount({
        hostDir: dirRo,
        guestPath: '/mnt/ro',
        mode: 'ro',
        ro: true,
      });
      expect(cell.listMounts().find((m) => m.guestPath === '/mnt/ro')?.mode).toBe('ro');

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

      // Structured Core Sandbox `ptc.requestMount` tool also supports `ro` and rejects conflicts
      cell.unmount('/mnt/req-cow');
      const ptcTool = await cell.execJs(`
        const ok = await ptc.requestMount({
          hostDir: ${JSON.stringify(dirCow)},
          guestPath: "/mnt/tool-cow",
          ro: false
        });
        const conflict = await ptc.requestMount({
          hostDir: ${JSON.stringify(dirRo)},
          guestPath: "/mnt/tool-bad",
          mode: "cow",
          ro: true
        });
        return {
          okFlag: ok.ok,
          okPayload: ok.data,
          conflictOk: conflict.ok,
          conflictErr: conflict.error ?? ""
        };
      `);
      expect(ptcTool.exitCode).toBe(0);
      expect(ptcTool.value).toMatchObject({
        okFlag: true,
        okPayload: { granted: true, mode: 'cow', guestPath: '/mnt/tool-cow' },
        conflictOk: false,
      });
      expect((ptcTool.value as { conflictErr: string }).conflictErr).toContain(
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
      os: false,
      policy: {
        rules: [
          { prefix: '/work/ro', access: 'ro' },
          { prefix: '/work/secret', access: 'deny' },
        ],
      },
    }).seedFiles({
      'ro/config.json': '{"v":1}\n',
      'secret/api.key': 'KEY_XYZ\n',
      'bin/hello.sh': {
        content: '#!/bin/sh\necho seeded-exec-ok\n',
        mode: 0o755,
      },
    });

    // Declarative startup seeding + mode preserved
    expect(cell.fs.readTextFile('ro/config.json')).toBe('{"v":1}\n');
    expect(cell.fs.stat('bin/hello.sh').mode & 0o777).toBe(0o755);

    const runScript = await cell.exec('test -x /work/bin/hello.sh && source /work/bin/hello.sh');
    expect(runScript.exitCode).toBe(0);
    expect(runScript.stdout.trim()).toBe('seeded-exec-ok');

    // cell.fs.privileged.* bypasses PolicyVfs without per-call options
    expect(cell.fs.exists('secret/api.key')).toBe(false);
    expect(cell.fs.privileged.exists('secret/api.key')).toBe(true);
    expect(cell.fs.privileged.readTextFile('secret/api.key')).toBe('KEY_XYZ\n');
    cell.fs.privileged.writeFile('ro/config.json', '{"v":2}\n');
    expect(cell.fs.readTextFile('ro/config.json')).toBe('{"v":2}\n');
    // Explicit { privileged: false } still overrides the privileged view
    expect(() => cell.fs.privileged.readTextFile('secret/api.key', { privileged: false })).toThrow(
      VfsError
    );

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
    await using cell = createNanocell({ os: false }).seedFiles({ 'state.txt': 'v0\n' });

    // Successful atomic workflow commits all changes and cleans up temporary snapshot
    const out = await cell.atomic(async (c) => {
      await c.execJs(`fs.writeFile('/work/state.txt', 'v1\\n');`);
      await c.exec(`echo extra > /work/extra.txt`);
      return c.fs.readTextFile('state.txt').trim();
    });
    expect(out).toBe('v1');
    expect(cell.fs.readTextFile('state.txt')).toBe('v1\n');
    expect(cell.fs.readTextFile('extra.txt')).toBe('extra\n');
    expect(cell.listSnapshots()).toHaveLength(0);

    // Failed multi-step workflow rolls back every mutation across JS + Bash + fs
    await expect(
      cell.atomic(async (c) => {
        c.fs.writeFile('state.txt', 'dirty\n');
        await c.exec('echo temp > /work/temp.txt && rm /work/extra.txt');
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

  it('supports hostDir object { dir, mode, ro } on createNanocell()', async () => {
    const dir = makeTempDir('nanocell-hostdir-ro-');
    try {
      fs.writeFileSync(path.join(dir, 'doc.txt'), 'immutable-host\n');

      // Native mode with hostDir: { dir, ro: true }
      await using nativeRo = createNanocell({ hostDir: { dir, ro: true }, os: false });
      expect(nativeRo.listMounts()).toEqual([
        { guestPath: '/work', hostDir: dir, mode: 'ro' },
      ]);
      expect(nativeRo.fs.readTextFile('doc.txt')).toBe('immutable-host\n');
      expect(() => nativeRo.fs.writeFile('doc.txt', 'nope')).toThrow(VfsError);
      const bashRes = await nativeRo.exec(
        'cat /work/doc.txt; echo nope > /work/doc.txt 2>/dev/null; echo "RC=$?"'
      );
      expect(bashRes.stdout).toContain('immutable-host');
      expect(bashRes.stdout).toContain('RC=1');

      // Conflicting mode + ro throws
      expect(() =>
        createNanocell({ hostDir: { dir, mode: 'cow', ro: true }, os: false })
      ).toThrow(/Conflicting mount options/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('escalates Monty ModuleNotFoundError / NotImplementedError and QuickJS Node/ESM errors to OS Sandbox with pre-snapshot rollback', async () => {
    expect(isMontyUnsupportedError("ModuleNotFoundError: No module named 'sqlite3'")).toBe(true);
    expect(isMontyUnsupportedError('NotImplementedError: yield not supported')).toBe(true);
    expect(isMontyUnsupportedError('ZeroDivisionError: division by zero')).toBe(false);

    expect(
      isQuickJsUnsupportedError("'import', and 'export' cannot be used outside of module code")
    ).toBe(true);
    expect(isQuickJsUnsupportedError("ReferenceError: 'require' is not defined")).toBe(true);
    expect(isQuickJsUnsupportedError("ReferenceError: 'process' is not defined")).toBe(true);
    expect(isQuickJsUnsupportedError("ReferenceError: 'myTypo' is not defined")).toBe(false);

    // 1. Mock OS Sandbox runtime with real `python3` and `node` available
    const osCalls: Array<{
      cmd: string | readonly [string, ...string[]];
      pathEnv?: string;
    }> = [];
    const mockOs: OsSandboxRuntimeLike = {
      booted: true,
      async exec(cmd, opts) {
        osCalls.push({ cmd, pathEnv: opts?.env?.PATH });
        const argv = Array.isArray(cmd) ? cmd : ['/bin/sh', '-c', cmd];
        return {
          exitCode: 0,
          signal: null,
          stdout: `OS_OK:${argv[0]}:${argv.slice(1).join('|')}\n`,
          stderr: '',
          durationMs: 1,
        };
      },
      async stop() {},
    };

    await using cell = createNanocell({ os: mockOs }).seedFiles({ 'marker.txt': 'clean\n' });

    // 1a. Monty ModuleNotFoundError (`import sqlite3`) -> rolls back partial VFS writes & escalates to OS Sandbox
    const pyNoMod = await cell.exec(
      `from pathlib import Path\nPath('/work/marker.txt').write_text('dirty')\nimport sqlite3\n`,
      { runtime: 'py' }
    );
    expect(pyNoMod.runtime).toBe('os');
    expect(pyNoMod.escalatedFrom).toBe('py');
    expect(pyNoMod.exitCode).toBe(0);
    expect(pyNoMod.stdout).toContain('OS_OK:python3:-c|');
    expect(cell.fs.readTextFile('marker.txt')).toBe('clean\n');
    expect(osCalls.at(-1)?.pathEnv).not.toContain('/run/kw/bin');

    // 1b. Monty NotImplementedError (`yield`) -> escalates to OS Sandbox
    const pyNotImpl = await cell.exec(`def g():\n    yield 1\n`, { runtime: 'py' });
    expect(pyNotImpl.runtime).toBe('os');
    expect(pyNotImpl.escalatedFrom).toBe('py');
    expect(pyNotImpl.exitCode).toBe(0);

    // 1c. Normal Python error (ZeroDivisionError) does NOT escalate to OS Sandbox
    const callsBeforeZeroDiv = osCalls.length;
    const pyZeroDiv = await cell.exec('1 / 0', { runtime: 'py' });
    expect(pyZeroDiv.runtime).toBe('py');
    expect(pyZeroDiv.exitCode).toBe(1);
    expect(pyZeroDiv.escalatedFrom).toBeUndefined();
    expect(osCalls.length).toBe(callsBeforeZeroDiv);

    // 1d. fallbackToOs: false keeps Monty error in Core Sandbox without calling OS Sandbox
    const pyNoFb = await cell.exec('import sqlite3', { runtime: 'py', fallbackToOs: false });
    expect(pyNoFb.runtime).toBe('py');
    expect(pyNoFb.exitCode).toBe(1);
    expect(pyNoFb.error).toContain('ModuleNotFoundError');
    expect(osCalls.length).toBe(callsBeforeZeroDiv);

    // 1e. Bash running `python3 -c 'import sqlite3'` -> escalates to OS Sandbox (`escalatedFrom: 'bash'`)
    const bashPyEsc = await cell.exec(`python3 -c "import sqlite3"`);
    expect(bashPyEsc.runtime).toBe('os');
    expect(bashPyEsc.escalatedFrom).toBe('bash');
    expect(bashPyEsc.exitCode).toBe(0);

    // 1f. QuickJS ESM import & Node.js globals -> escalate to OS Sandbox `node`
    const jsEsm = await cell.exec(`import os from 'node:os'; console.log(os.platform());`, {
      runtime: 'ts',
    });
    expect(jsEsm.runtime).toBe('os');
    expect(jsEsm.escalatedFrom).toBe('ts');
    expect(jsEsm.stdout).toContain('OS_OK:node:--input-type=module|-e|');

    const jsReq = await cell.exec(`const os = require('node:os'); console.log(os.platform());`, {
      runtime: 'ts',
    });
    expect(jsReq.runtime).toBe('os');
    expect(jsReq.escalatedFrom).toBe('ts');
    expect(jsReq.stdout).toContain('OS_OK:node:-e|');

    // 1g. Normal JS error does NOT escalate to OS Sandbox
    const callsBeforeJsErr = osCalls.length;
    const jsBug = await cell.exec(`return myNonExistentVar + 1;`, { runtime: 'ts' });
    expect(jsBug.runtime).toBe('ts');
    expect(jsBug.exitCode).toBe(1);
    expect(jsBug.escalatedFrom).toBeUndefined();
    expect(osCalls.length).toBe(callsBeforeJsErr);

    // 2. Graceful fallback when OS Sandbox image lacks python3/node (returns exit 127):
    //    preserves the original Monty / QuickJS error cleanly instead of returning 127.
    const minimalOs: OsSandboxRuntimeLike = {
      booted: true,
      async exec() {
        return { exitCode: 127, signal: null, stdout: '', stderr: 'sh: python3: not found\n', durationMs: 1 };
      },
      async stop() {},
    };
    await using minimalCell = createNanocell({ os: minimalOs });
    const pyOrig = await minimalCell.exec('import sqlite3', { runtime: 'py' });
    expect(pyOrig.runtime).toBe('py');
    expect(pyOrig.exitCode).toBe(1);
    expect(pyOrig.escalatedFrom).toBeUndefined();
    expect(pyOrig.error).toContain('ModuleNotFoundError');

    const jsOrig = await minimalCell.exec("import os from 'node:os'; console.log(os.platform());", {
      runtime: 'ts',
    });
    expect(jsOrig.runtime).toBe('ts');
    expect(jsOrig.exitCode).toBe(1);
    expect(jsOrig.escalatedFrom).toBeUndefined();
    expect(jsOrig.error).toContain('node:os');
  });

  it('mounts built-in VFS stdlib (/usr/lib/nanocell) read-only without diff pollution and supports external stdlib extensions (Option B)', async () => {
    const extRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-ext-stdlib-'));
    const extJsDir = path.join(extRoot, 'js');
    const extPyDir = path.join(extRoot, 'py');
    fs.mkdirSync(extJsDir, { recursive: true });
    fs.mkdirSync(extPyDir, { recursive: true });
    fs.writeFileSync(
      path.join(extJsDir, 'my_ext_kit.js'),
      'export function badge(name) { return `[ext:${name}]`; }\n'
    );
    fs.writeFileSync(
      path.join(extPyDir, 'my_py_kit.py'),
      'def py_badge(name):\n    return f"[py-ext:{name}]"\n'
    );

    try {
      await using cell = createNanocell({ os: false })
        .mountStdlib('js', extJsDir)
        .mountStdlib('py', extPyDir);

      const snap = cell.snapshot('base');

      // 1. Built-in Option A stdlib files are readable directly in VFS & read-only
      expect(cell.fs.exists('/usr/lib/nanocell/js/path.js')).toBe(true);
      expect(cell.fs.exists('/usr/lib/nanocell/py/requests/__init__.py')).toBe(true);
      expect(() => cell.fs.writeFile('/usr/lib/nanocell/js/path.js', 'hack')).toThrow();

      // 2. QuickJS loads both built-in VFS stdlib and Option B external JS module
      const jsRes = await cell.execJs(`
        import { badge } from 'my_ext_kit';
        import nodePath from 'node:path';
        return { badged: badge('qjs'), joined: nodePath.join('/a', 'b') };
      `);
      expect(jsRes.exitCode).toBe(0);
      expect(jsRes.value).toEqual({ badged: '[ext:qjs]', joined: '/a/b' });

      // 3. Monty loads both built-in VFS stdlib (`urllib.parse`) and Option B external Python module
      const pyRes = await cell.execPy(`
import my_py_kit
import urllib.parse
{"badged": my_py_kit.py_badge("monty"), "q": urllib.parse.quote("a b")}
`);
      expect(pyRes.exitCode).toBe(0);
      expect(pyRes.value).toEqual({ badged: '[py-ext:monty]', q: 'a%20b' });

      // 4. Virtual stdlib mounts never pollute workspace snapshots/diffs
      expect(cell.diff(snap.id)).toEqual([]);
    } finally {
      fs.rmSync(extRoot, { recursive: true, force: true });
    }
  });
});

describe('inline shebang scripts', () => {
  it('runs non-shell shebangs with their interpreter and keeps shell shebangs', async () => {
    const cell = createNanocell();
    try {
      const py = await cell.exec('#!/usr/bin/env python3\nprint("py-shebang", 1 + 2)\n', { runtime: 'bash' });
      expect(py.stdout).toContain('py-shebang 3');
      const sh = await cell.exec('#!/bin/bash\necho sh-shebang', { runtime: 'bash' });
      expect(sh.stdout).toContain('sh-shebang');
      expect((await cell.exec('#!/usr/bin/env python3\nraise ValueError("boom")\n', { runtime: 'bash' })).exitCode).not.toBe(0);
    } finally {
      await cell.dispose?.();
    }
  });
});

describe('exec args and shebang edge cases', () => {
  const run = async (script: string, args?: string[]) => {
    const cell = createNanocell();
    try {
      return await cell.exec(script, { runtime: 'bash', args });
    } finally {
      await cell.dispose?.();
    }
  };

  it('passes positional args to $1, $#, "$@"', async () => {
    const r = await run('echo "$1-$2-$#"; for a in "$@"; do echo "[$a]"; done', ['a', 'b c']);
    expect(r.stdout).toBe('a-b c-2\n[a]\n[b c]\n');
  });

  it('keeps quotes, empty strings, globs, dashes and newlines in args literal', async () => {
    const args = ["it's", '', '*', '-n', '$HOME `x` $(y)', 'line1\nline2'];
    const r = await run('echo "$#"; printf "<%s>\\n" "$@"', args);
    expect(r.stdout).toBe(`6\n${args.map((a) => `<${a}>\n`).join('')}`);
  });

  it('handles many args and no args', async () => {
    const many = Array.from({ length: 500 }, (_, i) => `v${i}`);
    expect((await run('echo $#; echo "${@: -1}"', many)).stdout).toBe('500\nv499\n');
    expect((await run('echo "n=$#"')).stdout).toBe('n=0\n');
    expect((await run('echo "n=$#"', [])).stdout).toBe('n=0\n');
  });

  it('rejects NUL bytes in args and keeps a leading #! shell line working with args', async () => {
    await expect(run('echo hi', ['a\0b'])).rejects.toThrow(/NUL/);
    expect((await run('#!/bin/bash\necho "got:$1"', ['x'])).stdout).toBe('got:x\n');
  });

  it('survives a script that contains the shebang heredoc delimiter and lacks a trailing newline', async () => {
    const r = await run('#!/usr/bin/env python3\n# NANOCELL_SHEBANG_EOF\nprint("still-ok")');
    expect(r.stdout).toContain('still-ok');
  });

  it('forwards exec args to Monty through a python shebang (via the `argv` global)', async () => {
    const r = await run('#!/usr/bin/env python3\nprint(argv[1:])\n', ['x', 'y z', "q'uote"]);
    expect(r.exitCode).toBe(0);
    expect(r.stdout).toBe(`['x', 'y z', "q'uote"]\n`);
  });

  it('ignores #!core runtime directives and supports env -S flags on inline shebangs in Rust engine', async () => {
    const coreRes = await run('#!core\necho runtime-directive-ok');
    expect(coreRes.stdout).toBe('runtime-directive-ok\n');
    const envFlagsRes = await run('#!/usr/bin/env -S python3 -u\nprint("env-s-ok")');
    expect(envFlagsRes.stdout).toBe('env-s-ok\n');
    const bashRes = await run('#!/usr/bin/env bash\necho bash-ok');
    expect(bashRes.stdout).toBe('bash-ok\n');
  });
});

describe('Core Sandbox wget', () => {
  it('downloads, avoids clobbering, prints to stdout, and maps HTTP errors to exit 8', async () => {
    const http = await import('node:http');
    const server = http.createServer((req, res) => {
      if (req.url?.startsWith('/missing')) {
        res.writeHead(404).end('nope');
        return;
      }
      if (req.method === 'POST') {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => res.writeHead(200).end(`POST:${body}:${req.headers['x-t'] ?? ''}`));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/plain' }).end(`GET:${req.url}\n`);
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const port = (server.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}`;
    const cell = createNanocell();
    const loopbackOpts = {
      runtime: 'bash' as const,
      networkPolicy: { blockPrivateNetworks: false },
    };
    try {
      const first = await cell.exec(`cd /work && wget -q ${base}/a/file.txt?x=1 && cat file.txt`, loopbackOpts);
      expect(first.stdout).toBe('GET:/a/file.txt?x=1\n');
      const again = await cell.exec(`cd /work && wget -q ${base}/a/file.txt && cat file.txt.1`, loopbackOpts);
      expect(again.stdout).toBe('GET:/a/file.txt\n');
      const nc = await cell.exec(`cd /work && wget -nc ${base}/a/file.txt`, loopbackOpts);
      expect(nc.stderr).toContain('already there');
      expect((await cell.exec(`wget -qO- ${base}/root`, loopbackOpts)).stdout).toBe('GET:/root\n');
      const post = await cell.exec(`wget -qO- --header='X-T: 1' --post-data='a=b' ${base}/p`, loopbackOpts);
      expect(post.stdout).toBe('POST:a=b:1');
      const missing = await cell.exec(`cd /work && wget ${base}/missing; echo "rc=$?"; ls missing 2>&1`, loopbackOpts);
      expect(missing.stdout).toContain('rc=8');
      expect(missing.stderr).toContain('404: Not Found');
      const dir = await cell.exec(`wget -q -P /work/dl ${base}/x/y.bin && cat /work/dl/y.bin`, loopbackOpts);
      expect(dir.stdout).toBe('GET:/x/y.bin\n');
    } finally {
      await cell.dispose?.();
      server.close();
    }
  });
});

describe('Core Sandbox PTC decoupling and ~/nanocell/tools virtual stub mount', () => {
  it('isolates HostCommandBus to Bash/OS CLI, mounts .d.ts + .pyi under <homeDir>/nanocell/tools, and runs across QuickJS & Monty', async () => {
    await using cell = createNanocell({
      os: false,
      homeDir: '/home/agent',
      policy: {
        defaultAccess: 'deny',
        rules: [{ prefix: '/work', access: 'rw' }],
      },
    });
    cell.ptc.registerPreset([
      {
        name: 'search_docs',
        description: 'Search indexed knowledge base documents',
        parameters: {
          type: 'object',
          properties: {
            query: { type: 'string', description: 'Search query keywords' },
            limit: { type: 'integer', description: 'Maximum hits to return' },
          },
          required: ['query'],
        },
        execute: async ({ query, limit }: { query: string; limit?: number }) => ({
          hits: [`hit:${query}`],
          limit: limit ?? 5,
        }),
      },
      {
        name: 'render_badge',
        description: 'Render a binary PNG badge',
        returnsBinary: true,
        parameters: {
          type: 'object',
          properties: { label: { type: 'string' } },
          required: ['label'],
        },
        execute: ({ label }: { label: string }) =>
          new Uint8Array([0x89, 0x50, 0x4e, 0x47, label.length]),
      },
    ]);

    // CLI-only tool on HostCommandBus must NOT appear in PTC, while PTC tools must NOT execute in Bash
    cell.registerTool('only-shell-cli', (req) => ({
      exitCode: 0,
      stdout: `CLI:${req.args.join(',')}\n`,
    }));

    expect(cell.homeDir).toBe('/home/agent');
    expect(cell.ptcToolsDir).toBe('/home/agent/nanocell/tools');

    const snap = cell.snapshot('before-ptc');

    // 1. Virtual ~/nanocell/tools contains index.d.ts, __init__.pyi, and per-namespace preset.{d.ts,pyi} (no single-tool .pyi clutter)
    const entries = cell.fs.listDir('/home/agent/nanocell/tools').map((e) => e.name).sort();
    expect(entries).toEqual([
      '__init__.pyi',
      'index.d.ts',
      'preset.d.ts',
      'preset.pyi',
    ]);
    expect(cell.fs.readTextFile('/home/agent/nanocell/tools/preset.d.ts')).toContain(
      '@param args.query Search query keywords'
    );
    expect(cell.fs.readTextFile('/home/agent/nanocell/tools/preset.pyi')).toContain(
      ':param query: Search query keywords'
    );
    expect(() =>
      cell.fs.writeFile('/home/agent/nanocell/tools/tamper.d.ts', 'nope')
    ).toThrow(VfsError);

    // 2. Bash sees ~/nanocell/tools via `~`, runs `only-shell-cli`, and gets exit 127 on `search_docs`
    const bash = await cell.exec(
      `only-shell-cli ok; search_docs 2>/dev/null; echo "PTC_IN_BASH:$?"; ls ~/nanocell/tools | sort`,
      { runtime: 'bash' }
    );
    expect(bash.exitCode).toBe(0);
    expect(bash.stdout).toContain('CLI:ok\n');
    expect(bash.stdout).toContain('PTC_IN_BASH:127\n');
    expect(bash.stdout).toContain('preset.d.ts\npreset.pyi\n');

    // 3. QuickJS calls `ptc.preset.search_docs` & flat `ptc.render_badge`, uses `ptc.all()` + `ptc.list('preset')`, and has no `tools`
    const js = await cell.execJs(`
      import * as ptcMod from 'ptc';
      const docs = await ptcMod.preset.search_docs({ query: 'nanocell', limit: 2 });
      const badge = await ptc.render_badge({ label: 'v3' });
      const dts = fs.readFile(env.HOME + '/nanocell/tools/preset.d.ts');
      return {
        allCatalog: ptcMod.all(),
        presetList: ptcMod.list('preset'),
        noCliTools: typeof (globalThis as any).tools === 'undefined',
        docs: docs.data,
        badgeBytes: Array.from(badge.binary!),
        hasPresetDts: dts.includes('function search_docs'),
      };
    `);
    expect(js.exitCode).toBe(0);
    const jsVal = js.value as Record<string, unknown>;
    expect(jsVal.allCatalog).toContain('declare namespace ptc.preset');
    expect(jsVal.presetList).toContain('path: ~/nanocell/tools/preset.d.ts');
    expect(jsVal.presetList).toContain('function render_badge(');
    expect(jsVal).toMatchObject({
      noCliTools: true,
      docs: { hits: ['hit:nanocell'], limit: 2 },
      badgeBytes: [0x89, 0x50, 0x4e, 0x47, 2],
      hasPresetDts: true,
    });

    // 4. Monty calls `import ptc`, `await ptc.preset.search_docs(...)` & `await ptc.render_badge(...)` and reads `~/nanocell/tools/preset.pyi`
    const py = await cell.execPy(`
import os
import ptc
docs = await ptc.preset.search_docs("monty", 3)
badge = await ptc.render_badge(label="py")
pyi = open(os.getenv("HOME") + "/nanocell/tools/preset.pyi").read()
{
  "all": ptc.all(),
  "list": ptc.list("preset"),
  "docs": docs["data"],
  "magic": list(badge["binary"]),
  "has_pyi": "async def search_docs" in pyi,
}
`);
    expect(py.exitCode).toBe(0);
    const pyVal = py.value as Record<string, unknown>;
    expect(pyVal.all).toContain('class preset:');
    expect(pyVal.list).toContain('path: ~/nanocell/tools/preset.pyi');
    expect(pyVal).toMatchObject({
      docs: { hits: ['hit:monty'], limit: 3 },
      magic: [0x89, 0x50, 0x4e, 0x47, 2],
      has_pyi: true,
    });

    // 5. Pre-registered tools do NOT increment usage counts; dynamic unregister refreshes ~/nanocell/tools without polluting VFS diffs
    expect(cell.ptc.getUsageSnapshot().seq).toBe(0);
    cell.ptc.unregister('render_badge');
    expect(cell.fs.readTextFile('/home/agent/nanocell/tools/preset.pyi')).not.toContain(
      'render_badge'
    );
    expect(cell.fs.readTextFile('/home/agent/nanocell/tools/preset.pyi')).toContain(
      'search_docs'
    );
    expect(cell.diff(snap.id)).toEqual([]);
  });

  it('supports MCP servers, JSON tool definitions, and progressive-disclosure ptc.all() across <=16 and >16 tools', async () => {
    await using cell = createNanocell({ os: false });
    cell.ptc
      .registerPreset([
        {
          name: 'read_context',
          description: 'Read initial conversation context',
          parameters: {
            type: 'object',
            properties: { key: { type: 'string' } },
            required: ['key'],
          },
          execute: ({ key }: { key: string }) => ({ key, source: 'preset' }),
        },
        {
          name: 'ping_host',
          description: 'Health check pre-registered tool',
          execute: () => ({ alive: true }),
        },
      ])
      .registerMcp({
        serverName: 'github',
        description: 'GitHub MCP server for issues and pull requests',
        tools: [
          {
            name: 'create_issue',
            description: 'Create a GitHub issue',
            inputSchema: {
              type: 'object',
              properties: {
                title: { type: 'string', description: 'Issue title' },
                labels: { type: 'array', items: { type: 'integer' } },
              },
              required: ['title', 'labels'],
            },
            outputSchema: {
              type: 'object',
              additionalProperties: { type: 'string' },
            },
          },
        ],
        execute: (req) => ({
          server: req.namespace,
          tool: req.name,
          args: req.args,
        }),
      });

    // Dynamic JSON registrations: OpenAI function format (uncategorized -> `default`) + Anthropic format (explicit namespace) + hyphenated MCP server JSON
    cell.ptc.registerJson(
      JSON.stringify([
        {
          type: 'function',
          function: {
            name: 'calc_hash',
            description: 'Compute digest for text',
            parameters: {
              type: 'object',
              properties: { text: { type: 'string' } },
              required: ['text'],
            },
          },
        },
        {
          name: 'query_kb',
          namespace: 'knowledge',
          namespaceDescription: 'Internal knowledge base tools',
          description: 'Query vector KB',
          input_schema: {
            type: 'object',
            properties: { q: { type: 'string' } },
            required: ['q'],
          },
        },
        {
          serverName: 'brave-search',
          description: 'Brave web search MCP server',
          tools: [
            {
              name: 'web_search',
              description: 'Search the web via Brave',
              inputSchema: {
                type: 'object',
                properties: { query: { type: 'string' } },
                required: ['query'],
              },
            },
          ],
        },
      ]),
      (req) => ({ ns: req.namespace, name: req.name, args: req.args })
    );

    expect(cell.ptc.listNamespaces()).toEqual([
      'preset',
      'github',
      'default',
      'knowledge',
      'brave-search',
    ]);
    expect(cell.fs.listDir('/root/nanocell/tools').map((e) => e.name).sort()).toEqual([
      '__init__.pyi',
      'brave-search.d.ts',
      'brave-search.pyi',
      'default.d.ts',
      'default.pyi',
      'github.d.ts',
      'github.pyi',
      'index.d.ts',
      'knowledge.d.ts',
      'knowledge.pyi',
      'preset.d.ts',
      'preset.pyi',
    ]);

    // Phase 1: Total tools <= 50 (6 tools total) -> `ptc.all()` expands EVERY namespace in full!
    const under50Py = await cell.execPy(`
import ptc
gh = await ptc.github.create_issue("fix ptc", [1, 2])
br = await ptc.brave_search.web_search("anthropic 50 tools")
df = await ptc.calc_hash("abc")
{
  "all": ptc.all(),
  "gh_list": ptc.list("github"),
  "gh": gh["data"],
  "br": br["data"],
  "df": df["data"],
}
`);
    expect(under50Py.exitCode).toBe(0);
    const u50 = under50Py.value as Record<string, any>;
    expect(u50.all).toContain('async def read_context(key: str)');
    expect(u50.all).toContain(
      'async def create_issue(title: str, labels: list[int]) -> PtcResult[dict[str, str]]:'
    );
    expect(u50.all).toContain('async def calc_hash(text: str)');
    expect(u50.all).toContain('async def query_kb(q: str)');
    expect(u50.all).toContain('async def web_search(query: str)');
    expect(u50.gh).toEqual({
      server: 'github',
      tool: 'create_issue',
      args: { title: 'fix ptc', labels: [1, 2] },
    });
    expect(u50.br).toEqual({
      ns: 'brave-search',
      name: 'web_search',
      args: { query: 'anthropic 50 tools' },
    });

    // Phase 2: Register 60 additional MCP tools across 6 servers (total = 66 > 50) & reset usage to test cold -> historical + recent progressive disclosure
    for (let s = 0; s < 6; s++) {
      cell.ptc.registerMcp(
        {
          serverName: `mcp_${s}`,
          description: `Dynamic MCP cluster ${s}`,
          tools: Array.from({ length: 10 }, (_, t) => ({
            name: `op_${s}_${t}`,
            description: `Operation ${t} on cluster ${s}`,
            inputSchema: {
              type: 'object',
              properties: { v: { type: 'integer' } },
              required: ['v'],
            },
          })),
        },
        (req) => ({ okTool: req.tool, v: req.args.v })
      );
    }
    cell.ptc.resetUsage();

    // Cold >16: preset tools are expanded; all dynamic/MCP namespaces appear in the compact
    // 1-line directory with tool-name previews, stub paths, and ptc.search()/ptc.list() hints.
    const coldPyAll = cell.ptc.all('py');
    expect(coldPyAll).toContain('async def read_context(key: str)');
    expect(coldPyAll).toContain('async def ping_host()');
    expect(coldPyAll).toContain('# Other namespaces');
    expect(coldPyAll).toContain('# - mcp_0 (10 tools): Dynamic MCP cluster 0');
    expect(coldPyAll).toContain('~/nanocell/tools/mcp_0.pyi');
    expect(coldPyAll).not.toContain('class mcp_0:');
    expect(coldPyAll).not.toContain('async def op_0_0');
    expect(coldPyAll).not.toContain('async def create_issue');

    // Call 7 tools in `mcp_0` heavily (historical heavy), age them with calls across `mcp_1..mcp_3`, then call `mcp_5.op_5_9` right now (recent hot)
    const warmJs = await cell.execJs(`
      import ptc from 'ptc';
      // Preset calls must NOT consume dynamic frequency tracking
      for (let i = 0; i < 10; i++) await ptc.preset.ping_host();

      const counts = [25, 20, 16, 12, 8, 1, 1];
      for (let t = 0; t < counts.length; t++) {
        for (let c = 0; c < counts[t]; c++) {
          await (ptc as any).mcp_0['op_0_' + t]({ v: c });
        }
      }
      for (let step = 0; step < 12; step++) {
        await (ptc as any).mcp_1.op_1_0({ v: step });
        await (ptc as any).mcp_2.op_2_0({ v: step });
        await (ptc as any).mcp_3.op_3_0({ v: step });
      }
      // Recent hot burst on mcp_5.op_5_9
      for (let r = 0; r < 3; r++) {
        await (ptc as any).mcp_5.op_5_9({ v: r });
      }
      return {
        intraExecAll: ptc.all(),
        mcp4List: ptc.list('mcp_4'),
      };
    `);
    expect(warmJs.exitCode).toBe(0);
    const wj = warmJs.value as { intraExecAll: string; mcp4List: string };
    // Intra-exec TS `ptc.all()` reflects the calls immediately:
    // - Preset tools present
    expect(wj.intraExecAll).toContain('function read_context(');
    expect(wj.intraExecAll).toContain('function ping_host(');
    // - mcp_0 capped at MAX = 4 tools (top 4 historical: op_0_0..op_0_3 shown, op_0_4..op_0_6 hidden in preview)
    expect(wj.intraExecAll).toContain('function op_0_0(');
    expect(wj.intraExecAll).toContain('function op_0_3(');
    expect(wj.intraExecAll).not.toContain('function op_0_4(');
    expect(wj.intraExecAll).not.toContain('function op_0_6(');
    // - mcp_5's recent hot tool op_5_9 is surfaced!
    expect(wj.intraExecAll).toContain('function op_5_9(');
    // - Uncalled mcp_4 appears in the compact directory (0 expanded defs), while `ptc.list('mcp_4')` shows all 10 tools!
    expect(wj.intraExecAll).toContain('// - mcp_4 (10 tools):');
    expect(wj.intraExecAll).not.toContain('function op_4_0(');
    expect(wj.mcp4List).toContain('function op_4_0(');
    expect(wj.mcp4List).toContain('function op_4_9(');

    // Subsequent Python execution observes the exact same cross-session usage history via `ptc.all()`
    const warmPy = await cell.execPy(`
import ptc
ptc.all()
`);
    expect(warmPy.exitCode).toBe(0);
    const pyAllStr = warmPy.value as string;
    const expandedDefs = (pyAllStr.match(/async def /g) ?? []).length;
    expect(expandedDefs).toBeLessThanOrEqual(2 + 12);
    expect(pyAllStr).toContain('async def read_context(');
    expect(pyAllStr).toContain('async def op_0_0(');
    expect(pyAllStr).toContain('async def op_0_3(');
    expect(pyAllStr).not.toContain('async def op_0_4(');
    expect(pyAllStr).not.toContain('async def op_0_6(');
    expect(pyAllStr).toContain('async def op_5_9(');
    expect(pyAllStr).not.toContain('async def op_4_0(');
    expect(pyAllStr).toContain('# - mcp_4 (10 tools):');

    // External host `cell.ptc.all(..., true)` / `cell.ptc.all({ full: true })` and `cell.ptc.list(ns)`
    const hostFullTs = cell.ptc.all('ts', true);
    const hostFullPy = cell.ptc.all({ language: 'py', full: true });
    expect(hostFullTs).not.toContain('call ptc.list(');
    expect(hostFullPy).not.toContain('call ptc.list(');
    expect(hostFullTs).toContain('function read_context(');
    expect(hostFullTs).toContain('function op_0_6(');
    expect(hostFullTs).toContain('function op_4_0(');
    expect(hostFullTs).toContain('function op_5_9(');
    expect(hostFullPy).toContain('async def op_0_6(');
    expect(hostFullPy).toContain('async def op_4_0(');
    expect(hostFullPy).toContain('async def op_5_9(');
    expect(Array.isArray(cell.ptc.list())).toBe(true);
    expect(cell.ptc.list().length).toBeGreaterThan(50);
    expect(cell.ptc.list('mcp_4', 'ts')).toContain('function op_4_9(');
    expect(cell.ptc.list('mcp_4', 'py')).toContain('async def op_4_9(');

    // Sandbox-side `ptc.all()` does NOT expose `full` expansion (stays progressive-disclosure)
    const jsIgnoreFull = await cell.execJs(`
      import ptc from 'ptc';
      return (ptc as any).all(true);
    `);
    expect(jsIgnoreFull.exitCode).toBe(0);
    expect(jsIgnoreFull.value as string).not.toContain('function op_4_0(');
    expect(jsIgnoreFull.value as string).toContain('call ptc.list(');
  });

  it(
    'supports Core Sandbox js/ts/tsx shortcuts, shebangs, fetch/axios, and allowNetwork enforcement',
    { timeout: 30_000 },
    async () => {
      const server = http.createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c) => chunks.push(c as Buffer));
        req.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              method: req.method,
              url: req.url,
              header: req.headers['x-from'] ?? null,
              body,
            })
          );
        });
      });
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const addr = server.address() as { port: number };
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      try {
        await using cell = createNanocell({ os: false }).seedFiles({
          'ro/locked.txt': 'immutable\n',
          'scripts/hello.ts': {
            content:
              '#!/usr/bin/env tsx\nconst msg: string = `hello:${argv.slice(2).join(",")}`;\nconsole.log(msg);\n',
            mode: 0o755,
          },
        });

        // Virtual /usr/bin advertises js, ts, tsx shortcuts alongside node & qjs
        const cmds = cell.listCommands();
        expect(cmds).toContain('js');
        expect(cmds).toContain('ts');
        expect(cmds).toContain('tsx');

        // Quick inline js/ts/tsx evaluation & executable shebang script
        const quick = await cell.exec(
          `js -p '20 + 22' && ts -e 'const x: number = 7; console.log(x * 3);' && ./scripts/hello.ts a b`,
          { runtime: 'bash' }
        );
        expect(quick.exitCode).toBe(0);
        expect(quick.stdout.trim().split('\n')).toEqual(['42', '21', 'hello:a,b']);

        // Inline shebang script with #!/usr/bin/env tsx
        const inlineSb = await cell.exec(
          `#!/usr/bin/env tsx\nconst items: number[] = [1, 2, 3];\nconsole.log(items.reduce((a, b) => a + b, 0));\n`,
          { runtime: 'bash' }
        );
        expect(inlineSb.exitCode).toBe(0);
        expect(inlineSb.stdout.trim()).toBe('6');

        // Built-in fetch & axios inside Bash js/tsx
        const httpOk = await cell.exec(
          `tsx -e "import axios from 'axios';
const f = await fetch('${baseUrl}/f', { headers: { 'x-from': 'core-fetch' } }).then(r => r.json());
const a = await axios.post('${baseUrl}/a', { ok: true }, { headers: { 'x-from': 'core-axios' } });
console.log(JSON.stringify({ f: f.header, a: a.data.header, body: JSON.parse(a.data.body) }));"`,
          { runtime: 'bash', allowNetwork: true, networkPolicy: { blockPrivateNetworks: false } }
        );
        expect(httpOk.exitCode).toBe(0);
        expect(JSON.parse(httpOk.stdout.trim())).toEqual({
          f: 'core-fetch',
          a: 'core-axios',
          body: { ok: true },
        });

        // Per-call allowNetwork: false blocks fetch & axios inside Bash js/tsx
        const httpDenied = await cell.exec(
          `js -e "let fErr = false, aErr = false;
try { await fetch('${baseUrl}/f'); } catch { fErr = true; }
try { await axios.get('${baseUrl}/a'); } catch { aErr = true; }
console.log(JSON.stringify({ fErr, aErr }));"`,
          { runtime: 'bash', allowNetwork: false }
        );
        expect(httpDenied.exitCode).toBe(0);
        expect(JSON.parse(httpDenied.stdout.trim())).toEqual({ fErr: true, aErr: true });

        // Scoped PolicyVfs enforced inside Bash js/ts/tsx via withPolicy()
        const roView = cell.withPolicy({
          rules: [{ prefix: '/work/ro', access: 'ro' }],
        });
        const roRes = await roView.exec(
          `js -e "try { fs.writeFile('/work/ro/locked.txt', 'bad'); console.log('WROTE'); } catch { console.log('DENIED'); }"`
        );
        expect(roRes.exitCode).toBe(0);
        expect(roRes.stdout.trim()).toBe('DENIED');
        expect(cell.fs.readTextFile('ro/locked.txt')).toBe('immutable\n');
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    }
  );

  it(
    'supports Core Sandbox python3 (Monty bridge) requests, urllib3, and urllib.request with allowNetwork enforcement',
    { timeout: 30_000 },
    async () => {
      const server = http.createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c) => chunks.push(c as Buffer));
        req.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              method: req.method,
              url: req.url,
              agent: req.headers['x-py'] ?? null,
              body,
            })
          );
        });
      });
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const addr = server.address() as { port: number };
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      try {
        await using cell = createNanocell({ os: false });

        const pyScript = [
          'import json',
          'import requests',
          'import urllib3',
          'import urllib.request',
          `r1 = requests.post("${baseUrl}/req", json={"n": 7}, headers={"X-Py": "requests"})`,
          'http = urllib3.PoolManager()',
          `r2 = http.request("GET", "${baseUrl}/u3", headers={"X-Py": "urllib3"})`,
          `with urllib.request.urlopen("${baseUrl}/stdlib") as r3:`,
          '    d3 = json.loads(r3.read().decode("utf-8"))',
          'print(json.dumps({"r1": r1.json(), "r2": r2.json(), "r3": d3}))',
        ].join('\n');
        cell.fs.writeFile('http_check.py', pyScript);

        const okRes = await cell.exec('python3 /work/http_check.py', {
          runtime: 'bash',
          allowNetwork: true,
          networkPolicy: { blockPrivateNetworks: false },
        });
        expect(okRes.stderr).toBe('');
        expect(okRes.exitCode).toBe(0);
        const parsed = JSON.parse(okRes.stdout.trim()) as {
          r1: { method: string; agent: string; body: string };
          r2: { method: string; agent: string };
          r3: { method: string; url: string };
        };
        expect(parsed.r1.method).toBe('POST');
        expect(parsed.r1.agent).toBe('requests');
        expect(JSON.parse(parsed.r1.body)).toEqual({ n: 7 });
        expect(parsed.r2.method).toBe('GET');
        expect(parsed.r2.agent).toBe('urllib3');
        expect(parsed.r3.method).toBe('GET');
        expect(parsed.r3.url).toBe('/stdlib');

        const blockedRes = await cell.exec(
          `python3 -c 'import requests\ntry:\n    requests.get("${baseUrl}/blocked")\n    print("ALLOWED")\nexcept Exception:\n    print("DENIED")'`,
          { runtime: 'bash', allowNetwork: false }
        );
        expect(blockedRes.exitCode).toBe(0);
        expect(blockedRes.stdout.trim()).toBe('DENIED');
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    }
  );

  it(
    'guarantees parity for P0 Python & JS stdlib modules between direct exec and shell bridges and respects policy & overrides',
    { timeout: 30_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      cell.fs.writeFile('/work/config.yaml', 'service:\n  name: nanocell\n  ports:\n    - 80\n    - 443\n');
      cell.fs.writeFile('/work/.env', 'API_TOKEN="tok-42"\n');

      // 1. Direct Python vs Bash `python3`: identical P0 module results (yaml, toml, dotenv, uuid, dateutil)
      const pyCheck = [
        'import json, yaml, toml, dotenv, uuid, dateutil.parser, shlex',
        'from pathlib import Path',
        'y = yaml.safe_load(Path("/work/config.yaml").read_text())',
        't = toml.loads("k = 7\\n")',
        'env = dotenv.dotenv_values("/work/.env")',
        'dt = dateutil.parser.parse("2026-06-15T10:30:00Z")',
        'out = {"svc": y["service"]["name"], "ports": y["service"]["ports"], "k": t["k"], "tok": env["API_TOKEN"], "year": dt.year, "u4": uuid.uuid4().version, "toks": shlex.split("a \'b c\'")}',
        'print(json.dumps(out))',
      ].join('\n');

      cell.fs.writeFile('/work/check_p0.py', pyCheck);
      const directPy = await cell.execPy(pyCheck);
      const bashPy = await cell.exec('python3 /work/check_p0.py', { runtime: 'bash' });
      expect(directPy.exitCode).toBe(0);
      expect(bashPy.exitCode).toBe(0);
      expect(JSON.parse(bashPy.stdout.trim())).toEqual(JSON.parse(directPy.stdout.trim()));

      // 2. Direct TS vs Bash `ts`: identical P0 vendored library results (zod, dayjs, yaml, toml, csv-parse/sync, dotenv, uuid, nanoid)
      const jsCheck = [
        'import { z } from "zod";',
        'import dayjs from "dayjs";',
        'import yaml from "yaml";',
        'import * as toml from "toml";',
        'import { parse as csvParse } from "csv-parse/sync";',
        'import dotenv from "dotenv";',
        'import { v4 as uuidv4, version as uuidVersion } from "uuid";',
        'import { nanoid } from "nanoid";',
        'import fs from "node:fs";',
        'const y = yaml.parse(fs.readFileSync("/work/config.yaml", "utf8"));',
        'const parsed = z.object({ name: z.string(), ports: z.array(z.number()) }).parse(y.service);',
        'const t = toml.parse("k = 7\\n");',
        'const rows = csvParse("a,b\\n1,2\\n", { columns: true, cast: true });',
        'dotenv.config({ path: "/work/.env" });',
        'console.log(JSON.stringify({ name: parsed.name, ports: parsed.ports, k: t.k, rows, tok: process.env.API_TOKEN, day: dayjs("2026-06-15T00:00:00Z").add(2, "day").format("YYYY-MM-DD"), u4: uuidVersion(uuidv4()), nidLen: nanoid(10).length }));',
      ].join('\n');

      cell.fs.writeFile('/work/check_p0.ts', jsCheck);
      const directJs = await cell.execJs(jsCheck);
      const bashJs = await cell.exec('ts /work/check_p0.ts', { runtime: 'bash' });
      expect(directJs.exitCode).toBe(0);
      expect(bashJs.exitCode).toBe(0);
      expect(JSON.parse(bashJs.stdout.trim())).toEqual(JSON.parse(directJs.stdout.trim()));

      // 3. `withPolicy` scoped view is enforced identically for Bash `python3` and `node`
      cell.fs.writeFile('/work/secret/key.txt', 'classified', { recursive: true });
      const scoped = cell.withPolicy({
        rules: [{ prefix: '/work/secret', access: 'deny' }],
        defaultAccess: 'rw',
      });
      const pyDenied = await scoped.exec(
        `python3 -c 'from pathlib import Path; Path("/work/secret/key.txt").read_text()'`
      );
      const jsDenied = await scoped.exec(
        `node -e 'import fs from "node:fs"; fs.readFileSync("/work/secret/key.txt", "utf8");'`
      );
      expect(pyDenied.exitCode).not.toBe(0);
      expect(jsDenied.exitCode).not.toBe(0);

      // 4. User `registerTool` overrides native interpreter bridge cleanly
      cell.registerTool('python3', async (req) => ({
        exitCode: 0,
        stdout: `CUSTOM_PY:${req.args.join(',')}\n`,
      }));
      const customPy = await cell.exec('python3 -c "print(1)"', { runtime: 'bash' });
      expect(customPy.exitCode).toBe(0);
      expect(customPy.stdout.trim()).toBe('CUSTOM_PY:-c,print(1)');

      // 5. `runtime.shellInterpreters: false` masks native interpreters in Bash
      await using noInterp = createNanocell({
        os: false,
        runtime: { shellInterpreters: false },
      });
      const maskedPy = await noInterp.exec('python3 -V', { runtime: 'bash' });
      const maskedNode = await noInterp.exec('node -v', { runtime: 'bash' });
      expect(maskedPy.exitCode).toBe(127);
      expect(maskedNode.exitCode).toBe(127);
    }
  );

  it(
    'bridges session PTC tools into bash python3 and node invocations via unified CoreExecutor',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      cell.ptc.registerPreset({
        name: 'double_value',
        description: 'Double a numeric value',
        parameters: {
          type: 'object',
          properties: { n: { type: 'number' } },
          required: ['n'],
        },
        execute: async ({ n }: { n: number }) => ({ doubled: n * 2 }),
      });

      const pyBash = await cell.exec(
        `python3 -c 'import ptc; r = await ptc.double_value(n=21); print(r["data"]["doubled"])'`,
        { runtime: 'bash' }
      );
      expect(pyBash.exitCode).toBe(0);
      expect(pyBash.stdout.trim()).toBe('42');

      const jsBash = await cell.exec(
        `node -e 'const r = await ptc.double_value({ n: 15 }); console.log(r.data.doubled);'`,
        { runtime: 'bash' }
      );
      expect(jsBash.exitCode).toBe(0);
      expect(jsBash.stdout.trim()).toBe('30');

      // Direct execJs / execPy run through the same unified CoreExecutor without separate runtime wrappers
      const directJs = await cell.execJs(`return (await ptc.double_value({ n: 7 })).data.doubled;`);
      expect(directJs.exitCode).toBe(0);
      expect(directJs.value).toBe(14);

      const directPy = await cell.execPy(`(await ptc.double_value(n=9))["data"]["doubled"]`);
      expect(directPy.exitCode).toBe(0);
      expect(directPy.value).toBe(18);
    }
  );
});
