import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import * as vm from 'node:vm';
import * as React from 'react';
import { afterEach, describe, expect, it } from 'vitest';
import { Context, Service } from '@deepseek-ai/cordis';
import { FsError } from '@deepseek-ai/dsh-fs';
import { parsePatch } from '@deepseek-ai/dsh-fs-patch';
import type { SandboxExecutionPolicy } from '@deepseek-ai/dsh-sandbox';
import type { SessionId } from '@deepseek-ai/dsh-session';
import dshNanocell, {
  BoundedOutputCollector,
  NANOCELL_ACCESS_CHANNEL,
  NANOCELL_ACCESS_DECIDE,
  NANOCELL_ACCESS_LIST,
  NANOCELL_ACCESS_REVOKE,
  NANOCELL_ACCESS_SET_GRANT,
  NanocellFileSystem,
  NanocellPtcRuntime,
  NanocellService,
  NanocellShellExecutor,
  resolvePluginConfig,
  toPosixHostPath,
} from '../src/index.js';
import { applyWasmHmrChange, isWasmHmrChangeUrl } from '../src/wasm-hmr.js';
import { resolveDshSkillsDir } from '../src/skill-mounts.js';
import {
  loadPersistedToolboxStates,
  savePersistedToolboxStates,
} from '../src/toolbox-scanner.js';
import { getSharedNativeEngine, getSharedNativeEngineOptions } from '@nanocell/core';
import * as accessClient from '../src/client/index.js';
import { en, subtitleKeyForMode, zh } from '../src/client/locales.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('WASI component hot reload', () => {
  it('recognizes hmr/change URLs for wasm components only', () => {
    expect(isWasmHmrChangeUrl(pathToFileURL('/repo/packages/toolbox/wasm/git.wasm').href)).toBe(
      true
    );
    expect(isWasmHmrChangeUrl('file:///repo/wasm/CORE.WASM')).toBe(true);
    expect(isWasmHmrChangeUrl(pathToFileURL('/repo/packages/toolbox/wasm/git.js').href)).toBe(
      false
    );
    expect(isWasmHmrChangeUrl('not a url')).toBe(false);
  });

  it('drops the shared native engine for a wasm change and ignores other files', async () => {
    const before = getSharedNativeEngine();
    expect(await applyWasmHmrChange(pathToFileURL('/tmp/rebuilt-git.wasm').href)).toBe(true);
    expect(getSharedNativeEngine()).not.toBe(before);

    const after = getSharedNativeEngine();
    expect(await applyWasmHmrChange(pathToFileURL('/tmp/rebuilt-git.js').href)).toBe(false);
    expect(getSharedNativeEngine()).toBe(after);
  });
});

describe('default read-only skill mounts', () => {
  it('resolves DSH built-in skills through Node module resolution instead of a hard-coded path', () => {
    const root = makeTempDir('dsh-nc-skills-resolve-');
    const packageDir = path.join(root, 'node_modules', '@deepseek-ai', 'dsh-agent-preset');
    const skillsDir = path.join(packageDir, 'skills');
    fs.mkdirSync(path.join(skillsDir, 'dsh-doc'), { recursive: true });
    fs.writeFileSync(
      path.join(packageDir, 'package.json'),
      JSON.stringify({ name: '@deepseek-ai/dsh-agent-preset', version: '0.0.0' })
    );
    fs.writeFileSync(path.join(root, 'package.json'), '{}');

    expect(
      resolveDshSkillsDir({ env: {}, installAnchor: path.join(root, 'package.json'), anchors: [] })
    ).toBe(fs.realpathSync(skillsDir));

    const envDir = path.join(root, 'env-skills');
    fs.mkdirSync(envDir);
    expect(resolveDshSkillsDir({ env: { DSH_BUNDLED_SKILL_DIR: envDir }, anchors: [] })).toBe(
      path.resolve(envDir)
    );

    const configuredDir = path.join(root, 'configured-skills');
    fs.mkdirSync(configuredDir);
    expect(
      resolveDshSkillsDir({
        configured: configuredDir,
        env: { DSH_BUNDLED_SKILL_DIR: envDir },
        installAnchor: path.join(root, 'package.json'),
      })
    ).toBe(path.resolve(configuredDir));

    // Windows host paths normalize to the same POSIX prefix used for `/host` mirrors.
    expect(toPosixHostPath('C:\\Users\\alice\\.agents\\skills')).toBe(
      '/mnt/c/Users/alice/.agents/skills'
    );
  });

  it('mounts ~/.agents and DSH built-in skills read-only without recording host access requests', async () => {
    const base = makeTempDir('dsh-nc-skill-mounts-');
    const workspaceDir = path.join(base, 'repo');
    const dshHomeDir = path.join(base, '.dsh');
    const agentsHome = path.join(base, 'agents-home');
    const bundledSkillsDir = path.join(base, 'dsh-skills');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(dshHomeDir, { recursive: true });
    fs.mkdirSync(path.join(agentsHome, 'skills', 'commit-message'), { recursive: true });
    fs.mkdirSync(path.join(bundledSkillsDir, 'dsh-doc', 'references'), { recursive: true });
    fs.mkdirSync(path.join(dshHomeDir, 'skills', 'user-skill'), { recursive: true });
    fs.writeFileSync(
      path.join(agentsHome, 'skills', 'commit-message', 'SKILL.md'),
      '---\nname: commit-message\ndescription: user skill\n---\nuser-skill-body\n'
    );
    fs.writeFileSync(
      path.join(bundledSkillsDir, 'dsh-doc', 'SKILL.md'),
      '---\nname: dsh-doc\ndescription: bundled skill\n---\nbundled-skill-body\n'
    );
    fs.writeFileSync(
      path.join(dshHomeDir, 'skills', 'user-skill', 'SKILL.md'),
      '---\nname: user-skill\ndescription: user dsh skill\n---\nuser-dsh-skill-body\n'
    );
    fs.writeFileSync(path.join(dshHomeDir, 'settings.json'), '{}\n');

    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      dshHome: dshHomeDir,
      agentsHome,
      dshSkillsDir: bundledSkillsDir,
      mode: 'workspace-write',
      browseHostRoot: true,
    });
    await fiber;

    try {
      const cell = ctx.nanocell.acquireCell().cell;
      expect(cell.layout.getByGuestPath('/home/agent/.dsh')?.kind).toBe('dsh-home');
      expect(cell.layout.getByGuestPath('/home/agent/.dsh/skills')?.kind).toBe('extra-host');
      expect(cell.layout.getByGuestPath('/home/agent/.dsh/skills')?.mountMode).toBe('ro');
      expect(cell.layout.getByGuestPath('/home/agent/.dsh/preset-skills')?.kind).toBe('extra-host');
      expect(cell.layout.getByGuestPath('/home/agent/.dsh/preset-skills')?.mountMode).toBe('ro');
      expect(cell.layout.getByGuestPath('/home/agent/.agents')?.kind).toBe('extra-host');
      expect(cell.layout.getByGuestPath('/home/agent/.agents')?.mountMode).toBe('ro');

      // DSH's skill-filesystem provider reads host paths through ctx.fs. These must be
      // approval-exempt because the roots are statically mounted read-only.
      const hostUserSkill = await ctx.fs.resolve(
        path.join(agentsHome, 'skills', 'commit-message', 'SKILL.md')
      );
      expect(await ctx.fs.readText(hostUserSkill)).toContain('user-skill-body');
      const guestUserSkill = await ctx.fs.resolve('~/.agents/skills/commit-message/SKILL.md');
      expect(guestUserSkill.targetKey).toBe(hostUserSkill.targetKey);

      const hostDshSkill = await ctx.fs.resolve(path.join(bundledSkillsDir, 'dsh-doc', 'SKILL.md'));
      expect(await ctx.fs.readText(hostDshSkill)).toContain('bundled-skill-body');
      const guestDshSkill = await ctx.fs.resolve('~/.dsh/preset-skills/dsh-doc/SKILL.md');
      expect(guestDshSkill.targetKey).toBe(hostDshSkill.targetKey);

      const userDshSkill = await ctx.fs.resolve('~/.dsh/skills/user-skill/SKILL.md');
      expect(await ctx.fs.readText(userDshSkill)).toContain('user-dsh-skill-body');
      expect(
        (await ctx.fs.resolve(path.join(dshHomeDir, 'skills', 'user-skill', 'SKILL.md'))).targetKey
      ).toBe(userDshSkill.targetKey);
      // Built-in skills no longer shadow DSH's real user-dsh skill root.
      await expect(
        ctx.fs.readText(await ctx.fs.resolve('~/.dsh/skills/dsh-doc/SKILL.md'))
      ).rejects.toMatchObject({ code: 'FS_NOT_FOUND' });

      expect(ctx.nanocell.accessGrants.snapshot('__default__').pending).toHaveLength(0);
      const mounts = ctx.nanocell.listAccessibleMounts('__default__');
      const agentsMount = mounts.find(
        (m) => m.kind === 'extra-host' && m.guestPath === '/home/agent/.agents'
      );
      const dshSkillsMount = mounts.find(
        (m) => m.kind === 'extra-host' && m.guestPath === '/home/agent/.dsh/preset-skills'
      );
      const userDshSkillsMount = mounts.find(
        (m) => m.kind === 'extra-host' && m.guestPath === '/home/agent/.dsh/skills'
      );
      expect(agentsMount?.access).toBe('ro');
      expect(agentsMount?.displayPath).toBe('~/.agents');
      expect(dshSkillsMount?.access).toBe('ro');
      expect(dshSkillsMount?.displayPath).toBe('~/.dsh/preset-skills');
      expect(dshSkillsMount?.hostDir).toBe(fs.realpathSync(bundledSkillsDir));
      expect(userDshSkillsMount?.access).toBe('ro');
      expect(userDshSkillsMount?.displayPath).toBe('~/.dsh/skills');
      expect(userDshSkillsMount?.hostDir).toBe(fs.realpathSync(path.join(dshHomeDir, 'skills')));

      const shellResult = await (
        await ctx.shell.execute(
          ctx.shell.resolve({
            command:
              'cat ~/.agents/skills/commit-message/SKILL.md && cat ~/.dsh/preset-skills/dsh-doc/SKILL.md && cat ~/.dsh/skills/user-skill/SKILL.md',
          })
        )
      ).result();
      expect(shellResult.exitCode).toBe(0);
      expect(shellResult.stdout.text).toContain('user-skill-body');
      expect(shellResult.stdout.text).toContain('bundled-skill-body');
      expect(shellResult.stdout.text).toContain('user-dsh-skill-body');

      await expect(
        ctx.fs.writeText(await ctx.fs.resolve('~/.agents/skills/commit-message/new.md'), 'nope')
      ).rejects.toMatchObject({ code: 'FS_SANDBOX_DENIED' });
      await expect(
        ctx.fs.writeText(await ctx.fs.resolve('~/.dsh/preset-skills/dsh-doc/new.md'), 'nope')
      ).rejects.toMatchObject({ code: 'FS_SANDBOX_DENIED' });
      await expect(
        ctx.fs.writeText(await ctx.fs.resolve('~/.dsh/skills/user-skill/new.md'), 'nope')
      ).rejects.toMatchObject({ code: 'FS_SANDBOX_DENIED' });
    } finally {
      await fiber.dispose();
    }
  });

  it('can disable both default skill mounts', async () => {
    const base = makeTempDir('dsh-nc-skill-mounts-off-');
    const workspaceDir = path.join(base, 'repo');
    const dshHomeDir = path.join(base, '.dsh');
    const agentsHome = path.join(base, 'agents-home');
    const bundledSkillsDir = path.join(base, 'dsh-skills');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(dshHomeDir, { recursive: true });
    fs.mkdirSync(agentsHome, { recursive: true });
    fs.mkdirSync(bundledSkillsDir, { recursive: true });

    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      dshHome: dshHomeDir,
      mountDshHome: false,
      agentsHome,
      dshSkillsDir: bundledSkillsDir,
      mountAgentsHome: false,
      mountDshSkills: false,
      mode: 'workspace-write',
    });
    await fiber;

    try {
      const cell = ctx.nanocell.acquireCell().cell;
      expect(cell.layout.getByKind('extra-host')).toEqual([]);
    } finally {
      await fiber.dispose();
    }
  });

  it('creates the host ~/.dsh/skills root and mounts it read-only by default', async () => {
    const base = makeTempDir('dsh-nc-dsh-user-skills-');
    const workspaceDir = path.join(base, 'repo');
    const dshHomeDir = path.join(base, '.dsh');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(dshHomeDir, { recursive: true });

    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      dshHome: dshHomeDir,
      mountAgentsHome: false,
      mountDshSkills: false,
      mode: 'workspace-write',
    });
    await fiber;

    try {
      const userSkillsDir = path.join(dshHomeDir, 'skills');
      expect(fs.statSync(userSkillsDir).isDirectory()).toBe(true);

      fs.mkdirSync(path.join(userSkillsDir, 'sandbox-skill'), { recursive: true });
      fs.writeFileSync(
        path.join(userSkillsDir, 'sandbox-skill', 'SKILL.md'),
        '---\nname: sandbox-skill\ndescription: user dsh skill\n---\nsandbox-skill-body\n'
      );

      const cell = ctx.nanocell.acquireCell().cell;
      expect(cell.layout.getByGuestPath('/home/agent/.dsh/skills')?.kind).toBe('extra-host');
      expect(cell.layout.getByGuestPath('/home/agent/.dsh/skills')?.mountMode).toBe('ro');
      expect(
        await ctx.fs.readText(await ctx.fs.resolve('~/.dsh/skills/sandbox-skill/SKILL.md'))
      ).toContain('sandbox-skill-body');
      await expect(
        ctx.fs.writeText(await ctx.fs.resolve('~/.dsh/skills/new.md'), 'nope')
      ).rejects.toMatchObject({ code: 'FS_SANDBOX_DENIED' });
    } finally {
      await fiber.dispose();
    }
  });

  it('explains the active sandbox mode in the Host Access panel subtitle', () => {
    expect(subtitleKeyForMode('danger-full-access')).toBe('subtitleFullAccess');
    expect(subtitleKeyForMode('read-only')).toBe('subtitleReadOnly');
    expect(subtitleKeyForMode('workspace-write')).toBe('subtitleWorkspaceWrite');
    expect(subtitleKeyForMode(undefined)).toBe('subtitleWorkspaceWrite');
    expect(zh.subtitleFullAccess).toBe('完全权限：可直接读写宿主机文件，无需授权。');
    expect(zh.subtitleReadOnly).toContain('只读');
    expect(en.subtitleFullAccess).toContain('without approval');
    expect(Object.keys(zh).sort()).toEqual(Object.keys(en).sort());
  });
});

describe('@nanocell/dsh-nanocell Cordis plugin', () => {
  it('registers ctx.nanocell, ctx.fs, and ctx.shell and reclaims all resources on Cordis dispose/reload', async () => {
    const base = makeTempDir('dsh-nc-lifecycle-');
    const workspaceDir = path.join(base, 'repo');
    const dshHomeDir = path.join(base, '.dsh');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(dshHomeDir, { recursive: true });
    fs.writeFileSync(path.join(workspaceDir, 'hello.txt'), 'world\n');

    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      dshHome: dshHomeDir,
      mode: 'workspace-write',
    });
    await fiber;

    expect(ctx.get('nanocell')).toBeInstanceOf(NanocellService);
    expect(ctx.get('fs')).toBeInstanceOf(NanocellFileSystem);
    expect(ctx.get('shell')).toBeInstanceOf(NanocellShellExecutor);
    expect(ctx.fs.sandboxMode).toBe('workspace-write');
    expect(ctx.shell.sandboxMode).toBe('workspace-write');
    expect(ctx.shell.program).toEqual({ dialect: 'bash', executable: 'brush' });

    // Materialize a cell via ctx.fs
    const target = await ctx.fs.resolve('hello.txt');
    expect(await ctx.fs.readText(target)).toBe('world\n');
    expect(ctx.nanocell.manager.size).toBe(1);

    // Reloading the plugin must dispose the old cell and start clean
    const oldCell = ctx.nanocell.listCells()[0]!.cell;
    await fiber.restart();
    expect(oldCell.isDisposed).toBe(true);
    expect(ctx.get('nanocell')).toBeInstanceOf(NanocellService);
    expect(ctx.nanocell.manager.size).toBe(0);

    // Full Cordis disposal removes all services and reclaims cells
    const target2 = await ctx.fs.resolve('hello.txt');
    expect(await ctx.fs.readText(target2)).toBe('world\n');
    const secondCell = ctx.nanocell.listCells()[0]!.cell;
    await fiber.dispose();
    expect(secondCell.isDisposed).toBe(true);
    expect(ctx.get('nanocell')).toBeUndefined();
    expect(ctx.get('fs')).toBeUndefined();
    expect(ctx.get('shell')).toBeUndefined();
  });

  it('runs PTC programs in the Nanocell QuickJS sandbox with bindings, VFS, and inspect output', async () => {
    const base = makeTempDir('dsh-nc-ptc-');
    const workspaceDir = path.join(base, 'repo');
    fs.mkdirSync(workspaceDir, { recursive: true });

    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      dshHome: path.join(base, '.dsh'),
      mountDshHome: false,
    });
    await fiber;

    try {
      const runtime = ctx.get('ptcRuntime') as NanocellPtcRuntime | undefined;
      expect(runtime).toBeInstanceOf(NanocellPtcRuntime);
      expect(runtime?.language).toBe('typescript');
      expect(runtime?.isolation).toBe('quickjs');
      expect(runtime?.programFormat).toBe('function-body');
      expect(runtime?.retainsState).toBe(false);
      expect(runtime?.sandboxMode).toBe('workspace-write');
      expect(runtime?.executionInstructions).toContain('inspect');

      const spec = runtime!.resolve({
        program: `const added = await tools.add({ a: 20, b: 22 });
await fs.writeFile('ptc-answer.txt', 'written-by-ptc');
inspect('answer', added.value, fs.readFile('ptc-answer.txt'));
return { sum: added.value, name: await tools.name() };`,
        bindings: [
          {
            global: 'tools',
            functions: {
              add: async (args: unknown) => {
                const { a, b } = args as { a: number; b: number };
                return { value: a + b };
              },
              name: async () => 'echo',
            },
            errorClass: { name: 'ToolCallError', memberNameProperty: 'toolName' },
          },
        ],
        cwd: workspaceDir,
        timeoutMs: 10_000,
      });
      const { cell } = ctx.nanocell.listCells()[0]!;
      expect(spec.cwd).toBe(cell.workspaceGuestPath);

      const result = await runtime!.run(spec);
      expect(result.error).toBeUndefined();
      expect(result.value).toEqual({ sum: 42, name: 'echo' });
      expect(result.sandbox).toMatchObject({ mode: 'workspace-write', denied: false });
      expect(result.output).toEqual([{ type: 'text', text: 'answer 42 written-by-ptc\n' }]);
      expect(fs.readFileSync(path.join(workspaceDir, 'ptc-answer.txt'), 'utf8')).toBe(
        'written-by-ptc'
      );
    } finally {
      await fiber.dispose();
    }
    expect(ctx.get('ptcRuntime')).toBeUndefined();
  });

  it('turns PTC binding rejections into the namespace error class and honors read-only policy', async () => {
    const base = makeTempDir('dsh-nc-ptc-policy-');
    const workspaceDir = path.join(base, 'repo');
    fs.mkdirSync(workspaceDir, { recursive: true });
    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      dshHome: path.join(base, '.dsh'),
      mountDshHome: false,
    });
    await fiber;

    try {
      const runtime = ctx.get('ptcRuntime') as NanocellPtcRuntime;
      const failed = await runtime.run(
        runtime.resolve({
          program: `try { await tools.explode({}); return 'unexpected'; }
catch (error) {
  return { name: error.name, tool: error.toolName, message: error.message, ctor: error instanceof ToolCallError };
}`,
          bindings: [
            {
              global: 'tools',
              functions: {
                explode: async () => {
                  throw new Error('binding exploded');
                },
              },
              errorClass: { name: 'ToolCallError', memberNameProperty: 'toolName' },
            },
          ],
          cwd: workspaceDir,
          timeoutMs: 5000,
        })
      );
      expect(failed.error).toBeUndefined();
      expect(failed.value).toEqual({
        name: 'ToolCallError',
        tool: 'explode',
        message: 'binding exploded',
        ctor: true,
      });

      const readOnly = await runtime.run(
        runtime.resolve({
          program: `try { fs.writeFile('blocked.txt', 'nope'); return 'wrote'; }
catch (error) { return 'denied'; }`,
          bindings: [],
          cwd: workspaceDir,
          sandboxPolicy: {
            mode: 'read-only',
            workspaceRoot: fs.realpathSync(workspaceDir),
          },
          timeoutMs: 5000,
        })
      );
      expect(readOnly.value).toBe('denied');
      expect(readOnly.sandbox).toMatchObject({ mode: 'read-only', denied: true });
      expect(fs.existsSync(path.join(workspaceDir, 'blocked.txt'))).toBe(false);
    } finally {
      await fiber.dispose();
    }
  });

  it('returns a timeout result for a PTC program that exceeds its budget', async () => {
    const base = makeTempDir('dsh-nc-ptc-timeout-');
    const workspaceDir = path.join(base, 'repo');
    fs.mkdirSync(workspaceDir, { recursive: true });
    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      dshHome: path.join(base, '.dsh'),
      mountDshHome: false,
    });
    await fiber;

    try {
      const runtime = ctx.get('ptcRuntime') as NanocellPtcRuntime;
      const result = await runtime.run(
        runtime.resolve({
          program: 'while (true) {}',
          bindings: [],
          cwd: workspaceDir,
          timeoutMs: 50,
        })
      );
      expect(result.error?.kind).toBe('timeout');
    } finally {
      await fiber.dispose();
    }
  });

  it('supports 2-tier ptc module, ~/nanocell/tools, fetch/axios, and Bash js/ts/tsx + python3 HTTP in DSH', async () => {
    const server = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, path: req.url, from: req.headers['x-dsh'] ?? null }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    const base = makeTempDir('dsh-nc-ptc-http-');
    const workspaceDir = path.join(base, 'repo');
    fs.mkdirSync(workspaceDir, { recursive: true });
    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      dshHome: path.join(base, '.dsh'),
      mountDshHome: false,
      networkPolicy: { blockPrivateNetworks: false },
    });
    await fiber;

    try {
      const runtime = ctx.get('ptcRuntime') as NanocellPtcRuntime;
      expect(runtime.executionInstructions).toContain('ptc.all()');
      expect(runtime.executionInstructions).toContain('axios');

      const bindings = [
        {
          global: 'tools',
          functions: {
            add: async (args: unknown) => {
              const { a, b } = args as { a: number; b: number };
              return { sum: a + b };
            },
            boom: async () => {
              throw new Error('dsh-boom');
            },
          },
          errorClass: { name: 'ToolCallError', memberNameProperty: 'toolName' },
        },
      ];

      const res = await runtime.run(
        runtime.resolve({
          program: `
import ptc from 'ptc';
import axios from 'axios';
const viaPtc = await ptc.tools.add({ a: 10, b: 5 });
const viaGlobal = await tools.add({ a: 1, b: 2 });
let errInfo = null;
try {
  await ptc.tools.boom({});
} catch (err) {
  errInfo = { isTyped: err instanceof ToolCallError, toolName: err.toolName, msg: err.message };
}
const allSummary = ptc.all();
const listTools = ptc.list('tools');
const dts = fs.readFile(env.HOME + '/nanocell/tools/tools.d.ts');
const fRes = await fetch('${baseUrl}/fetch', { headers: { 'x-dsh': 'ptc-fetch' } }).then(r => r.json());
const aRes = await axios.get('${baseUrl}/axios', { headers: { 'x-dsh': 'ptc-axios' } });
return { viaPtc, viaGlobal, errInfo, allSummary, listTools, dts, fRes, aData: aRes.data };
`,
          bindings,
          cwd: workspaceDir,
          timeoutMs: 10_000,
        })
      );
      expect(res.error).toBeUndefined();
      const val = res.value as {
        viaPtc: { sum: number };
        viaGlobal: { sum: number };
        errInfo: { isTyped: boolean; toolName: string; msg: string };
        allSummary: string;
        listTools: string;
        dts: string;
        fRes: { ok: boolean; path: string; from: string };
        aData: { ok: boolean; path: string; from: string };
      };
      expect(val.viaPtc).toEqual({ sum: 15 });
      expect(val.viaGlobal).toEqual({ sum: 3 });
      expect(val.errInfo).toEqual({ isTyped: true, toolName: 'boom', msg: 'dsh-boom' });
      expect(val.allSummary).toContain('declare namespace ptc.tools');
      expect(val.listTools).toContain('function add(');
      expect(val.dts).toContain('add');
      expect(val.fRes).toEqual({ ok: true, path: '/fetch', from: 'ptc-fetch' });
      expect(val.aData).toEqual({ ok: true, path: '/axios', from: 'ptc-axios' });

      // Core Sandbox shell in DSH supports tsx + axios and python3 + requests
      const shell = ctx.get('shell') as NanocellShellExecutor;
      const runShell = async (command: string) => {
        const exec = await shell.execute(shell.resolve({ command, workdir: workspaceDir }));
        const done = await exec.result();
        return { exitCode: done.exitCode, stdout: done.stdout.text, stderr: done.stderr.text };
      };
      const jsOut = await runShell(
        `tsx -e "import axios from 'axios'; const r = await axios.get('${baseUrl}/shell-tsx', { headers: { 'x-dsh': 'tsx' } }); console.log(JSON.stringify(r.data));"`
      );
      expect(jsOut.stderr).toBe('');
      expect(jsOut.exitCode).toBe(0);
      expect(JSON.parse(jsOut.stdout.trim())).toEqual({
        ok: true,
        path: '/shell-tsx',
        from: 'tsx',
      });

      const pyOut = await runShell(
        `python3 -c 'import json, requests; r = requests.get("${baseUrl}/shell-py", headers={"X-Dsh": "py"}); print(json.dumps(r.json()))'`
      );
      expect(pyOut.exitCode).toBe(0);
      expect(JSON.parse(pyOut.stdout.trim())).toEqual({
        ok: true,
        path: '/shell-py',
        from: 'py',
      });
    } finally {
      await fiber.dispose();
    }

    // Verify allowNetwork: false denies both DSH PTC and DSH Shell HTTP
    const ctxOffline = new Context();
    const offlineFiber = ctxOffline.plugin(dshNanocell, {
      cwd: workspaceDir,
      dshHome: path.join(base, '.dsh'),
      mountDshHome: false,
      allowNetwork: false,
    });
    await offlineFiber;
    try {
      const offlineRuntime = ctxOffline.get('ptcRuntime') as NanocellPtcRuntime;
      const blocked = await offlineRuntime.run(
        offlineRuntime.resolve({
          program: `let denied = false; try { await fetch('${baseUrl}/nope'); } catch { denied = true; } return denied;`,
          bindings: [],
          cwd: workspaceDir,
          timeoutMs: 10_000,
        })
      );
      expect(blocked.error).toBeUndefined();
      expect(blocked.value).toBe(true);
    } finally {
      await offlineFiber.dispose();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('keeps ctx.fs and ctx.shell atomically consistent across aliases, /tmp, and ~/.dsh', async () => {
    const base = makeTempDir('dsh-nc-shared-');
    const workspaceDir = path.join(base, 'repo');
    const dshHomeDir = path.join(base, '.dsh');
    const extraDir = path.join(base, 'ref-docs');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(dshHomeDir, { recursive: true });
    fs.mkdirSync(extraDir, { recursive: true });

    fs.writeFileSync(path.join(workspaceDir, 'seed.txt'), 'seed\n');
    fs.writeFileSync(path.join(dshHomeDir, 'settings.json'), '{"ok":true}\n');
    fs.writeFileSync(path.join(dshHomeDir, '.credentials.yaml'), 'secret: 123\n');
    fs.writeFileSync(path.join(extraDir, 'note.txt'), 'reference\n');

    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      dshHome: dshHomeDir,
      extraMounts: [{ hostDir: extraDir, mode: 'ro' }],
      mode: 'workspace-write',
      workspaceSync: 'auto-commit',
    });
    await fiber;

    try {
      const canonicalWs = fs.realpathSync(workspaceDir);
      const posixWs = toPosixHostPath(canonicalWs);
      const posixExtra = toPosixHostPath(fs.realpathSync(extraDir));

      // All path spellings resolve to the EXACT same opaque FsTargetKey
      const tRel = await ctx.fs.resolve('seed.txt');
      const tTilde = await ctx.fs.resolve('~/workspace/seed.txt');
      const tHost = await ctx.fs.resolve(path.join(workspaceDir, 'seed.txt'));
      const tHostPrefix = await ctx.fs.resolve(`/host${posixWs}/seed.txt`);
      expect(tRel.targetKey).toBe(tTilde.targetKey);
      expect(tRel.targetKey).toBe(tHost.targetKey);
      expect(tRel.targetKey).toBe(tHostPrefix.targetKey);
      // processPath returns canonical host OS path so DSH workspace.attachSession(sessionId)
      // matches realpathNormalize(header.cwd) === workspace.path across multiple sessions
      expect(ctx.fs.processPath(tRel)).toBe(path.join(canonicalWs, 'seed.txt'));
      expect(ctx.fs.processPathFromHostPath(path.join(workspaceDir, 'seed.txt'))).toBe(
        path.join(canonicalWs, 'seed.txt')
      );
      const tTmp = await ctx.fs.resolve('/tmp/ephemeral.txt');
      expect(ctx.fs.processPath(tTmp)).toBe('/tmp/ephemeral.txt');

      // Write via ctx.fs -> immediately visible in ctx.shell AND committed to host disk
      const newTarget = await ctx.fs.resolve('from-fs.txt');
      await ctx.fs.writeText(newTarget, 'hello from fs\n', { kind: 'createIfAbsent' });
      expect(fs.readFileSync(path.join(workspaceDir, 'from-fs.txt'), 'utf8')).toBe('hello from fs\n');

      const spec = ctx.shell.resolve({
        command: [
          'cat ~/workspace/from-fs.txt',
          'echo "hello from shell" > ~/workspace/from-shell.txt',
          `cat "${posixExtra}/note.txt"`,
          'cat ~/.dsh/settings.json',
          'tmpf=$(mktemp /tmp/dsh.XXXXXX) && echo "tmp-ok" > "$tmpf" && cat "$tmpf"',
        ].join(' && '),
      });
      const exec = await ctx.shell.execute(spec);
      const run = await exec.result();
      expect(run.exitCode).toBe(0);
      expect(run.timedOut).toBe(false);
      expect(run.aborted).toBe(false);
      expect(run.sandbox).toEqual({
        mode: 'workspace-write',
        denied: false,
        enforcement: 'full',
      });
      expect(run.stdout.text).toContain('hello from fs');
      expect(run.stdout.text).toContain('reference');
      expect(run.stdout.text).toContain('{"ok":true}');
      expect(run.stdout.text).toContain('tmp-ok');

      // Shell write immediately visible via ctx.fs AND on host disk
      const shellTarget = await ctx.fs.resolve('from-shell.txt');
      expect(await ctx.fs.readText(shellTarget)).toBe('hello from shell\n');
      expect(fs.readFileSync(path.join(workspaceDir, 'from-shell.txt'), 'utf8')).toBe(
        'hello from shell\n'
      );

      // ~/.dsh/.credentials.yaml is blocked in BOTH ctx.fs and ctx.shell
      const credTarget = await ctx.fs.resolve('~/.dsh/.credentials.yaml');
      await expect(ctx.fs.readText(credTarget)).rejects.toMatchObject({
        code: 'FS_PERMISSION_DENIED',
      });
      const credShell = await (
        await ctx.shell.execute(ctx.shell.resolve({ command: 'cat ~/.dsh/.credentials.yaml' }))
      ).result();
      expect(credShell.exitCode).not.toBe(0);
      expect(credShell.sandbox?.denied).toBe(true);
    } finally {
      await fiber.dispose();
    }
  });

  it('implements full DSH FileSystem contract: guards, editText, patchText, moveFile, deleteFile, streaming, binary rejection, locks', async () => {
    const workspaceDir = makeTempDir('dsh-nc-fs-contract-');
    fs.writeFileSync(path.join(workspaceDir, 'crlf.txt'), 'line1\r\nline2\r\nline3\r\n');
    fs.writeFileSync(path.join(workspaceDir, 'bin.dat'), Buffer.from([0x00, 0x01, 0x02, 0xff]));

    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      mountDshHome: false,
      mode: 'workspace-write',
    });
    await fiber;

    try {
      const crlfTarget = await ctx.fs.resolve('crlf.txt');
      const binTarget = await ctx.fs.resolve('bin.dat');
      const wsDir = await ctx.fs.resolve('.');

      expect(ctx.fs.contains(wsDir, crlfTarget)).toBe(true);
      expect(ctx.fs.fileUrl(crlfTarget)).toBe(
        pathToFileURL(path.join(fs.realpathSync(workspaceDir), 'crlf.txt')).href
      );

      // listDir sorted & content-free
      const entries = await ctx.fs.listDir(wsDir);
      expect(entries.map((e) => e.name)).toEqual(['bin.dat', 'crlf.txt']);

      // Binary rejection on readText & streamText
      await expect(ctx.fs.readText(binTarget)).rejects.toMatchObject({ code: 'FS_NOT_TEXT' });
      const binStream = await ctx.fs.streamText(binTarget);
      await expect(
        (async () => {
          for await (const _ of binStream) {
            // drain
          }
        })()
      ).rejects.toMatchObject({ code: 'FS_NOT_TEXT' });

      // readBytes & readByteRange & FS_TOO_LARGE
      expect(Array.from(await ctx.fs.readBytes(binTarget, undefined, 16))).toEqual([0, 1, 2, 255]);
      await expect(ctx.fs.readBytes(binTarget, undefined, 2)).rejects.toMatchObject({
        code: 'FS_TOO_LARGE',
      });
      expect(
        Array.from(await ctx.fs.readByteRange(binTarget, { offset: 1, length: 2 }))
      ).toEqual([1, 2]);

      // streamText reads full text cleanly
      let streamed = '';
      for await (const chunk of await ctx.fs.streamText(crlfTarget)) {
        streamed += chunk;
      }
      expect(streamed).toBe('line1\r\nline2\r\nline3\r\n');

      // writeText guards: createIfAbsent on existing -> FS_NOT_OBSERVED
      await expect(
        ctx.fs.writeText(crlfTarget, 'x', { kind: 'createIfAbsent' })
      ).rejects.toMatchObject({ code: 'FS_NOT_OBSERVED' });

      // editText preserves CRLF on disk & returns LF-normalized before/after
      const info1 = await ctx.fs.stat(crlfTarget);
      expect(info1?.type).toBe('file');
      const editOut = await ctx.fs.editText(
        crlfTarget,
        { oldString: 'line2', newString: 'LINE_TWO', replaceAll: false },
        { version: info1!.version }
      );
      expect(editOut.before).toBe('line1\nline2\nline3\n');
      expect(editOut.after).toBe('line1\nLINE_TWO\nline3\n');
      expect(fs.readFileSync(path.join(workspaceDir, 'crlf.txt'), 'utf8')).toBe(
        'line1\r\nLINE_TWO\r\nline3\r\n'
      );

      // Stale version fails with FS_STALE_VERSION
      await expect(
        ctx.fs.editText(
          crlfTarget,
          { oldString: 'line1', newString: 'L1', replaceAll: false },
          { version: info1!.version }
        )
      ).rejects.toMatchObject({ code: 'FS_STALE_VERSION' });

      // Concurrent edit serialization: only one wins with the same version
      const [r1, r2] = await Promise.allSettled([
        ctx.fs.editText(
          crlfTarget,
          { oldString: 'line1', newString: 'first', replaceAll: false },
          { version: editOut.version }
        ),
        ctx.fs.editText(
          crlfTarget,
          { oldString: 'line1', newString: 'second', replaceAll: false },
          { version: editOut.version }
        ),
      ]);
      const fulfilled = [r1, r2].filter((r) => r.status === 'fulfilled');
      const rejected = [r1, r2].filter((r) => r.status === 'rejected');
      expect(fulfilled).toHaveLength(1);
      expect(rejected).toHaveLength(1);
      expect((rejected[0] as PromiseRejectedResult).reason).toMatchObject({
        code: 'FS_STALE_VERSION',
      });

      // patchText using real @deepseek-ai/dsh-fs-patch parser
      const currentInfo = await ctx.fs.stat(crlfTarget);
      const parsed = parsePatch(
        [
          '*** Begin Patch',
          '*** Update File: crlf.txt',
          '@@',
          ' LINE_TWO',
          '-line3',
          '+line3-patched',
          '*** End Patch',
        ].join('\n')
      );
      expect(parsed).toHaveLength(1);
      const op = parsed[0]!;
      expect(op.kind).toBe('update');
      if (op.kind === 'update') {
        const patchOut = await ctx.fs.patchText(crlfTarget, op.hunks, {
          version: currentInfo!.version,
        });
        expect(patchOut.after).toContain('line3-patched');
        expect(fs.readFileSync(path.join(workspaceDir, 'crlf.txt'), 'utf8')).toContain(
          'line3-patched\r\n'
        );

        // moveFile to new path + delete source
        const movedTarget = await ctx.fs.resolve('moved.txt');
        const moveRes = await ctx.fs.moveFile(crlfTarget, movedTarget, {
          expectedSource: { version: patchOut.version },
          expectedDestination: { kind: 'createIfAbsent' },
        });
        expect(moveRes.sourceDeleted).toBe(true);
        expect(await ctx.fs.stat(crlfTarget)).toBeUndefined();
        expect(await ctx.fs.readText(movedTarget)).toContain('line3-patched');

        // moveFile to self -> FS_SAME_TARGET
        await expect(ctx.fs.moveFile(movedTarget, movedTarget, {})).rejects.toMatchObject({
          code: 'FS_SAME_TARGET',
        });

        // deleteFile removes file
        const delRes = await ctx.fs.deleteFile(movedTarget, {
          version: moveRes.destination.version,
        });
        expect(delRes.before).toContain('line3-patched');
        expect(await ctx.fs.stat(movedTarget)).toBeUndefined();
      }
    } finally {
      await fiber.dispose();
    }
  });

  it('enforces per-call SandboxExecutionPolicy (read-only vs workspace-write + additionalWritableRoots)', async () => {
    const base = makeTempDir('dsh-nc-policy-');
    const workspaceDir = path.join(base, 'repo');
    const extraWritable = path.join(base, 'shared-out');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(extraWritable, { recursive: true });
    fs.writeFileSync(path.join(workspaceDir, 'a.txt'), 'initial\n');

    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      mountDshHome: false,
      mode: 'read-only',
    });
    await fiber;

    try {
      const target = await ctx.fs.resolve('a.txt');

      // 1. Default read-only blocks ctx.fs.writeText with FS_SANDBOX_DENIED
      await expect(ctx.fs.writeText(target, 'blocked\n')).rejects.toBeInstanceOf(FsError);
      await expect(ctx.fs.writeText(target, 'blocked\n')).rejects.toMatchObject({
        code: 'FS_SANDBOX_DENIED',
      });

      // 2. Default read-only blocks ctx.shell write and reports sandbox.denied = true
      const roShell = await (
        await ctx.shell.execute(ctx.shell.resolve({ command: 'echo blocked > ~/workspace/a.txt' }))
      ).result();
      expect(roShell.exitCode).not.toBe(0);
      expect(roShell.sandbox).toEqual({
        mode: 'read-only',
        denied: true,
        enforcement: 'full',
      });

      // 3. Per-call workspace-write with additionalWritableRoots allows both workspace and extra root
      const writePolicy: SandboxExecutionPolicy = {
        mode: 'workspace-write',
        workspaceRoot: workspaceDir,
        additionalWritableRoots: [extraWritable],
      };
      await ctx.fs.writeText(target, 'allowed\n', undefined, undefined, writePolicy);
      expect(fs.readFileSync(path.join(workspaceDir, 'a.txt'), 'utf8')).toBe('allowed\n');

      const extraPosix = toPosixHostPath(fs.realpathSync(extraWritable));
      const extraShell = await (
        await ctx.shell.execute(
          ctx.shell.resolve({
            command: `echo "extra-ok" > "${extraPosix}/out.txt"`,
            sandboxPolicy: writePolicy,
          })
        )
      ).result();
      expect(extraShell.exitCode).toBe(0);
      expect(extraShell.sandbox?.denied).toBe(false);
      expect(fs.readFileSync(path.join(extraWritable, 'out.txt'), 'utf8').trim()).toBe('extra-ok');
    } finally {
      await fiber.dispose();
    }
  });

  it('supports ShellExecutor env scrubbing, dshEnv precedence, incremental reads, timeout, and abort', async () => {
    const workspaceDir = makeTempDir('dsh-nc-shell-');

    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      mountDshHome: false,
      mode: 'workspace-write',
    });
    await fiber;

    try {
      // Warm up Wasmtime AOT cache before timed tests
      const warm = await (await ctx.shell.execute(ctx.shell.resolve({ command: 'echo warm' }))).result();
      expect(warm.exitCode).toBe(0);

      // dshEnv overrides caller env DSH_* entries
      const envSpec = ctx.shell.resolve({
        command: 'echo "$DSH_SESSION_ID:$CUSTOM_VAR:$HOME:$TMPDIR"',
        env: {
          DSH_SESSION_ID: 'spoofed',
          CUSTOM_VAR: 'hello',
        },
        dshEnv: {
          DSH_SESSION_ID: 'trusted-123',
        },
      });
      const envProc = await ctx.shell.execute(envSpec);
      const envRes = await envProc.result();
      expect(envRes.exitCode).toBe(0);
      expect(envRes.stdout.text.trim()).toBe('trusted-123:hello:/home/agent:/tmp');

      // Non-zero exit resolves cleanly (does not reject)
      const nzRes = await (
        await ctx.shell.execute(ctx.shell.resolve({ command: 'echo err >&2; exit 7' }))
      ).result();
      expect(nzRes.exitCode).toBe(7);
      expect(nzRes.stderr.text.trim()).toBe('err');

      // Incremental readOutput vs non-consuming observed
      const ioProc = await ctx.shell.execute(
        ctx.shell.resolve({ command: 'echo out1; echo err1 >&2' })
      );
      await ioProc.done;
      const delta1 = ioProc.readOutput();
      expect(delta1.delta).toContain('out1');
      expect(delta1.delta).toContain('[stderr]\nerr1');
      // Second readOutput delivers no duplicate bytes
      const delta2 = ioProc.readOutput();
      expect(delta2.delta).toBe('');
      // Independent observed reader still sees full streams from byte 0
      expect(ioProc.observed.stdout.readFrom(0).text.trim()).toBe('out1');
      expect(ioProc.observed.stderr.readFrom(0).text.trim()).toBe('err1');

      // Pre-aborted caller signal -> aborted: true, timedOut: false
      const ac = new AbortController();
      ac.abort();
      const abortRes = await (
        await ctx.shell.execute(ctx.shell.resolve({ command: 'echo never', signal: ac.signal }))
      ).result();
      expect(abortRes.aborted).toBe(true);
      expect(abortRes.timedOut).toBe(false);
      expect(abortRes.exitCode).toBeNull();

      // Timeout -> timedOut: true, aborted: false
      const timeoutRes = await (
        await ctx.shell.execute(
          ctx.shell.resolve({
            command: 'i=0; while [ $i -lt 500000 ]; do i=$((i + 1)); done',
            timeoutMs: 150,
          })
        )
      ).result();
      expect(timeoutRes.timedOut).toBe(true);
      expect(timeoutRes.aborted).toBe(false);
      expect(timeoutRes.timeoutMs).toBe(150);
    } finally {
      await fiber.dispose();
    }
  });

  it('isolates concurrent sessions in staged-cow mode without leaking to host disk', async () => {
    const workspaceDir = makeTempDir('dsh-nc-staged-');
    fs.writeFileSync(path.join(workspaceDir, 'state.txt'), 'init\n');

    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      mountDshHome: false,
      mode: 'workspace-write',
      workspaceSync: 'staged-cow',
    });
    await fiber;

    try {
      const policyA: SandboxExecutionPolicy = {
        mode: 'workspace-write',
        workspaceRoot: workspaceDir,
        sessionId: 'sess-alpha' as SessionId,
      };
      const policyB: SandboxExecutionPolicy = {
        mode: 'workspace-write',
        workspaceRoot: workspaceDir,
        sessionId: 'sess-beta' as SessionId,
      };

      await (
        await ctx.shell.execute(
          ctx.shell.resolve({
            command: 'echo alpha > ~/workspace/state.txt',
            sandboxPolicy: policyA,
          })
        )
      ).result();

      const readB = await (
        await ctx.shell.execute(
          ctx.shell.resolve({
            command: 'cat ~/workspace/state.txt',
            sandboxPolicy: policyB,
          })
        )
      ).result();

      expect(readB.stdout.text.trim()).toBe('init');
      expect(fs.readFileSync(path.join(workspaceDir, 'state.txt'), 'utf8')).toBe('init\n');
    } finally {
      await fiber.dispose();
    }
  });

  it('BoundedOutputCollector retains exact tail and marks lossy when offsets slide out', () => {
    const col = new BoundedOutputCollector(5);
    col.appendText('abc');
    const r1 = col.readFrom(0);
    expect(r1).toEqual({ text: 'abc', nextOffset: 3, lossy: false });

    col.appendText('defghij'); // total = 10, retained tail = 'fghij' (offset 5..10)
    const r2 = col.readFrom(r1.nextOffset); // offset 3 < headOffset 5 -> lossy!
    expect(r2).toEqual({ text: 'fghij', nextOffset: 10, lossy: true });

    const r3 = col.readFrom(r2.nextOffset);
    expect(r3).toEqual({ text: '', nextOffset: 10, lossy: false });
    expect(col.toCollectedOutput()).toEqual({ text: 'fghij', truncated: true });
  });

  it('preserves lstat symlink detection via host paths, enforces writeBytes & editText errors, and guards denied moveFile source', async () => {
    const base = makeTempDir('dsh-nc-edge-');
    const workspaceDir = path.join(base, 'repo');
    const dshHomeDir = path.join(base, '.dsh');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(dshHomeDir, { recursive: true });
    fs.writeFileSync(path.join(workspaceDir, 'real.txt'), 'foo bar foo\n');
    fs.symlinkSync('real.txt', path.join(workspaceDir, 'link.txt'));
    fs.writeFileSync(path.join(dshHomeDir, 'settings.json'), '{"ro":true}\n');

    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      dshHome: dshHomeDir,
      mode: 'workspace-write',
    });
    await fiber;

    try {
      // lstat on in-workspace symlink returns 'symlink' via BOTH relative and raw host path
      const lRel = await ctx.fs.lstat('link.txt');
      const lHost = await ctx.fs.lstat(path.join(workspaceDir, 'link.txt'));
      expect(lRel?.type).toBe('symlink');
      expect(lHost?.type).toBe('symlink');

      // lstat on regular file via host path returns 'file' (intermediate mirror symlink is followed)
      const lFile = await ctx.fs.lstat(path.join(workspaceDir, 'real.txt'));
      expect(lFile?.type).toBe('file');
      expect(await ctx.fs.lstat('nonexistent.txt')).toBeUndefined();

      // writeBytes stores arbitrary binary verbatim
      const binTarget = await ctx.fs.resolve('raw.bin');
      const payload = new Uint8Array([0x00, 0xde, 0xad, 0xbe, 0xef]);
      const wb = await ctx.fs.writeBytes(binTarget, payload, { kind: 'createIfAbsent' });
      expect(wb.operation).toBe('create');
      expect(Array.from(await ctx.fs.readBytes(binTarget, undefined, 64))).toEqual(
        Array.from(payload)
      );

      // editText: FS_AMBIGUOUS_EDIT, replaceAll, FS_EDIT_NOT_FOUND
      const realTarget = await ctx.fs.resolve('real.txt');
      await expect(
        ctx.fs.editText(realTarget, { oldString: 'foo', newString: 'baz', replaceAll: false })
      ).rejects.toMatchObject({ code: 'FS_AMBIGUOUS_EDIT' });
      await expect(
        ctx.fs.editText(realTarget, { oldString: 'missing', newString: 'x', replaceAll: false })
      ).rejects.toMatchObject({ code: 'FS_EDIT_NOT_FOUND' });
      const repAll = await ctx.fs.editText(realTarget, {
        oldString: 'foo',
        newString: 'baz',
        replaceAll: true,
      });
      expect(repAll.after).toBe('baz bar baz\n');

      // moveFile from read-only ~/.dsh to writable ~/workspace MUST fail with FS_SANDBOX_DENIED
      // and MUST NOT leave a copied destination behind
      const roSrc = await ctx.fs.resolve('~/.dsh/settings.json');
      const dst = await ctx.fs.resolve('copied-from-dsh.json');
      await expect(ctx.fs.moveFile(roSrc, dst, {})).rejects.toMatchObject({
        code: 'FS_SANDBOX_DENIED',
      });
      expect(await ctx.fs.stat(dst)).toBeUndefined();
    } finally {
      await fiber.dispose();
    }
  });

  it('kills and awaits in-flight shell executions on Cordis fiber.dispose() and delegates to ctx.sandboxPolicy when present', async () => {
    const workspaceDir = makeTempDir('dsh-nc-dispose-inflight-');
    fs.writeFileSync(path.join(workspaceDir, 'f.txt'), 'ok\n');

    const ctx = new Context();

    // Provide a lightweight sandboxPolicy service in Cordis to verify dynamic delegation
    let dynamicMode: 'read-only' | 'workspace-write' = 'read-only';
    const policyDisposer = ctx.provide('sandboxPolicy', {
      get defaultMode() {
        return dynamicMode;
      },
      workspaceRoot: workspaceDir,
      resolve: () => ({
        mode: dynamicMode,
        workspaceRoot: workspaceDir,
      }),
    } as never);

    const fiber = ctx.plugin(dshNanocell, {
      mountDshHome: false,
    });
    await fiber;

    try {
      expect(ctx.fs.sandboxMode).toBe('read-only');
      expect(ctx.shell.sandboxMode).toBe('read-only');

      const t = await ctx.fs.resolve('f.txt');
      await expect(ctx.fs.writeText(t, 'no\n')).rejects.toMatchObject({
        code: 'FS_SANDBOX_DENIED',
      });

      // Switch policy dynamically to workspace-write
      dynamicMode = 'workspace-write';
      await ctx.fs.writeText(t, 'yes\n');
      expect(await ctx.fs.readText(t)).toBe('yes\n');

      // Warm up Wasmtime then start a long-running command and dispose plugin mid-flight
      await (await ctx.shell.execute(ctx.shell.resolve({ command: 'echo warm' }))).result();
      const longProc = await ctx.shell.execute(
        ctx.shell.resolve({
          command: 'i=0; while [ $i -lt 2000000 ]; do i=$((i + 1)); done',
          onExpiry: 'none',
        })
      );

      await fiber.dispose();
      await longProc.done;
      expect(longProc.status).toBe('killed');
      expect(ctx.get('nanocell')).toBeUndefined();
    } finally {
      await policyDisposer();
    }
  });

  it('allows browse-only host discovery while enforcing Option C auto-prompt approval, parent-dir promotion, write upgrade, and revoke', async () => {
    const base = makeTempDir('dsh-nc-browse-approve-');
    const workspaceDir = path.join(base, 'workspace');
    const hostDocsDir = path.join(base, 'host-docs');
    const hardDenyDir = path.join(base, 'vault');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(hostDocsDir, { recursive: true });
    fs.mkdirSync(hardDenyDir, { recursive: true });

    const docA = path.join(hostDocsDir, 'alpha.txt');
    const docB = path.join(hostDocsDir, 'beta.txt');
    const vaultKey = path.join(hardDenyDir, 'master.key');
    fs.writeFileSync(path.join(workspaceDir, 'local.txt'), 'ws-free\n');
    fs.writeFileSync(docA, 'alpha-secret\n');
    fs.writeFileSync(docB, 'beta-secret\n');
    fs.writeFileSync(vaultKey, 'never-expose\n');

    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      mountDshHome: false,
      mode: 'workspace-write',
      browseHostRoot: true,
      autoPromptOnAccess: true,
      hardDenyHostPaths: [hardDenyDir],
    });
    await fiber;

    try {
      const posixDocs = toPosixHostPath(fs.realpathSync(hostDocsDir));

      // 1. Workspace & /tmp remain 100% exempt from approval
      const wsTarget = await ctx.fs.resolve('local.txt');
      expect(await ctx.fs.readText(wsTarget)).toBe('ws-free\n');
      await ctx.fs.writeText(wsTarget, 'ws-updated\n');
      expect(fs.readFileSync(path.join(workspaceDir, 'local.txt'), 'utf8')).toBe('ws-updated\n');

      // 2. Browsing external host directories works WITHOUT approval in BOTH ctx.fs and ctx.shell
      const docsDirTarget = await ctx.fs.resolve(hostDocsDir);
      const listed = await ctx.fs.listDir(docsDirTarget);
      expect(listed.map((e) => e.name)).toEqual(['alpha.txt', 'beta.txt']);

      const docATarget = await ctx.fs.resolve(docA);
      const docAStat = await ctx.fs.stat(docATarget);
      expect(docAStat?.type).toBe('file');
      expect(docAStat?.size).toBe(13);

      const lsShell = await (
        await ctx.shell.execute(ctx.shell.resolve({ command: `ls "/host${posixDocs}"` }))
      ).result();
      expect(lsShell.exitCode).toBe(0);
      expect(lsShell.stdout.text).toContain('alpha.txt');
      expect(lsShell.stdout.text).toContain('beta.txt');

      // 3. Shell content read before approval is blocked with sandbox.denied=true AND actionable hint
      const catBefore = await (
        await ctx.shell.execute(ctx.shell.resolve({ command: `cat "/host${posixDocs}/alpha.txt"` }))
      ).result();
      expect(catBefore.exitCode).not.toBe(0);
      expect(catBefore.sandbox?.denied).toBe(true);
      expect(catBefore.stderr.text).toContain('nanocell_request_host_access');
      expect(catBefore.stderr.text).toContain('host read access required');

      // 4. Option C auto-prompt: ctx.fs.readText pauses for approval, auto-promoted to hostDocsDir
      const readPromise = ctx.fs.readText(docATarget);
      await new Promise((r) => setTimeout(r, 15));

      // Non-owner RPC caller must be rejected
      const forbidden = await ctx.nanocell.handleAccessRpc(
        NANOCELL_ACCESS_LIST,
        {},
        { principal: { kind: 'guest' } }
      );
      expect(forbidden.ok).toBe(false);

      const listRes = await ctx.nanocell.handleAccessRpc(
        NANOCELL_ACCESS_LIST,
        {},
        { principal: { kind: 'owner' } }
      );
      expect(listRes.ok).toBe(true);
      if (!listRes.ok) throw new Error('expected ok');
      const snap = listRes.value as { pending: Array<{ id: string; grantDir: string; access: string }> };
      expect(snap.pending).toHaveLength(1);
      expect(snap.pending[0]!.grantDir).toBe(fs.realpathSync(hostDocsDir));
      expect(snap.pending[0]!.access).toBe('read');

      // Approve read via RPC -> readPromise immediately resolves!
      const decideRead = await ctx.nanocell.handleAccessRpc(
        NANOCELL_ACCESS_DECIDE,
        { requestId: snap.pending[0]!.id, decision: 'allow-read' },
        { principal: { kind: 'owner' } }
      );
      expect(decideRead.ok).toBe(true);
      expect(await readPromise).toBe('alpha-secret\n');

      // Sibling file in the SAME auto-promoted parent directory is immediately readable (no second prompt!)
      const docBTarget = await ctx.fs.resolve(docB);
      expect(await ctx.fs.readText(docBTarget)).toBe('beta-secret\n');

      // Shell cat also succeeds immediately under the session read grant
      const catAfter = await (
        await ctx.shell.execute(ctx.shell.resolve({ command: `cat "/host${posixDocs}/beta.txt"` }))
      ).result();
      expect(catAfter.exitCode).toBe(0);
      expect(catAfter.stdout.text).toBe('beta-secret\n');

      // 5. Write triggers upgrade prompt -> allow-write dynamically mounts CoW and commits to host
      const writePromise = ctx.fs.writeText(docATarget, 'alpha-edited\n');
      await new Promise((r) => setTimeout(r, 15));

      const pendingWrite = ctx.nanocell.accessGrants.snapshot().pending;
      expect(pendingWrite).toHaveLength(1);
      expect(pendingWrite[0]!.access).toBe('write');

      await ctx.nanocell.handleAccessRpc(
        NANOCELL_ACCESS_DECIDE,
        { requestId: pendingWrite[0]!.id, decision: 'allow-write' },
        { principal: { kind: 'owner' } }
      );
      await writePromise;
      expect(fs.readFileSync(docA, 'utf8')).toBe('alpha-edited\n');

      // 6. Hard-denied path stays blocked even if attempted directly
      const vaultTarget = await ctx.fs.resolve(vaultKey);
      await expect(ctx.fs.readText(vaultTarget)).rejects.toMatchObject({
        code: 'FS_PERMISSION_DENIED',
      });
      await expect(ctx.fs.writeText(vaultTarget, 'pwn')).rejects.toMatchObject({
        code: 'FS_SANDBOX_DENIED',
      });

      // 7. Revoke via RPC immediately unmounts CoW and restores browse-only `'list'`
      const revokeRes = await ctx.nanocell.handleAccessRpc(
        NANOCELL_ACCESS_REVOKE,
        { sessionId: '__default__', grantDir: hostDocsDir },
        { principal: { kind: 'owner' } }
      );
      expect(revokeRes.ok).toBe(true);

      const catRevoked = await (
        await ctx.shell.execute(ctx.shell.resolve({ command: `cat "/host${posixDocs}/alpha.txt"` }))
      ).result();
      expect(catRevoked.exitCode).not.toBe(0);
      expect(catRevoked.sandbox?.denied).toBe(true);
    } finally {
      await fiber.dispose();
    }
  });

  it('supports explicit nanocell_request_host_access tool and autoPromptOnAccess=false guidance', async () => {
    const base = makeTempDir('dsh-nc-tool-access-');
    const workspaceDir = path.join(base, 'workspace');
    const extDir = path.join(base, 'external');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(extDir, { recursive: true });
    const extFile = path.join(extDir, 'data.txt');
    fs.writeFileSync(extFile, 'v1\n');

    const ctx = new Context();
    // Register a mock DSH `tools` service to capture tool registration & disposal
    const registeredTools = new Map<
      string,
      { execute: (args: Record<string, unknown>, toolCtx?: { sessionId?: string }) => Promise<unknown> }
    >();
    const toolsDisposer = ctx.provide('tools' as never, {
      register(def: {
        name: string;
        execute: (args: Record<string, unknown>, toolCtx?: { sessionId?: string }) => Promise<unknown>;
      }) {
        registeredTools.set(def.name, def);
        return () => {
          registeredTools.delete(def.name);
        };
      },
    } as never);

    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      mountDshHome: false,
      mode: 'workspace-write',
      browseHostRoot: true,
      autoPromptOnAccess: false,
      provideAccessTool: true,
    });
    await fiber;

    try {
      expect(registeredTools.has('nanocell_request_host_access')).toBe(true);

      // With autoPromptOnAccess: false, direct ctx.fs.readText fails immediately with tool hint
      const target = await ctx.fs.resolve(extFile);
      await expect(ctx.fs.readText(target)).rejects.toMatchObject({
        code: 'FS_SANDBOX_DENIED',
      });

      // Model explicitly invokes nanocell_request_host_access for write access
      const tool = registeredTools.get('nanocell_request_host_access')!;
      const toolCall = tool.execute({
        path: extFile,
        access: 'write',
        reason: 'Update external data file',
      });
      await new Promise((r) => setTimeout(r, 15));

      const pending = ctx.nanocell.accessGrants.snapshot().pending;
      expect(pending).toHaveLength(1);
      expect(pending[0]!.source).toBe('tool');

      ctx.nanocell.accessGrants.decide(pending[0]!.id, 'allow-write');
      const rawToolResult = (await toolCall) as { content: string };
      const toolResult = JSON.parse(rawToolResult.content) as {
        granted: boolean;
        grantedAccess: string;
        grantDir: string;
        guestPath: string;
      };
      expect(toolResult.granted).toBe(true);
      expect(toolResult.grantedAccess).toBe('write');
      expect(toolResult.grantDir).toBe(fs.realpathSync(extDir));

      // Shell write to the newly granted directory succeeds and commits to host
      const posixExt = toPosixHostPath(fs.realpathSync(extDir));
      const shWrite = await (
        await ctx.shell.execute(
          ctx.shell.resolve({ command: `echo "v2-from-shell" > "/host${posixExt}/data.txt"` })
        )
      ).result();
      expect(shWrite.exitCode).toBe(0);
      expect(fs.readFileSync(extFile, 'utf8').trim()).toBe('v2-from-shell');
    } finally {
      await fiber.dispose();
      // Cordis disposal MUST unregister the tool cleanly
      expect(registeredTools.has('nanocell_request_host_access')).toBe(false);
      await toolsDisposer();
    }
  });

  it('wires DSH Web right-sidebar Access Panel client plugin end-to-end with auto-open, decide, and revoke', async () => {
    const base = makeTempDir('dsh-nc-client-panel-');
    const workspaceDir = path.join(base, 'workspace');
    const hostDir = path.join(base, 'shared-host');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(hostDir, { recursive: true });
    const hostFile = path.join(hostDir, 'doc.md');
    fs.writeFileSync(hostFile, '# Hello\n');

    // 1. Boot server-side plugin with mock Cordis `connection` RPC bridge
    const rpcHandlers = new Map<
      string,
      (
        method: string,
        payload: unknown,
        signal?: AbortSignal,
        peer?: { principal?: { kind?: string } }
      ) => Promise<unknown>
    >();
    const serverCtx = new Context();
    const serverWebDisposer = serverCtx.provide('webServer' as never, {
      register: () => () => {},
    } as never);
    const serverConnDisposer = serverCtx.provide('connection' as never, {
      rpc: {
        handle(
          channel: string,
          handler: (
            method: string,
            payload: unknown,
            signal?: AbortSignal,
            peer?: { principal?: { kind?: string } }
          ) => Promise<unknown>
        ) {
          rpcHandlers.set(channel, handler);
          return () => {
            rpcHandlers.delete(channel);
          };
        },
      },
    } as never);

    const serverFiber = serverCtx.plugin(dshNanocell, {
      cwd: workspaceDir,
      mountDshHome: false,
      browseHostRoot: true,
    });
    await serverFiber;
    expect(rpcHandlers.has(NANOCELL_ACCESS_CHANNEL)).toBe(true);

    // 2. Boot client-side panel plugin wired to server's RPC handler + DSH right-sidebar slots & locale
    const clientCtx = new Context();
    const openedTabs: Array<{ sessionId: string; kind: string }> = [];
    const registeredRightTabs: Array<{
      id: string;
      kind: string;
      keepMounted?: boolean;
      title: () => string;
    }> = [];
    const registeredSlots = new Map<
      string,
      { meta: { name: string; key?: string; inject: (sid?: string) => unknown }; component: unknown; disposed: boolean }
    >();
    let activeLang: 'en' | 'zh' = 'zh';
    const registeredLocales = new Map<string, Record<string, Record<string, string>>>();
    let localeDisposed = false;
    let tabDisposed = false;
    let expanded = false;
    let toggledExpandedCount = 0;

    const clientDisposers = [
      clientCtx.provide('connection' as never, {
        state: {
          getSnapshot: () => 'connected',
          subscribe: () => () => {},
        },
        rpc: {
          call: async (channel: string, method: string, payload?: unknown) => {
            // Enforce DSH `@deepseek-ai/dsh-client-connection` target validation rules
            expect(channel).toMatch(/^\/[A-Za-z0-9._~-]+$/);
            expect(method).toMatch(/^[A-Za-z0-9_$.-]+$/);
            const handler = rpcHandlers.get(channel);
            if (!handler) throw new Error(`No handler for ${channel}`);
            const result = (await handler(
              method,
              payload,
              new AbortController().signal,
              { principal: { kind: 'owner' } }
            )) as { ok: boolean; value?: unknown; error?: { code: string; message: string; details: unknown } };
            if (!result.ok) {
              expect(result.error?.details).toBeDefined();
            }
            return result;
          },
        },
      } as never),
      clientCtx.provide('locale' as never, {
        register: (ns: string, dicts: Record<string, Record<string, string>>) => {
          registeredLocales.set(ns, dicts);
          return () => {
            localeDisposed = true;
            registeredLocales.delete(ns);
          };
        },
        bind: (ns: string) => (key: string, params?: Record<string, string | number>) => {
          let text = registeredLocales.get(ns)?.[activeLang]?.[key] ?? key;
          if (params) {
            for (const [k, v] of Object.entries(params)) {
              text = text.replaceAll(`{${k}}`, String(v));
            }
          }
          return text;
        },
      } as never),
      clientCtx.provide('sidebarRight' as never, {
        mounted: {
          getSnapshot: () => 'sess-ui',
          subscribe: () => () => {},
        },
        isExpanded: () => expanded,
        toggleExpanded: () => {
          expanded = !expanded;
          toggledExpandedCount += 1;
        },
        active: () => (expanded ? { kind: accessClient.NANOCELL_PANEL_KIND } : undefined),
        openTabIn: (sessionId: string, kind: string) => {
          expanded = true;
          openedTabs.push({ sessionId, kind });
        },
      } as never),
      clientCtx.provide('sidebarRightTabs' as never, {
        register: (tab: {
          id: string;
          kind: string;
          keepMounted?: boolean;
          title: () => string;
        }) => {
          registeredRightTabs.push(tab);
          return () => {
            tabDisposed = true;
          };
        },
      } as never),
      clientCtx.provide('slots' as never, {
        inject: (_name: string, cb: () => () => void) => cb(),
        register: (
          meta: { name: string; key?: string; inject: (sid?: string) => unknown },
          component: unknown
        ) => {
          const rec = { meta, component, disposed: false };
          registeredSlots.set(meta.name, rec);
          return () => {
            rec.disposed = true;
          };
        },
      } as never),
    ];

    const clientFiber = clientCtx.plugin(accessClient);
    await clientFiber;

    try {
      expect(registeredRightTabs).toHaveLength(1);
      expect(registeredRightTabs[0]!.kind).toBe(accessClient.NANOCELL_PANEL_KIND);
      expect(registeredRightTabs[0]!.keepMounted).toBe(true);
      // Dynamic locale switching via DSH ctx.locale
      expect(registeredRightTabs[0]!.title()).toBe('宿主机权限');
      activeLang = 'en';
      expect(registeredRightTabs[0]!.title()).toBe('Host Access');

      // All 4 DSH UI slots registered: tab body, live tab title chip, inline tool card, and composer dock
      expect(registeredSlots.has('sidebar.right.pane.tab')).toBe(true);
      expect(registeredSlots.has('sidebar.right.pane.tab.title')).toBe(true);
      expect(registeredSlots.has('tool.call.toolview')).toBe(true);
      expect(registeredSlots.get('tool.call.toolview')!.meta.key).toBe('nanocell_request_host_access');
      expect(registeredSlots.has('conversation.input.dock')).toBe(true);
      expect(accessClient.MAX_VISIBLE_QUEUE_ITEMS).toBe(5);
      expect(accessClient.AccessIcon({ size: 14 }).props.width).toBe(14);
      expect(accessClient.NANOCELL_DSH_CSS).toContain('--dsw-alias-label-primary');
      expect(accessClient.NANOCELL_DSH_CSS).toContain('--dsh-composer-card-max-width');
      expect(accessClient.NANOCELL_DSH_CSS).toContain('--dsh-composer-dock-inset');
      expect(accessClient.NANOCELL_DSH_CSS).toContain('nanocell-copyable-path');
      expect(accessClient.NANOCELL_DSH_CSS).toContain('nanocell-copy-ok');
      expect(accessClient.NANOCELL_DSH_CSS).toContain('nanocell-copy-pop');

      const paneSlot = registeredSlots.get('sidebar.right.pane.tab')!;
      const titleSlot = registeredSlots.get('sidebar.right.pane.tab.title')!;
      const toolSlot = registeredSlots.get('tool.call.toolview')!;
      const dockSlot = registeredSlots.get('conversation.input.dock')!;

      const panelProps = {
        sessionId: 'sess-ui',
        ...(paneSlot.meta.inject('sess-ui') as Omit<accessClient.AccessPanelProps, 'sessionId'>),
      };
      const titleProps = {
        sessionId: 'sess-ui',
        ...(titleSlot.meta.inject('sess-ui') as Omit<accessClient.AccessTabTitleProps, 'sessionId'>),
      };
      const toolProps = toolSlot.meta.inject('sess-ui') as Omit<
        accessClient.AccessToolCardProps,
        'phase' | 'block' | 'sessionId'
      >;
      const dockProps = {
        sessionId: 'sess-ui',
        ...(dockSlot.meta.inject('sess-ui') as Omit<accessClient.AccessDockProps, 'sessionId'>),
      };

      expect(titleProps.store).toBe(panelProps.store);
      expect(toolProps.store).toBe(panelProps.store);
      expect(typeof toolProps.onDecide).toBe('function');
      expect(typeof dockProps.onDecide).toBe('function');
      expect(dockProps.isSidebarOpen()).toBe(false);

      // Initial refresh populates default mounted scopes (workspace, /tmp, /host browse-only)
      await panelProps.onRefresh();
      const st0 = panelProps.store.getSnapshot();
      expect(st0.mounts.some((m) => m.kind === 'workspace' && m.access === 'rw')).toBe(true);
      expect(st0.mounts.some((m) => m.kind === 'host-root' && m.access === 'list')).toBe(true);

      // Shell Permission denied on /host/... auto-enqueues into the Permission Denied Queue
      const uiSessionPolicy: SandboxExecutionPolicy = {
        mode: 'workspace-write',
        workspaceRoot: workspaceDir,
        sessionId: 'sess-ui' as SessionId,
      };
      const posixHostDir = toPosixHostPath(fs.realpathSync(hostDir));
      const deniedShell = await (
        await serverCtx.shell.execute(
          serverCtx.shell.resolve({
            command: `cat "/host${posixHostDir}/doc.md"`,
            sandboxPolicy: uiSessionPolicy,
          })
        )
      ).result();
      expect(deniedShell.exitCode).not.toBe(0);
      expect(deniedShell.sandbox?.denied).toBe(true);

      // Refresh store -> detects shell-enqueued pending request and auto-opens right-sidebar panel!
      await panelProps.onRefresh();
      expect(openedTabs).toEqual([{ sessionId: 'sess-ui', kind: accessClient.NANOCELL_PANEL_KIND }]);
      expect(dockProps.isSidebarOpen()).toBe(true);
      const st1 = panelProps.store.getSnapshot();
      expect(st1.snapshot.pending).toHaveLength(1);
      expect(st1.snapshot.pending[0]!.source).toBe('shell');
      expect(st1.pendingPulse).toBeGreaterThan(0);
      expect(accessClient.filterSnapshotForSession(st1.snapshot, 'other-session').pending).toHaveLength(0);

      // Clicking dock toggles right sidebar when already open
      dockProps.toggleSidebar();
      expect(toggledExpandedCount).toBe(1);
      expect(dockProps.isSidebarOpen()).toBe(false);

      // Approve from inline dock -> grants read access & updates grants + history
      const pendingId = st1.snapshot.pending[0]!.id;
      expect(await dockProps.onDecide(pendingId, 'allow-read')).toBe(true);

      const st2 = panelProps.store.getSnapshot();
      expect(st2.snapshot.pending).toHaveLength(0);
      expect(st2.snapshot.grants).toHaveLength(1);
      expect(st2.snapshot.grants[0]!.access).toBe('read');
      expect(st2.snapshot.history).toHaveLength(1);
      const grantedDir = st2.snapshot.grants[0]!.grantDir;
      expect(grantedDir).toBe(fs.realpathSync(hostDir));

      // Smooth RO -> RW switch via onSetGrant (sliding pill) enables host writes
      expect(await panelProps.onSetGrant('sess-ui', grantedDir, 'write')).toBe(true);
      expect(panelProps.store.getSnapshot().snapshot.grants[0]!.access).toBe('write');
      const writeAfterUpgrade = await (
        await serverCtx.shell.execute(
          serverCtx.shell.resolve({
            command: `echo "# Updated" > "/host${posixHostDir}/doc.md"`,
            sandboxPolicy: uiSessionPolicy,
          })
        )
      ).result();
      expect(writeAfterUpgrade.exitCode).toBe(0);
      expect(fs.readFileSync(hostFile, 'utf8').trim()).toBe('# Updated');

      // Smooth RW -> RO downgrade via onSetGrant unmounts CoW write layer while preserving read access
      expect(await panelProps.onSetGrant('sess-ui', grantedDir, 'read')).toBe(true);
      expect(panelProps.store.getSnapshot().snapshot.grants[0]!.access).toBe('read');
      const readAfterDowngrade = await (
        await serverCtx.shell.execute(
          serverCtx.shell.resolve({
            command: `cat "/host${posixHostDir}/doc.md"`,
            sandboxPolicy: uiSessionPolicy,
          })
        )
      ).result();
      expect(readAfterDowngrade.exitCode).toBe(0);
      expect(readAfterDowngrade.stdout.text).toContain('# Updated');
      const writeAfterDowngrade = await (
        await serverCtx.shell.execute(
          serverCtx.shell.resolve({
            command: `echo "nope" > "/host${posixHostDir}/doc.md"`,
            sandboxPolicy: uiSessionPolicy,
          })
        )
      ).result();
      expect(writeAfterDowngrade.exitCode).not.toBe(0);
      expect(writeAfterDowngrade.sandbox?.denied).toBe(true);

      // Direct RPC NANOCELL_ACCESS_SET_GRANT also rejects non-owner callers
      const forbiddenSet = await serverCtx.nanocell.handleAccessRpc(
        NANOCELL_ACCESS_SET_GRANT,
        { sessionId: 'sess-ui', grantDir: grantedDir, access: 'write' },
        { principal: { kind: 'guest' } }
      );
      expect(forbiddenSet.ok).toBe(false);

      // Revoke from panel store -> clears grant on server
      expect(await panelProps.onRevoke('sess-ui', grantedDir)).toBe(true);
      expect(panelProps.store.getSnapshot().snapshot.grants).toHaveLength(0);
    } finally {
      await clientFiber.dispose();
      expect(tabDisposed).toBe(true);
      expect(localeDisposed).toBe(true);
      for (const rec of registeredSlots.values()) {
        expect(rec.disposed).toBe(true);
      }
      for (const d of clientDisposers) await d();

      await serverFiber.dispose();
      expect(rpcHandlers.has(NANOCELL_ACCESS_CHANNEL)).toBe(false);
      await serverConnDisposer();
      await serverWebDisposer();
    }
  });

  it('supports creating multiple DSH sessions under the same CWD without failing workspace attach', async () => {
    const workspaceDir = makeTempDir('dsh-nc-same-cwd-');
    fs.writeFileSync(path.join(workspaceDir, 'README.md'), 'hello\n');
    const canonicalWs = fs.realpathSync(workspaceDir);

    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      mountDshHome: false,
      mode: 'workspace-write',
      isolation: 'session',
      workspaceSync: 'auto-commit',
    });
    await fiber;

    try {
      // Simulate DSH session.create + workspace.attachSession for Session 1 and Session 2 on the SAME CWD
      const resolved1 = await ctx.fs.resolve(workspaceDir, { cwd: workspaceDir });
      const headerCwd1 = ctx.fs.processPath(resolved1);
      expect(fs.realpathSync(headerCwd1)).toBe(canonicalWs);

      const s1Run = await (
        await ctx.shell.execute(
          ctx.shell.resolve({
            command: 'echo "from-s1" > s1.txt && cat README.md',
            workdir: headerCwd1,
            sandboxPolicy: {
              mode: 'workspace-write',
              workspaceRoot: workspaceDir,
              sessionId: 'sess-1' as SessionId,
            },
          })
        )
      ).result();
      expect(s1Run.exitCode).toBe(0);
      expect(s1Run.stdout.text).toBe('hello\n');

      // Second session in the EXACT same workspace directory must resolve to the same canonical host CWD
      const resolved2 = await ctx.fs.resolve(workspaceDir, { cwd: workspaceDir });
      const headerCwd2 = ctx.fs.processPath(resolved2);
      expect(headerCwd2).toBe(canonicalWs);
      expect(fs.realpathSync(headerCwd2)).toBe(canonicalWs);

      const s2Run = await (
        await ctx.shell.execute(
          ctx.shell.resolve({
            command: 'cat s1.txt && echo "from-s2" > s2.txt',
            workdir: headerCwd2,
            sandboxPolicy: {
              mode: 'workspace-write',
              workspaceRoot: workspaceDir,
              sessionId: 'sess-2' as SessionId,
            },
          })
        )
      ).result();
      expect(s2Run.exitCode).toBe(0);
      expect(s2Run.stdout.text).toBe('from-s1\n');
      expect(fs.readFileSync(path.join(workspaceDir, 's2.txt'), 'utf8')).toBe('from-s2\n');
    } finally {
      await fiber.dispose();
    }
  });

  it('builds a unified compact folder tree with Radix single-chain compression and middle ellipsis', () => {
    const { roots, virtualMounts } = accessClient.buildCompactFolderTree(
      [
        {
          sessionId: 's1',
          grantDir: '/Users/alice/projects/xx/yy',
          access: 'read',
          grantedAt: 1,
        },
        {
          sessionId: 's1',
          grantDir: '/Users/alice/projects/xx/zz/a/b/c/d/e/target',
          access: 'write',
          grantedAt: 2,
        },
      ],
      [
        {
          kind: 'workspace',
          hostDir: '/Users/alice/projects/xx',
          guestPath: '/home/agent/workspace',
          access: 'rw',
          editable: false,
        },
        {
          kind: 'tmp',
          guestPath: '/tmp',
          access: 'rw',
          editable: false,
        },
        {
          kind: 'host-root',
          guestPath: '/host',
          access: 'list',
          editable: false,
        },
      ]
    );

    // Virtual scopes stay cleanly separated from host folder tree
    expect(virtualMounts.map((m) => m.guestPath)).toEqual(['/tmp', '/host']);

    // Host root compresses ~/projects/xx into ONE root carrying the workspace mount,
    // with 2 children: `yy` (grant RO) and deeply nested `zz/a/b/c/d/e/target` collapsed into 1 chain!
    expect(roots).toHaveLength(1);
    const root = roots[0]!;
    expect(root.segments).toEqual(['~', 'projects', 'xx']);
    expect(root.mount?.kind).toBe('workspace');
    expect(root.activeCount).toBe(3);
    expect(root.children).toHaveLength(2);

    const yy = root.children[0]!;
    const zzDeep = root.children[1]!;
    expect(yy.segments).toEqual(['yy']);
    expect(yy.grant?.access).toBe('read');
    expect(zzDeep.segments).toEqual(['zz', 'a', 'b', 'c', 'd', 'e', 'target']);
    expect(zzDeep.grant?.access).toBe('write');
    expect(zzDeep.children).toHaveLength(0);

    // Long chain folds intermediate folders into expandable `…` pill
    const folded = accessClient.formatCompactSegments(zzDeep.segments);
    expect(folded.collapsed).toBe(true);
    expect(folded.head).toEqual(['zz']);
    expect(folded.hidden).toEqual(['a', 'b', 'c', 'd', 'e']);
    expect(folded.tail).toEqual(['target']);

    const expanded = accessClient.formatCompactSegments(zzDeep.segments, { expanded: true });
    expect(expanded.collapsed).toBe(false);
    expect(expanded.head).toEqual(['zz', 'a', 'b', 'c', 'd', 'e', 'target']);

    // Long single folder name uses middle-ellipsis preserving prefix and suffix
    const shortName = accessClient.compactSegmentName('enterprise-monorepo-billing-service', 18);
    expect(shortName.length).toBeLessThanOrEqual(18);
    expect(shortName.startsWith('enterprise')).toBe(true);
    expect(shortName.endsWith('service')).toBe(true);
    expect(shortName).toContain('…');

    // Intermediate folder WITH its own permission stays unmerged while compressing its deep child chain
    const nestedPerm = accessClient.buildCompactFolderTree(
      [
        { sessionId: 's1', grantDir: 'C:\\Users\\alice\\repo\\zz', access: 'read', grantedAt: 1 },
        {
          sessionId: 's1',
          grantDir: 'C:\\Users\\alice\\repo\\zz\\deep\\nested\\pkg',
          access: 'write',
          grantedAt: 2,
        },
      ],
      []
    );
    expect(nestedPerm.roots).toHaveLength(1);
    expect(nestedPerm.roots[0]!.segments).toEqual(['~', 'repo', 'zz']);
    expect(nestedPerm.roots[0]!.grant?.access).toBe('read');
    expect(nestedPerm.roots[0]!.children).toHaveLength(1);
    expect(nestedPerm.roots[0]!.children[0]!.segments).toEqual(['deep', 'nested', 'pkg']);
    expect(nestedPerm.roots[0]!.children[0]!.grant?.access).toBe('write');

    // A mount's displayPath flattens its UI alias (like ~/workspace) while hostDir stays
    // the authoritative host source for access control.
    const skillsHostDir =
      '/Users/alice/.local/share/fnm/node-versions/v24.24.0/installation/lib/node_modules/@deepseek-ai/dsh/node_modules/@deepseek-ai/dsh-agent-preset/skills';
    const aliased = accessClient.buildCompactFolderTree([], [
      {
        kind: 'workspace',
        hostDir: '/Users/alice/projects/repo',
        guestPath: '/home/agent/workspace',
        access: 'rw',
        editable: false,
      },
      {
        kind: 'dsh-home',
        hostDir: '/Users/alice/.dsh',
        guestPath: '/home/agent/.dsh',
        access: 'ro',
        editable: false,
      },
      {
        kind: 'extra-host',
        hostDir: skillsHostDir,
        guestPath: '/home/agent/.dsh/preset-skills',
        displayPath: '~/.dsh/preset-skills',
        access: 'ro',
        editable: false,
      },
    ]);
    expect(aliased.roots).toHaveLength(1);
    const aliasedHome = aliased.roots[0]!;
    expect(aliasedHome.segments).toEqual(['~']);
    expect(aliasedHome.children.some((child) => child.segments[0] === '.local')).toBe(false);
    const aliasedDsh = aliasedHome.children.find((child) => child.segments[0] === '.dsh')!;
    const aliasedSkills = aliasedDsh.children.find((child) => child.segments[0] === 'preset-skills')!;
    expect(aliasedSkills.fullPath).toBe('~/.dsh/preset-skills');
    expect(aliasedSkills.segments).toEqual(['preset-skills']);
    expect(aliasedSkills.mount?.hostDir).toBe(skillsHostDir);
  });

  it('emits a self-contained DSH __ModuleLoader__ web bundle at exports["./client"].default', () => {
    const pkgDir = path.resolve(import.meta.dirname, '..');
    const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8')) as {
      name: string;
      exports: Record<string, { default?: string }>;
    };
    const clientRel = pkgJson.exports['./client']?.default;
    expect(clientRel).toBe('./dist/client.js');

    const bundlePath = path.resolve(pkgDir, clientRel!);
    expect(fs.existsSync(bundlePath)).toBe(true);
    expect(fs.existsSync(`${bundlePath}.map`)).toBe(true);

    const code = fs.readFileSync(bundlePath, 'utf8');
    const factories = new Map<string, (req: (spec: string) => unknown) => Record<string, unknown>>();
    vm.runInNewContext(code, {
      window: {
        __ModuleLoader__: {
          load(handoff: { id: string; factory: (req: (spec: string) => unknown) => Record<string, unknown> }) {
            factories.set(handoff.id, handoff.factory);
          },
        },
      },
    });

    const factory = factories.get(pkgJson.name);
    expect(typeof factory).toBe('function');

    const requiredSpecs: string[] = [];
    const surface = factory!((spec) => {
      requiredSpecs.push(spec);
      if (spec === 'react') return React;
      throw new Error(`Unexpected external require: ${spec}`);
    });

    expect(Array.from(new Set(requiredSpecs))).toEqual(['react']);
    expect(surface[Symbol.toStringTag]).toBe('Module');
    expect(typeof surface.apply).toBe('function');
    expect(surface.inject).toEqual(['slots', 'locale', 'sidebarRightTabs', 'sidebarRight', 'connection']);
  });

  it('registers Nanocell workspace guidance with ctx.systemPrompt and defaults shell CWD to workspace', async () => {
    const base = makeTempDir('dsh-nc-prompt-');
    const workspaceDir = path.join(base, 'ws');
    const extraDir = path.join(base, 'notes');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(extraDir, { recursive: true });

    const sections = new Map<string, { text: () => string; disposed: boolean }>();
    const contexts = new Map<
      string,
      { text: (ctx?: { session?: { id?: string; meta?: { cwd?: string } } }) => string; disposed: boolean }
    >();

    const ctx = new Context();
    const spDisposer = ctx.provide('systemPrompt' as never, {
      section(def: { name: string; text: () => string }) {
        const rec = { text: def.text, disposed: false };
        sections.set(def.name, rec);
        return () => {
          rec.disposed = true;
        };
      },
      context(def: {
        name: string;
        text: (c?: { session?: { id?: string; meta?: { cwd?: string } } }) => string;
      }) {
        const rec = { text: def.text, disposed: false };
        contexts.set(def.name, rec);
        return () => {
          rec.disposed = true;
        };
      },
    } as never);

    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      mountDshHome: false,
      browseHostRoot: true,
    });
    await fiber;

    try {
      expect(sections.has('nanocell:sandbox')).toBe(true);
      expect(contexts.has('nanocell:workspace')).toBe(true);

      const sectionText = sections.get('nanocell:sandbox')!.text();
      expect(sectionText).toContain('/home/agent/workspace');
      expect(sectionText).toContain('nanocell_request_host_access');
      expect(sectionText).toContain('/usr/bin');
      expect(sectionText).toContain('ls /usr/bin');

      // Dynamic context includes compact session state without duplicating static CLI guidance
      const beforeGrant = contexts.get('nanocell:workspace')!.text({
        session: { id: 'sess-p', meta: { cwd: workspaceDir } },
      });
      expect(beforeGrant).toContain(fs.realpathSync(workspaceDir));
      expect(beforeGrant).toContain('/home/agent/workspace');
      expect(beforeGrant).not.toContain('/usr/bin');
      expect(beforeGrant).not.toContain('DSH config');
      expect(beforeGrant).not.toContain('Extra host grants');

      // Virtual /usr/bin CLI catalog is accessible via BOTH ctx.fs and ctx.shell even with browseHostRoot=true
      const usrBinTarget = await ctx.fs.resolve('/usr/bin');
      const usrBinEntries = (await ctx.fs.listDir(usrBinTarget)).map((e) => e.name);
      expect(usrBinEntries).toContain('node');
      expect(usrBinEntries).toContain('jq');
      expect(usrBinEntries).toContain('unzip');
      expect(usrBinEntries).toContain('which');
      expect(usrBinEntries).toContain('bash');
      const jqStubTarget = await ctx.fs.resolve('/usr/bin/jq');
      expect(await ctx.fs.readText(jqStubTarget)).toContain('# runtime: core');
      // Writing to /usr/bin must be denied
      const forbiddenBinFile = await ctx.fs.resolve('/usr/bin/malicious');
      await expect(
        ctx.fs.writeText(forbiddenBinFile, 'bad', { kind: 'createIfAbsent' })
      ).rejects.toMatchObject({ code: 'FS_SANDBOX_DENIED' });

      const cliCheck = await (
        await ctx.shell.execute(
          ctx.shell.resolve({
            command: 'ls /usr/bin | grep -E "^(node|jq|unzip|du|df|tree|file|xxd|which|bash)$" | sort && which unzip && bash -c "echo SUB_OK"',
          })
        )
      ).result();
      expect(cliCheck.exitCode).toBe(0);
      expect(cliCheck.stdout.text).toContain('/usr/bin/unzip\n');
      expect(cliCheck.stdout.text).toContain('SUB_OK\n');

      ctx.nanocell.accessGrants.setGrant('sess-p', extraDir, 'write');
      const afterGrant = contexts.get('nanocell:workspace')!.text({
        session: { id: 'sess-p', meta: { cwd: workspaceDir } },
      });
      expect(afterGrant).toContain('Extra host grants');
      expect(afterGrant).toContain(`${fs.realpathSync(extraDir)} (rw)`);

      // Shell defaults to workspace even when workdir is omitted, blank, or non-existent
      for (const workdir of [undefined, '   ', '/nonexistent/dir/path']) {
        const run = await (
          await ctx.shell.execute(
            ctx.shell.resolve({
              command: 'pwd && printf "%s" "$PWD"',
              ...(workdir !== undefined ? { workdir } : {}),
            })
          )
        ).result();
        expect(run.exitCode).toBe(0);
        expect(run.stdout.text).toBe('/home/agent/workspace\n/home/agent/workspace');
      }
    } finally {
      await fiber.dispose();
      expect(sections.get('nanocell:sandbox')?.disposed).toBe(true);
      expect(contexts.get('nanocell:workspace')?.disposed).toBe(true);
      await spDisposer();
    }
  });

  it('reclaims injected client <style> tag when installNanocellStyles disposer runs', () => {
    let mountedEl: { attrs: Record<string, string>; textContent: string; removed: boolean; setAttribute(k: string, v: string): void; remove(): void } | null = null;
    const prevDocument = (globalThis as { document?: unknown }).document;
    (globalThis as { document?: unknown }).document = {
      head: {
        querySelector: () => (mountedEl && !mountedEl.removed ? mountedEl : null),
        appendChild: (el: typeof mountedEl) => {
          mountedEl = el;
        },
      },
      createElement: () => {
        const el = {
          attrs: {} as Record<string, string>,
          textContent: '',
          removed: false,
          setAttribute(k: string, v: string) {
            this.attrs[k] = v;
          },
          remove() {
            this.removed = true;
          },
        };
        return el;
      },
    };
    try {
      const dispose1 = accessClient.installNanocellStyles();
      const dispose2 = accessClient.installNanocellStyles();
      expect(mountedEl).not.toBeNull();
      expect(mountedEl!.attrs['data-plugin']).toBe('@nanocell/dsh-nanocell');
      expect(mountedEl!.removed).toBe(false);

      dispose1();
      expect(mountedEl!.removed).toBe(false);
      dispose2();
      expect(mountedEl!.removed).toBe(true);
    } finally {
      (globalThis as { document?: unknown }).document = prevDocument;
    }
  });

  it('adapts all 3 DSH composer sandbox modes (read-only, workspace-write, danger-full-access) live across fs, shell, .dsh, host, and panel RPC', async () => {
    const base = makeTempDir('dsh-nc-3modes-');
    const workspaceDir = path.join(base, 'workspace');
    const dshHomeDir = path.join(base, '.dsh');
    const outsideDir = path.join(base, 'outside-host');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(dshHomeDir, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(path.join(workspaceDir, 'app.txt'), 'init-ws\n');
    fs.writeFileSync(path.join(dshHomeDir, 'config.json'), '{"v":1}\n');
    fs.writeFileSync(path.join(dshHomeDir, '.credentials.yaml'), 'tok: abc\n');
    fs.writeFileSync(path.join(outsideDir, 'ext.txt'), 'init-ext\n');

    let activeMode: 'read-only' | 'workspace-write' | 'danger-full-access' = 'read-only';
    const sessionObj = { id: 'sess-modes' as SessionId, meta: { cwd: workspaceDir } };

    const ctx = new Context();
    const sessionsDisposer = ctx.provide('sessions' as never, {
      get: (sid: string) => (sid === 'sess-modes' ? sessionObj : undefined),
    } as never);
    const policyDisposer = ctx.provide('sandboxPolicy' as never, {
      get defaultMode() {
        return activeMode;
      },
      workspaceRoot: workspaceDir,
      resolve: () => ({
        mode: activeMode,
        workspaceRoot: workspaceDir,
        sessionId: 'sess-modes' as SessionId,
      }),
    } as never);

    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      dshHome: dshHomeDir,
      mountDshHome: true,
      browseHostRoot: true,
      autoPromptOnAccess: false,
      workspaceSync: 'auto-commit',
    });
    await fiber;

    try {
      const posixOutside = toPosixHostPath(fs.realpathSync(outsideDir));
      const modePolicy = (): SandboxExecutionPolicy => ({
        mode: activeMode,
        workspaceRoot: workspaceDir,
        sessionId: 'sess-modes' as SessionId,
      });

      // 1. 仅可查看 (`read-only`): workspace RO, .dsh RO, /host browse-only
      const listRO = await ctx.nanocell.handleAccessRpc(
        NANOCELL_ACCESS_LIST,
        { sessionId: 'sess-modes' },
        { principal: { kind: 'owner' } }
      );
      expect(listRO.ok).toBe(true);
      if (listRO.ok) {
        const val = listRO.value as { mode: string; mounts: Array<{ kind: string; access: string }> };
        expect(val.mode).toBe('read-only');
        expect(val.mounts.find((m) => m.kind === 'workspace')?.access).toBe('ro');
        expect(val.mounts.find((m) => m.kind === 'dsh-home')?.access).toBe('ro');
        expect(val.mounts.find((m) => m.kind === 'host-root')?.access).toBe('list');
      }
      const wsTarget = await ctx.fs.resolve('app.txt');
      expect(await ctx.fs.readText(wsTarget)).toBe('init-ws\n');
      await expect(
        ctx.fs.writeText(wsTarget, 'blocked', undefined, { sandboxPolicy: modePolicy() })
      ).rejects.toMatchObject({
        code: 'FS_SANDBOX_DENIED',
      });

      // 2. 工作区内修改 (`workspace-write`): workspace RW, .dsh RO, /host browse-only
      activeMode = 'workspace-write';
      const listWW = await ctx.nanocell.handleAccessRpc(
        NANOCELL_ACCESS_LIST,
        { sessionId: 'sess-modes' },
        { principal: { kind: 'owner' } }
      );
      expect(listWW.ok).toBe(true);
      if (listWW.ok) {
        const val = listWW.value as { mode: string; mounts: Array<{ kind: string; access: string }> };
        expect(val.mode).toBe('workspace-write');
        expect(val.mounts.find((m) => m.kind === 'workspace')?.access).toBe('rw');
        expect(val.mounts.find((m) => m.kind === 'dsh-home')?.access).toBe('ro');
        expect(val.mounts.find((m) => m.kind === 'host-root')?.access).toBe('list');
      }
      await ctx.fs.writeText(wsTarget, 'ws-edited\n', undefined, { sandboxPolicy: modePolicy() });
      expect(fs.readFileSync(path.join(workspaceDir, 'app.txt'), 'utf8')).toBe('ws-edited\n');
      const dshTarget = await ctx.fs.resolve('~/.dsh/config.json');
      await expect(
        ctx.fs.writeText(dshTarget, '{"v":2}', undefined, { sandboxPolicy: modePolicy() })
      ).rejects.toMatchObject({
        code: 'FS_SANDBOX_DENIED',
      });

      // 3. 完全权限 (`danger-full-access`): workspace RW, host RW, .dsh RW (no prompts!)
      activeMode = 'danger-full-access';
      const listFull = await ctx.nanocell.handleAccessRpc(
        NANOCELL_ACCESS_LIST,
        { sessionId: 'sess-modes' },
        { principal: { kind: 'owner' } }
      );
      expect(listFull.ok).toBe(true);
      if (listFull.ok) {
        const val = listFull.value as { mode: string; mounts: Array<{ kind: string; access: string }> };
        expect(val.mode).toBe('danger-full-access');
        expect(val.mounts.find((m) => m.kind === 'workspace')?.access).toBe('rw');
        expect(val.mounts.find((m) => m.kind === 'dsh-home')?.access).toBe('rw');
        expect(val.mounts.find((m) => m.kind === 'host-root')?.access).toBe('rw');
      }

      // Write to .dsh via ctx.fs AND read/write .dsh via ctx.shell -> commits to host disk
      await ctx.fs.writeText(dshTarget, '{"v":2}\n', undefined, { sandboxPolicy: modePolicy() });
      expect(fs.readFileSync(path.join(dshHomeDir, 'config.json'), 'utf8')).toBe('{"v":2}\n');

      const dshShellWrite = await (
        await ctx.shell.execute(
          ctx.shell.resolve({
            command: 'echo "full-dsh" > ~/.dsh/from-shell.txt && cat ~/.dsh/.credentials.yaml',
            sandboxPolicy: modePolicy(),
          })
        )
      ).result();
      expect(dshShellWrite.exitCode).toBe(0);
      expect(dshShellWrite.stdout.text).toContain('tok: abc');
      expect(fs.readFileSync(path.join(dshHomeDir, 'from-shell.txt'), 'utf8').trim()).toBe('full-dsh');

      // Read AND write arbitrary host path outside workspace via ctx.fs AND ctx.shell -> commits to host disk!
      const extTarget = await ctx.fs.resolve(path.join(outsideDir, 'ext.txt'));
      expect(await ctx.fs.readText(extTarget)).toBe('init-ext\n');
      await ctx.fs.writeText(extTarget, 'ext-fs-rw\n', undefined, { sandboxPolicy: modePolicy() });
      expect(fs.readFileSync(path.join(outsideDir, 'ext.txt'), 'utf8')).toBe('ext-fs-rw\n');

      const hostShellWrite = await (
        await ctx.shell.execute(
          ctx.shell.resolve({
            command: `echo "ext-shell-rw" > "/host${posixOutside}/from-shell.txt"`,
            sandboxPolicy: modePolicy(),
          })
        )
      ).result();
      expect(hostShellWrite.exitCode).toBe(0);
      expect(fs.readFileSync(path.join(outsideDir, 'from-shell.txt'), 'utf8').trim()).toBe('ext-shell-rw');

      // 4. Switching BACK to `workspace-write` immediately re-locks `.dsh` to RO and `/host` to list!
      activeMode = 'workspace-write';
      await expect(
        ctx.fs.writeText(dshTarget, '{"v":3}', undefined, { sandboxPolicy: modePolicy() })
      ).rejects.toMatchObject({
        code: 'FS_SANDBOX_DENIED',
      });
      const hostCatBack = await (
        await ctx.shell.execute(
          ctx.shell.resolve({
            command: `cat "/host${posixOutside}/ext.txt"`,
            sandboxPolicy: modePolicy(),
          })
        )
      ).result();
      expect(hostCatBack.exitCode).not.toBe(0);
      expect(hostCatBack.sandbox?.denied).toBe(true);
    } finally {
      await fiber.dispose();
      await policyDisposer();
      await sessionsDisposer();
    }
  });

  it('hot-swaps cleanly onto fs and shell without restarting when previous sandbox providers unload asynchronously', async () => {
    const base = makeTempDir('dsh-nc-hotswap-');
    const workspaceDir = path.join(base, 'repo');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.writeFileSync(path.join(workspaceDir, 'hello.txt'), 'hotswap-ok\n');

    class LegacyFs extends Service {
      constructor(ctx: Context) {
        super(ctx, 'fs');
        ctx.effect(() => async () => {
          await new Promise((r) => setTimeout(r, 20));
        });
      }
    }
    class LegacyShell extends Service {
      constructor(ctx: Context) {
        super(ctx, 'shell');
        ctx.effect(() => async () => {
          await new Promise((r) => setTimeout(r, 20));
        });
      }
    }

    const ctx = new Context();
    const oldFs = ctx.plugin(LegacyFs);
    const oldShell = ctx.plugin(LegacyShell);
    let workingDirProvider = '';
    let toolFsActive = false;
    let toolBashActive = false;

    const wd = ctx.inject(['fs'], (scope) => {
      const currentFs = scope.get('fs');
      workingDirProvider = currentFs?.constructor?.name ?? '';
      scope.provide('workingDirectory' as never, { ok: true } as never);
      scope.effect(() => async () => {
        await new Promise((r) => setTimeout(r, 10));
        workingDirProvider = '';
      });
    });
    const toolFs = ctx.inject(['fs', 'workingDirectory' as never], (scope) => {
      toolFsActive = true;
      scope.effect(() => () => {
        toolFsActive = false;
      });
    });
    const toolBash = ctx.inject(['shell', 'workingDirectory' as never], (scope) => {
      toolBashActive = true;
      scope.effect(() => () => {
        toolBashActive = false;
      });
    });

    await Promise.all([oldFs, oldShell, wd, toolFs, toolBash]);
    expect(workingDirProvider).toBe('LegacyFs');
    expect(toolFsActive).toBe(true);
    expect(toolBashActive).toBe(true);

    // Simulate live cordis.patch.yml apply: disable old providers AND load dshNanocell concurrently
    const d1 = oldFs.dispose();
    const d2 = oldShell.dispose();
    const nc = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      mountDshHome: false,
      mode: 'workspace-write',
    });

    try {
      await Promise.all([d1, d2, nc]);
      // Wait for microtask slot handoff + dependent re-activation
      await new Promise((r) => setTimeout(r, 50));

      expect(ctx.get('fs')).toBeInstanceOf(NanocellFileSystem);
      expect(ctx.get('shell')).toBeInstanceOf(NanocellShellExecutor);
      expect(workingDirProvider).toBe('NanocellFileSystem');
      expect(toolFsActive).toBe(true);
      expect(toolBashActive).toBe(true);

      // Verify both hot-swapped providers actually serve live file & shell calls
      const target = await ctx.fs.resolve('hello.txt');
      expect(await ctx.fs.readText(target)).toBe('hotswap-ok\n');
      const run = await (await ctx.shell.execute(ctx.shell.resolve({ command: 'cat hello.txt' }))).result();
      expect(run.exitCode).toBe(0);
      expect(run.stdout.text).toBe('hotswap-ok\n');
    } finally {
      await nc.dispose();
      await toolBash.dispose();
      await toolFs.dispose();
      await wd.dispose();
    }
  });

  it('resolves /home/agent/workspace/* in nested session workspaces with browseHostRoot=true even when an ancestor default cell exists', async () => {
    const base = makeTempDir('dsh-nc-nested-session-');
    const defaultRoot = path.join(base, 'home');
    const repoDir = path.join(defaultRoot, 'projects', 'nanocell');
    const subDir = path.join(repoDir, 'packages', 'core');
    const outsideDir = path.join(base, 'outside');
    fs.mkdirSync(subDir, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'README.md'), '# Nanocell README\n');
    fs.writeFileSync(path.join(outsideDir, 'secret.txt'), 'top-secret\n');

    const repoSession = { id: 'sess-repo' as SessionId, header: { cwd: repoDir } };

    const ctx = new Context();
    const sessionsDisposer = ctx.provide('sessions' as never, {
      get: (sid: string) => (sid === 'sess-repo' ? repoSession : undefined),
      list: () => [repoSession],
    } as never);
    const policyDisposer = ctx.provide('sandboxPolicy' as never, {
      defaultMode: 'workspace-write',
      workspaceRoot: defaultRoot,
      resolve: (req?: { session?: { id?: string; header?: { cwd?: string } } }) => ({
        mode: 'workspace-write' as const,
        workspaceRoot: req?.session?.header?.cwd ?? defaultRoot,
        ...(req?.session?.id ? { sessionId: req.session.id as SessionId } : {}),
      }),
    } as never);

    const fiber = ctx.plugin(dshNanocell, {
      cwd: defaultRoot,
      mountDshHome: false,
      mode: 'workspace-write',
      browseHostRoot: true,
      autoPromptOnAccess: false,
    });
    await fiber;

    try {
      // 1. Pre-materialize the ancestor default cell (simulating DSH started in `$HOME`)
      ctx.nanocell.acquireCell();
      expect(ctx.nanocell.listCells()).toHaveLength(1);

      // 2. BEFORE any shell call runs in the session, reading `/home/agent/workspace/README.md`
      //    with the session's `cwd` must route to the nested session cell, NOT the ancestor default cell.
      const tAbsGuest = await ctx.fs.resolve('/home/agent/workspace/README.md', { cwd: repoDir });
      const tTilde = await ctx.fs.resolve('~/workspace/README.md', { cwd: repoDir });
      const tRel = await ctx.fs.resolve('README.md', { cwd: repoDir });
      const tHost = await ctx.fs.resolve(path.join(repoDir, 'README.md'), { cwd: repoDir });
      const tFromSubdir = await ctx.fs.resolve('/home/agent/workspace/README.md', { cwd: subDir });
      const tHostWithGuestCwd = await ctx.fs.resolve(path.join(repoDir, 'README.md'), {
        cwd: '/home/agent/workspace',
      });

      expect(tAbsGuest.targetKey).toBe(tRel.targetKey);
      expect(tTilde.targetKey).toBe(tRel.targetKey);
      expect(tHost.targetKey).toBe(tRel.targetKey);
      expect(tFromSubdir.targetKey).toBe(tRel.targetKey);
      expect(tHostWithGuestCwd.targetKey).toBe(tRel.targetKey);
      expect(await ctx.fs.readText(tAbsGuest)).toBe('# Nanocell README\n');

      const lstatInfo = await ctx.fs.lstat('/home/agent/workspace/README.md', { cwd: repoDir });
      expect(lstatInfo?.type).toBe('file');

      // 3. Non-session arbitrary host directory passed as `cwd` must NOT be promoted into an
      //    approval-exempt workspace when `browseHostRoot` is enabled.
      const outsideTarget = await ctx.fs.resolve('secret.txt', { cwd: outsideDir });
      await expect(ctx.fs.readText(outsideTarget)).rejects.toMatchObject({
        code: 'FS_SANDBOX_DENIED',
      });

      // 4. Granting read access on `sess-repo` applies to reads resolved via `cwd: repoDir`
      ctx.nanocell.accessGrants.setGrant('sess-repo', outsideDir, 'read');
      const outsideFromRepo = await ctx.fs.resolve(path.join(outsideDir, 'secret.txt'), {
        cwd: repoDir,
      });
      expect(await ctx.fs.readText(outsideFromRepo)).toBe('top-secret\n');
    } finally {
      await fiber.dispose();
      await policyDisposer();
      await sessionsDisposer();
    }
  });

  it('prefers longest-prefix workspace cell over an earlier ancestor cell even without ctx.sessions', async () => {
    const base = makeTempDir('dsh-nc-longest-prefix-');
    const parentRoot = path.join(base, 'home');
    const childRepo = path.join(parentRoot, 'work', 'repo');
    fs.mkdirSync(childRepo, { recursive: true });
    fs.writeFileSync(path.join(childRepo, 'README.md'), 'child-repo-readme\n');

    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: parentRoot,
      mountDshHome: false,
      mode: 'workspace-write',
      browseHostRoot: true,
    });
    await fiber;

    try {
      // Create ancestor cell first, then child workspace cell (e.g. via ctx.shell)
      ctx.nanocell.acquireCell();
      const shellRun = await (
        await ctx.shell.execute(
          ctx.shell.resolve({
            command: 'cat /home/agent/workspace/README.md',
            sandboxPolicy: {
              mode: 'workspace-write',
              workspaceRoot: childRepo,
            },
          })
        )
      ).result();
      expect(shellRun.exitCode).toBe(0);
      expect(shellRun.stdout.text).toBe('child-repo-readme\n');

      // ctx.fs must select the child workspace cell rather than the earlier ancestor cell
      const target = await ctx.fs.resolve('/home/agent/workspace/README.md', { cwd: childRepo });
      expect(await ctx.fs.readText(target)).toBe('child-repo-readme\n');
    } finally {
      await fiber.dispose();
    }
  });
});

describe('wasm toggles', () => {
  it('lists only components explicitly set to false', async () => {
    const { disabledWasmFromConfig } = await import('../src/config.js');
    expect(disabledWasmFromConfig({ git: false, rg: true, brush: false, 'curl.wasm': false })).toEqual([
      'git',
      'curl.wasm',
    ]);
  });
});

describe('DSH categorized storage layout (dshPath)', () => {
  it('places config, data, state, and cache under $DSH_HOME/{config,data,state,cache}/nanocell, migrates legacy toolboxes.json, and protects internal dirs from sandbox access', async () => {
    const base = makeTempDir('dsh-nc-storage-');
    const workspaceDir = path.join(base, 'ws');
    const dshHomeDir = path.join(base, '.dsh');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(dshHomeDir, { recursive: true });

    // Seed DSH-categorized config.toml and a local ToolPack under data/nanocell/toolboxes
    const configDir = path.join(dshHomeDir, 'config', 'nanocell');
    const dataToolboxesDir = path.join(dshHomeDir, 'data', 'nanocell', 'toolboxes', 'sample-pack');
    fs.mkdirSync(configDir, { recursive: true });
    fs.mkdirSync(dataToolboxesDir, { recursive: true });
    fs.writeFileSync(
      path.join(configDir, 'config.toml'),
      'timezone = "Asia/Shanghai"\n[env]\nFROM_DSH_CONFIG_DIR = "yes"\n'
    );
    fs.writeFileSync(
      path.join(dataToolboxesDir, 'nanocell-toolbox.toml'),
      [
        'schema = 1',
        'id = "dsh-data-pack"',
        'name = "DSH Data Pack"',
        'version = "0.1.0"',
        '[[components]]',
        'id = "demo"',
        'wasm = "wasm/demo.wasm"',
        'commands = ["demo"]',
      ].join('\n')
    );

    // Seed legacy top-level `~/.dsh/nanocell-toolboxes.json` to verify transparent migration on read
    const legacyStatePath = path.join(dshHomeDir, 'nanocell-toolboxes.json');
    fs.writeFileSync(
      legacyStatePath,
      JSON.stringify({
        version: 1,
        entries: {
          'dsh-data-pack': { enabled: false },
        },
      })
    );

    // Seed internal cache/state files inside `$DSH_HOME` to verify sandbox cannot read them
    const cacheAotDir = path.join(dshHomeDir, 'cache', 'nanocell', 'aot');
    const stateDir = path.join(dshHomeDir, 'state', 'nanocell');
    fs.mkdirSync(cacheAotDir, { recursive: true });
    fs.mkdirSync(stateDir, { recursive: true });
    fs.writeFileSync(path.join(cacheAotDir, 'probe.cwasm'), 'INTERNAL_AOT');
    fs.writeFileSync(path.join(dshHomeDir, 'settings.json'), '{"ok":true}\n');

    const prevEngineOpts = getSharedNativeEngineOptions();
    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      dshHome: dshHomeDir,
      mountDshHome: true,
      mountAgentsHome: false,
      mountDshSkills: false,
      configFile: true,
      os: false,
    });
    await fiber;

    try {
      // 1. Storage slots follow `@deepseek-ai/dsh-home-paths` categories
      expect(ctx.nanocell.storage).toEqual({
        configDir: path.join(dshHomeDir, 'config', 'nanocell'),
        dataDir: path.join(dshHomeDir, 'data', 'nanocell'),
        stateDir: path.join(dshHomeDir, 'state', 'nanocell'),
        cacheDir: path.join(dshHomeDir, 'cache', 'nanocell'),
      });

      // 2. Shared native engine AOT cache points into `$DSH_HOME/cache/nanocell/aot`
      expect(getSharedNativeEngineOptions()?.aotCacheDir).toBe(cacheAotDir);

      // 3. `configFile: true` loaded `$DSH_HOME/config/nanocell/config.toml`
      expect(ctx.nanocell.config.timezone).toBe('Asia/Shanghai');
      expect(ctx.nanocell.config.env?.FROM_DSH_CONFIG_DIR).toBe('yes');

      // 4. ToolPack scanner discovered pack in `$DSH_HOME/data/nanocell/toolboxes` and persistedPath is `$DSH_HOME/config/nanocell/toolboxes.yaml`
      const snapshot = ctx.nanocell.getToolboxesSnapshot();
      const expectedToolboxesYaml = path.join(configDir, 'toolboxes.yaml');
      expect(snapshot.persistedPath).toBe(expectedToolboxesYaml);
      expect(snapshot.toolboxes.some((tb) => tb.id === 'dsh-data-pack')).toBe(true);

      // Saving persists clean YAML in `config/nanocell/toolboxes.yaml` and round-trips cleanly
      savePersistedToolboxStates(expectedToolboxesYaml, {
        office: { enabled: true, preset: 'docs', source: '@nanocell/toolbox-office' },
      });
      const yamlText = fs.readFileSync(expectedToolboxesYaml, 'utf8');
      expect(yamlText).toContain('version: 1');
      expect(yamlText).toContain('enabled: true');
      expect(yamlText).toContain('preset: docs');
      expect(loadPersistedToolboxStates(expectedToolboxesYaml)).toEqual({
        office: { enabled: true, preset: 'docs', source: '@nanocell/toolbox-office' },
      });

      // 5. Internal Nanocell storage dirs under `~/.dsh` are denied to sandbox fs/shell & hard-denied for host access requests
      expect(await ctx.fs.readText(await ctx.fs.resolve('~/.dsh/settings.json'))).toBe(
        '{"ok":true}\n'
      );
      await expect(
        ctx.fs.readText(await ctx.fs.resolve('~/.dsh/cache/nanocell/aot/probe.cwasm'))
      ).rejects.toThrow();
      await expect(
        ctx.fs.readText(await ctx.fs.resolve('~/.dsh/config/nanocell/config.toml'))
      ).rejects.toThrow();

      const accessRes = await ctx.nanocell.requestHostAccess({
        hostPath: path.join(cacheAotDir, 'probe.cwasm'),
        access: 'read',
        reason: 'should be hard-denied',
        source: 'tool',
      });
      expect(accessRes.granted).toBe(false);
    } finally {
      await fiber.dispose();
    }

    // 6. Disposing the plugin restores previous shared engine options cleanly
    expect(getSharedNativeEngineOptions()).toEqual(prevEngineOpts ?? {});
  });

  it('supports explicit storage.rootDir override for custom/embedded harnesses', async () => {
    const base = makeTempDir('dsh-nc-custom-storage-');
    const workspaceDir = path.join(base, 'ws');
    const customRoot = path.join(base, 'custom-root');
    fs.mkdirSync(workspaceDir, { recursive: true });

    const ctx = new Context();
    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      mountDshHome: false,
      mountAgentsHome: false,
      mountDshSkills: false,
      storage: { rootDir: customRoot },
      os: false,
    });
    await fiber;

    try {
      expect(ctx.nanocell.storage).toEqual({
        configDir: path.join(customRoot, 'config'),
        dataDir: path.join(customRoot, 'data'),
        stateDir: path.join(customRoot, 'state'),
        cacheDir: path.join(customRoot, 'cache'),
      });
      expect(ctx.nanocell.getToolboxesSnapshot().persistedPath).toBe(
        path.join(customRoot, 'config', 'toolboxes.yaml')
      );
      expect(getSharedNativeEngineOptions()?.aotCacheDir).toBe(
        path.join(customRoot, 'cache', 'aot')
      );
    } finally {
      await fiber.dispose();
    }
  });

  it('honors NANOCELL_CACHE_DIR over default DSH cache dir while allowing explicit storage to override it', async () => {
    const base = makeTempDir('dsh-nc-env-cache-');
    const workspaceDir = path.join(base, 'ws');
    const dshHomeDir = path.join(base, 'dsh-home');
    const envCacheDir = path.join(base, 'env-cache');
    const explicitRoot = path.join(base, 'explicit-root');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(dshHomeDir, { recursive: true });

    const prevEnvCache = process.env.NANOCELL_CACHE_DIR;
    process.env.NANOCELL_CACHE_DIR = envCacheDir;
    try {
      // 1. Without explicit storage config, NANOCELL_CACHE_DIR overrides `$DSH_HOME/cache/nanocell`
      const ctxEnv = new Context();
      const fiberEnv = ctxEnv.plugin(dshNanocell, {
        cwd: workspaceDir,
        dshHome: dshHomeDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        os: false,
      });
      await fiberEnv;
      try {
        expect(ctxEnv.nanocell.storage.cacheDir).toBe(envCacheDir);
        expect(ctxEnv.nanocell.storage.dataDir).toBe(path.join(dshHomeDir, 'data', 'nanocell'));
        expect(getSharedNativeEngineOptions()?.aotCacheDir).toBe(path.join(envCacheDir, 'aot'));
      } finally {
        await fiberEnv.dispose();
      }

      // 2. User `[storage]` in `config.toml` overrides NANOCELL_CACHE_DIR when plugin config omits `storage`
      const tomlCacheDir = path.join(base, 'toml-cache');
      const dshConfigDir = path.join(dshHomeDir, 'config', 'nanocell');
      fs.mkdirSync(dshConfigDir, { recursive: true });
      fs.writeFileSync(
        path.join(dshConfigDir, 'config.toml'),
        `[storage]\ncache_dir = ${JSON.stringify(tomlCacheDir)}\n`
      );
      const ctxToml = new Context();
      const fiberToml = ctxToml.plugin(dshNanocell, {
        cwd: workspaceDir,
        dshHome: dshHomeDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        configFile: true,
        os: false,
      });
      await fiberToml;
      try {
        expect(ctxToml.nanocell.storage.cacheDir).toBe(tomlCacheDir);
        expect(getSharedNativeEngineOptions()?.aotCacheDir).toBe(path.join(tomlCacheDir, 'aot'));
      } finally {
        await fiberToml.dispose();
      }

      // 3. Explicit plugin `storage: { rootDir }` still takes precedence over config.toml & NANOCELL_CACHE_DIR
      const ctxExplicit = new Context();
      const fiberExplicit = ctxExplicit.plugin(dshNanocell, {
        cwd: workspaceDir,
        dshHome: dshHomeDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        configFile: true,
        storage: { rootDir: explicitRoot },
        os: false,
      });
      await fiberExplicit;
      try {
        expect(ctxExplicit.nanocell.storage.cacheDir).toBe(path.join(explicitRoot, 'cache'));
        expect(getSharedNativeEngineOptions()?.aotCacheDir).toBe(
          path.join(explicitRoot, 'cache', 'aot')
        );
      } finally {
        await fiberExplicit.dispose();
      }
    } finally {
      if (prevEnvCache === undefined) delete process.env.NANOCELL_CACHE_DIR;
      else process.env.NANOCELL_CACHE_DIR = prevEnvCache;
    }
  });
});
