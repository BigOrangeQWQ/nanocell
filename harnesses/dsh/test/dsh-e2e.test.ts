import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { Context, Service } from '@deepseek-ai/cordis';
import { parsePatch } from '@deepseek-ai/dsh-fs-patch';
import { PtcImage, PtcInspectableValue, PtcRuntimeError } from '@deepseek-ai/dsh-ptc-runtime';
import type { SandboxExecutionPolicy, SandboxMode } from '@deepseek-ai/dsh-sandbox';
import type { SessionId } from '@deepseek-ai/dsh-session';
import {
  assertObjectJsonSchema,
  assertSupportedJsonSchema,
  validateJsonSchemaValue,
  type ToolDefinition,
} from '@deepseek-ai/dsh-tools';
import {
  configureSharedNativeEngine,
  detectOsSandboxDriver,
  getSharedNativeEngine,
} from '@nanocell/core';
import dshNanocell, {
  NANOCELL_ACCESS_DECIDE,
  NANOCELL_ACCESS_LIST,
  NANOCELL_ACCESS_LIST_DIRS,
  NANOCELL_ACCESS_REVOKE,
  NANOCELL_ACCESS_SET_GRANT,
  NANOCELL_EXEC_TIMING_EVENT,
  NANOCELL_TOOLBOXES_LIST,
  NANOCELL_TOOLBOXES_RESCAN,
  NANOCELL_TOOLBOXES_SET_ENABLED,
  buildNanocellPromptSection,
  buildNanocellRuntimeContext,
  type AccessListDirsPayload,
  type AccessListPayload,
  type NanocellExecTimingEvent,
  type ToolboxesListPayload,
} from '../src/index.js';
import * as dshClient from '../src/client/index.js';

const REPO_ROOT = path.resolve(import.meta.dirname, '../../..');
const OFFICE_WASM_DIR = path.join(REPO_ROOT, 'packages/toolbox-office/wasm');
const TYPST_WASM_DIR = path.join(REPO_ROOT, 'packages/toolbox-typst/wasm');
const HAS_OFFICE_WASM =
  fs.existsSync(path.join(OFFICE_WASM_DIR, 'chart.wasm')) &&
  fs.existsSync(path.join(OFFICE_WASM_DIR, 'image.wasm')) &&
  fs.existsSync(path.join(OFFICE_WASM_DIR, 'diagram.wasm')) &&
  fs.existsSync(path.join(OFFICE_WASM_DIR, 'render.wasm'));
const HAS_TYPST_WASM = fs.existsSync(path.join(TYPST_WASM_DIR, 'typst.wasm'));
const HAS_NATIVE_OS_SANDBOX = detectOsSandboxDriver('auto') !== null;

const tempDirs: string[] = [];
const httpServers: http.Server[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function startLocalServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void
): Promise<{ url: string; port: number }> {
  const server = http.createServer(handler);
  httpServers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to bind local test HTTP server');
  }
  return { url: `http://127.0.0.1:${addr.port}`, port: addr.port };
}

function createFakeSystemPromptService() {
  const sections = new Map<string, { order: number; text: string | ((ctx: unknown) => string) }>();
  const contexts = new Map<string, { order: number; text: string | ((ctx: unknown) => string) }>();
  return {
    sections,
    contexts,
    service: {
      section(def: { name: string; order: number; text: string | ((ctx: unknown) => string) }) {
        sections.set(def.name, { order: def.order, text: def.text });
        return () => {
          sections.delete(def.name);
        };
      },
      context(def: { name: string; order: number; text: string | ((ctx: unknown) => string) }) {
        contexts.set(def.name, { order: def.order, text: def.text });
        return () => {
          contexts.delete(def.name);
        };
      },
    },
  };
}

function createFakeToolRegistry() {
  const registered = new Map<string, unknown>();
  return {
    registered,
    service: {
      register(tool: { name: string }) {
        registered.set(tool.name, tool);
        return () => {
          registered.delete(tool.name);
        };
      },
    },
  };
}

afterEach(async () => {
  configureSharedNativeEngine({});
  while (httpServers.length > 0) {
    const srv = httpServers.pop()!;
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('DSH E2E: hot-load, hot-unload & live hot-swap stability', () => {
  it(
    'hot-swaps cleanly when outgoing fs, shell, AND ptcRuntime providers unload asynchronously',
    { timeout: 30_000 },
    async () => {
      const workspaceDir = makeTempDir('dsh-e2e-hotswap-');
      fs.writeFileSync(path.join(workspaceDir, 'hello.txt'), 'swap-ok\n');

      class OutgoingFs extends Service {
        constructor(ctx: Context) {
          super(ctx, 'fs');
          ctx.effect(
            () => async () => {
              await new Promise((r) => setTimeout(r, 40));
            },
            'outgoing-fs-drain'
          );
        }
      }
      class OutgoingShell extends Service {
        constructor(ctx: Context) {
          super(ctx, 'shell');
          ctx.effect(
            () => async () => {
              await new Promise((r) => setTimeout(r, 50));
            },
            'outgoing-shell-drain'
          );
        }
      }
      class OutgoingPtcRuntime extends Service {
        constructor(ctx: Context) {
          super(ctx, 'ptcRuntime');
          ctx.effect(
            () => async () => {
              await new Promise((r) => setTimeout(r, 60));
            },
            'outgoing-ptc-drain'
          );
        }
      }

      const ctx = new Context();
      const oldFs = ctx.plugin(OutgoingFs);
      const oldShell = ctx.plugin(OutgoingShell);
      const oldPtc = ctx.plugin(OutgoingPtcRuntime);
      await Promise.all([oldFs, oldShell, oldPtc]);

      // Apply dsh-nanocell BEFORE the outgoing providers finish unloading (simulating cordis.patch.yml hot-swap)
      const ncFiber = ctx.plugin(dshNanocell, {
        cwd: workspaceDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        os: false,
      });

      await Promise.all([oldFs.dispose(), oldShell.dispose(), oldPtc.dispose()]);
      await ncFiber;

      // Give microtasks a tick to mount waiting providers
      await new Promise((r) => setTimeout(r, 30));

      try {
        expect(ctx.get('fs')).toBeDefined();
        expect(ctx.get('shell')).toBeDefined();
        expect(ctx.get('ptcRuntime')).toBeDefined();

        // Verify all three swapped services are live and functional
        const target = await ctx.fs.resolve('hello.txt', { cwd: workspaceDir });
        expect(await ctx.fs.readText(target)).toBe('swap-ok\n');

        const shellRes = await (
          await ctx.shell.execute(ctx.shell.resolve({ command: 'cat hello.txt' }))
        ).result();
        expect(shellRes.exitCode).toBe(0);
        expect(shellRes.stdout.text).toBe('swap-ok\n');

        const ptcRes = await ctx.ptcRuntime.run(
          ctx.ptcRuntime.resolve({
            program: `
              import * as fs from 'node:fs';
              return fs.readFileSync('hello.txt', 'utf8').trim();
            `,
            bindings: [],
          })
        );
        expect(ptcRes.error).toBeUndefined();
        expect(ptcRes.value).toBe('swap-ok');
      } finally {
        await ncFiber.dispose();
      }
    }
  );

  it(
    'survives repeated hot-reload cycles with full resource cleanup across fs, shell, ptc, tools, and prompts',
    { timeout: 60_000 },
    async () => {
      const workspaceDir = makeTempDir('dsh-e2e-reload-');
      fs.writeFileSync(path.join(workspaceDir, 'counter.txt'), '0\n');

      const ctx = new Context();
      const fakePrompts = createFakeSystemPromptService();
      const fakeTools = createFakeToolRegistry();
      ctx.provide('systemPrompt' as never);
      ctx.set('systemPrompt' as never, fakePrompts.service as never);
      ctx.provide('tools' as never);
      ctx.set('tools' as never, fakeTools.service as never);

      for (let cycle = 1; cycle <= 3; cycle++) {
        const fiber = ctx.plugin(dshNanocell, {
          cwd: workspaceDir,
          mountDshHome: false,
          mountAgentsHome: false,
          mountDshSkills: false,
          os: false,
          timezone: cycle % 2 === 0 ? 'UTC' : 'Asia/Tokyo',
        });
        await fiber;

        // Verify plugin hooks registered cleanly
        expect(fakeTools.registered.has('nanocell_request_host_access')).toBe(true);
        expect(fakePrompts.sections.has('nanocell:sandbox')).toBe(true);
        expect(fakePrompts.contexts.has('nanocell:workspace')).toBe(true);

        // Exercise fs + shell + ptc in this cycle
        const sh = await (
          await ctx.shell.execute(
            ctx.shell.resolve({
              command: `echo "cycle-${cycle}" > counter.txt && cat counter.txt`,
            })
          )
        ).result();
        expect(sh.exitCode).toBe(0);
        expect(sh.stdout.text.trim()).toBe(`cycle-${cycle}`);

        const ptcRes = await ctx.ptcRuntime.run(
          ctx.ptcRuntime.resolve({
            program: `
              const info = await tools.ping({ cycle: ${cycle} });
              inspect("ptc-cycle", info.cycle);
              return info;
            `,
            bindings: [
              {
                global: 'tools',
                functions: {
                  ping: async (args) => ({ ok: true, ...(args as Record<string, number>) }),
                },
              },
            ],
          })
        );
        expect(ptcRes.error).toBeUndefined();
        expect(ptcRes.value).toEqual({ ok: true, cycle });

        // Hot-unload and verify every service slot and hook is reclaimed
        await fiber.dispose();
        expect(ctx.get('nanocell' as never)).toBeUndefined();
        expect(ctx.get('fs' as never)).toBeUndefined();
        expect(ctx.get('shell' as never)).toBeUndefined();
        expect(ctx.get('ptcRuntime' as never)).toBeUndefined();
        expect(fakeTools.registered.size).toBe(0);
        expect(fakePrompts.sections.size).toBe(0);
        expect(fakePrompts.contexts.size).toBe(0);
      }

      // Host file reflects final cycle's committed write
      expect(fs.readFileSync(path.join(workspaceDir, 'counter.txt'), 'utf8').trim()).toBe(
        'cycle-3'
      );
    }
  );

  it(
    'aborts and drains in-flight shell AND PTC run_code executions cleanly during hot-unload',
    { timeout: 30_000 },
    async () => {
      const workspaceDir = makeTempDir('dsh-e2e-inflight-');
      const ctx = new Context();
      const fiber = ctx.plugin(dshNanocell, {
        cwd: workspaceDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        os: false,
      });
      await fiber;

      const shellProc = await ctx.shell.execute(
        ctx.shell.resolve({ command: 'sleep 30', timeoutMs: 30_000 })
      );

      let ptcBindingAborted = false;
      const ptcStarted = new Promise<void>((resolveStarted) => {
        // Triggered once the PTC binding starts waiting
        void resolveStarted;
      });
      let markPtcStarted!: () => void;
      const ptcWaitReady = new Promise<void>((resolve) => {
        markPtcStarted = resolve;
      });
      void ptcStarted;

      const ptcRuntimeRef = ctx.ptcRuntime;
      const ptcRunPromise = ptcRuntimeRef.run(
        ptcRuntimeRef.resolve({
          program: `return await tools.waitForever({});`,
          bindings: [
            {
              global: 'tools',
              functions: {
                waitForever: async (_args, signal) => {
                  markPtcStarted();
                  await new Promise<void>((_resolve, reject) => {
                    signal?.addEventListener(
                      'abort',
                      () => {
                        ptcBindingAborted = true;
                        reject(new Error('aborted by unload'));
                      },
                      { once: true }
                    );
                  });
                  return { done: true };
                },
              },
            },
          ],
        })
      );

      await ptcWaitReady;

      // Hot-unload while BOTH shell `sleep 30` and PTC `run_code` are running
      const t0 = Date.now();
      await fiber.dispose();
      const disposeMs = Date.now() - t0;

      expect(disposeMs).toBeLessThan(10_000);
      expect(ptcBindingAborted).toBe(true);

      const shellResult = await shellProc.result();
      expect(shellResult.signal).toBe('SIGKILL');

      const ptcResult = await ptcRunPromise;
      expect(ptcResult.error).toBeDefined();
      expect(['abort', 'exception']).toContain(ptcResult.error?.kind);

      // Post-disposal calls fail fast with PTC_RUNTIME_UNAVAILABLE
      expect(() =>
        ptcRuntimeRef.resolve({ program: 'return 1;', bindings: [] })
      ).toThrow(PtcRuntimeError);
    }
  );
});

describe('DSH E2E: 0.3.0 sandbox built-in tools & cross-seam consistency', () => {
  it(
    'runs an end-to-end workspace workflow across ctx.fs, 0.3.0 shell builtins/WASI tools, and embedded python3/node',
    { timeout: 60_000 },
    async () => {
      const workspaceDir = makeTempDir('dsh-e2e-tools-');
      const ctx = new Context();
      const fiber = ctx.plugin(dshNanocell, {
        cwd: workspaceDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        os: false,
        timezone: 'UTC',
      });
      await fiber;

      try {
        // 1. Seed & edit files through ctx.fs (writeText, editText, patchText)
        const cfgTarget = await ctx.fs.resolve('config.yaml', { cwd: workspaceDir });
        await ctx.fs.writeText(cfgTarget, 'service: alpha\nreplicas: 2\n');
        await ctx.fs.editText(cfgTarget, { oldString: 'replicas: 2', newString: 'replicas: 4' });

        const parsed = parsePatch(
          [
            '*** Begin Patch',
            '*** Update File: config.yaml',
            '@@',
            ' service: alpha',
            ' replicas: 4',
            '+region: us-east',
            '*** End Patch',
          ].join('\n')
        );
        const updateOp = parsed[0];
        if (!updateOp || updateOp.kind !== 'update') {
          throw new Error('Expected update patch operation');
        }
        await ctx.fs.patchText(cfgTarget, updateOp.hunks);

        // 2. Process via 0.3.0 CLI tools: yq, jq, sqlite3, bc, jo, archive (tar/zip/gzip), date/dadd, timeout, iconv
        const pipelineCmd = [
          'set -e',
          `yq -o json '.' config.yaml > config.json`,
          `jq -r '.service + ":" + (.replicas|tostring) + ":" + .region' config.json`,
          `sqlite3 data.db "CREATE TABLE items(k TEXT, v INT); INSERT INTO items VALUES ('a', 10), ('b', 32); SELECT sum(v) FROM items;"`,
          `echo "scale=2; 22/7" | bc`,
          `jo name=nanocell version=3 active=true | jq -r '.name + "-" + (.version|tostring)'`,
          `dadd 2026-01-01 +5b`,
          `tar -czf bundle.tar.gz config.yaml config.json`,
          `mkdir -p extracted && tar -xzf bundle.tar.gz -C extracted && test -f extracted/config.json`,
          `zip -q bundle.zip config.yaml && unzip -l bundle.zip | grep -q config.yaml`,
          `python3 -c "import yaml; d = yaml.safe_load(open('config.yaml').read()); print('py:' + d['service'] + ':' + str(d['replicas']))"`,
          `node -e "import { z } from 'zod'; import * as fs from 'node:fs'; const S = z.object({ service: z.string(), replicas: z.number() }); const d = S.parse(JSON.parse(fs.readFileSync('config.json', 'utf8'))); console.log('js:' + d.service + ':' + d.replicas);"`,
        ].join('\n');

        const res = await (
          await ctx.shell.execute(ctx.shell.resolve({ command: pipelineCmd }))
        ).result();
        expect(res.exitCode, `stderr:\n${res.stderr.text}`).toBe(0);

        const lines = res.stdout.text.trim().split('\n');
        expect(lines).toEqual([
          'alpha:4:us-east',
          '42',
          '3.14',
          'nanocell-3',
          '2026-01-08',
          'py:alpha:4',
          'js:alpha:4',
        ]);

        // 3. Engine-native `timeout` builtin returns GNU exit code 124
        const toRes = await (
          await ctx.shell.execute(ctx.shell.resolve({ command: 'timeout 0.08 sleep 5' }))
        ).result();
        expect(toRes.exitCode).toBe(124);

        // 4. Verify shell outputs are visible through ctx.fs AND committed to host workspace
        const jsonTarget = await ctx.fs.resolve('config.json', { cwd: workspaceDir });
        expect(JSON.parse(await ctx.fs.readText(jsonTarget))).toEqual({
          service: 'alpha',
          replicas: 4,
          region: 'us-east',
        });
        expect(fs.existsSync(path.join(workspaceDir, 'bundle.tar.gz'))).toBe(true);
        expect(fs.existsSync(path.join(workspaceDir, 'data.db'))).toBe(true);
      } finally {
        await fiber.dispose();
      }
    }
  );
});

describe('DSH E2E: PTC run_code tool (lightweight ptc.all, BM25 ptc.search, stdlib, policy & network)', () => {
  it(
    'supports >16 tools with lightweight ptc.all(), BM25 ptc.search(), errorClass, inspect(), stdlib, and usage persistence',
    { timeout: 60_000 },
    async () => {
      const workspaceDir = makeTempDir('dsh-e2e-ptc-');
      fs.writeFileSync(path.join(workspaceDir, 'metrics.yaml'), 'latency_ms: 12\nstatus: healthy\n');

      const server = await startLocalServer((_req, res) => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, from: 'local-e2e' }));
      });

      const ctx = new Context();
      const fiber = ctx.plugin(dshNanocell, {
        cwd: workspaceDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        os: false,
        timezone: 'Asia/Tokyo',
        env: { DSH_CUSTOM_MARKER: 'ptc-env-ok' },
      });
      await fiber;

      try {
        // Build >16 tools across 4 namespaces to exercise 0.3.0 lightweight directory + hot working set
        const makeNsFns = (prefix: string, count: number) => {
          const fns: Record<string, (args: unknown) => Promise<Record<string, unknown>>> = {};
          for (let i = 1; i <= count; i++) {
            fns[`${prefix}_op_${i}`] = async (args) => ({
              op: `${prefix}_op_${i}`,
              args: (args ?? null) as Record<string, unknown>,
            });
          }
          return fns;
        };

        const bindings = [
          {
            global: 'tools',
            functions: {
              ...makeNsFns('core', 5),
              summarize_invoice: async (args: unknown) => {
                const input = args as { total?: number; fail?: boolean };
                if (input?.fail) throw new Error('invoice validation failed');
                return new PtcInspectableValue(
                  { total: input?.total ?? 0, currency: 'USD' },
                  `InvoiceSummary($${input?.total ?? 0})`
                ) as never;
              },
              capture_chart: async () =>
                new PtcImage('/workspace/chart.png', {
                  attachmentId: 'att-1',
                  mimeType: 'image/png',
                } as never) as never,
            },
            errorClass: { name: 'ToolInvocationError', memberNameProperty: 'toolName' },
          },
          { global: 'docs', functions: makeNsFns('doc', 6) },
          { global: 'data', functions: makeNsFns('query', 6) },
          { global: 'ops', functions: makeNsFns('deploy', 6) },
        ];

        // Turn 1: exercise ptc.all() lightweight directory, ptc.search() BM25, ptc.list(), stdlib, fetch, TZ, errorClass, inspect()
        const turn1 = await ctx.ptcRuntime.run(
          ctx.ptcRuntime.resolve({
            program: `
              import ptc from 'ptc';
              import * as fs from 'node:fs';
              import yaml from 'yaml';
              import { z } from 'zod';

              const allView = ptc.all();
              const searchView = ptc.search('summarize invoice', 5);
              const docsList = ptc.list('docs');
              const stubExists = fs.existsSync('/home/agent/nanocell/tools/tools.d.ts');

              const parsedYaml = yaml.parse(fs.readFileSync('metrics.yaml', 'utf8'));
              const schema = z.object({ latency_ms: z.number(), status: z.string() });
              const metrics = schema.parse(parsedYaml);

              const summary = await tools.summarize_invoice({ total: 250 });
              inspect('Summary:', summary);

              const chart = await tools.capture_chart();
              inspect(chart);

              let caughtToolError = null;
              try {
                await tools.summarize_invoice({ fail: true });
              } catch (err) {
                caughtToolError = {
                  isInstance: err instanceof ToolInvocationError,
                  toolName: err.toolName,
                  message: err.message,
                };
              }

              const httpRes = await fetch(${JSON.stringify(server.url)});
              const httpJson = await httpRes.json();

              fs.writeFileSync('ptc-out.json', JSON.stringify({ metrics, httpJson }));

              return {
                allHasNamespaces:
                  allView.includes('tools') &&
                  allView.includes('docs') &&
                  allView.includes('ops'),
                searchFoundInvoice: searchView.includes('summarize_invoice'),
                docsListHasOp: docsList.includes('doc_op_1'),
                stubExists,
                caughtToolError,
                tz: process.env.TZ,
                marker: process.env.DSH_CUSTOM_MARKER,
                httpFrom: httpJson.from,
              };
            `,
            bindings,
          })
        );

        expect(turn1.error).toBeUndefined();
        expect(turn1.value).toEqual({
          allHasNamespaces: true,
          searchFoundInvoice: true,
          docsListHasOp: true,
          stubExists: true,
          caughtToolError: {
            isInstance: true,
            toolName: 'summarize_invoice',
            message: 'invoice validation failed',
          },
          tz: 'Asia/Tokyo',
          marker: 'ptc-env-ok',
          httpFrom: 'local-e2e',
        });

        // Inspect captured both the custom PtcInspectableValue text AND the PtcImage attachment
        const textOut = turn1.output
          .filter((o) => o.type === 'text')
          .map((o) => o.text)
          .join('');
        expect(textOut).toContain('Summary: InvoiceSummary($250)');
        expect(turn1.output.some((o) => o.type === 'image')).toBe(true);

        // File written inside PTC run_code synced back to host workspace
        expect(
          JSON.parse(fs.readFileSync(path.join(workspaceDir, 'ptc-out.json'), 'utf8'))
        ).toEqual({
          metrics: { latency_ms: 12, status: 'healthy' },
          httpJson: { ok: true, from: 'local-e2e' },
        });

        // Turn 2: read-only sandboxPolicy blocks writes inside PTC and marks sandbox.denied = true
        const turn2 = await ctx.ptcRuntime.run(
          ctx.ptcRuntime.resolve({
            program: `
              import * as fs from 'node:fs';
              fs.writeFileSync('forbidden.txt', 'should-fail');
              return 'unexpected';
            `,
            bindings: [],
            sandboxPolicy: { mode: 'read-only', workspaceRoot: workspaceDir },
          })
        );
        expect(turn2.error?.kind).toBe('exception');
        expect(turn2.sandbox?.mode).toBe('read-only');
        expect(turn2.sandbox?.denied).toBe(true);
        expect(fs.existsSync(path.join(workspaceDir, 'forbidden.txt'))).toBe(false);
      } finally {
        await fiber.dispose();
      }
    }
  );
});

describe('DSH E2E: ToolPacks, config.toml, skills, timezone & networkPolicy', () => {
  it(
    'loads configFile (nanocell.toml), extra skills, timezone, env, and enforces networkPolicy across shell and PTC',
    { timeout: 60_000 },
    async () => {
      const base = makeTempDir('dsh-e2e-config-');
      const workspaceDir = path.join(base, 'ws');
      const customSkillsDir = path.join(base, 'custom-skills');
      fs.mkdirSync(workspaceDir, { recursive: true });
      fs.mkdirSync(path.join(customSkillsDir, 'review-bot'), { recursive: true });
      fs.writeFileSync(
        path.join(customSkillsDir, 'review-bot', 'SKILL.md'),
        '# Review Bot Skill\n'
      );

      const tomlPath = path.join(base, 'nanocell.toml');
      fs.writeFileSync(
        tomlPath,
        [
          'timezone = "Asia/Shanghai"',
          'os = false',
          '',
          '[env]',
          'FROM_TOML = "yes"',
          'OVERRIDDEN = "from-toml"',
          '',
          '[[skills]]',
          `host_dir = ${JSON.stringify(customSkillsDir)}`,
          'guest_path = "~/.custom-skills"',
        ].join('\n')
      );

      const server = await startLocalServer((_req, res) => {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('pong');
      });

      const ctx = new Context();
      const fiber = ctx.plugin(dshNanocell, {
        cwd: workspaceDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        configFile: tomlPath,
        env: { OVERRIDDEN: 'from-cordis' },
        // Deny loopback/private IPs via granular NetworkPolicy while allowNetwork stays true
        allowNetwork: true,
        networkPolicy: { allowPrivateIps: false },
      });
      await fiber;

      try {
        expect(ctx.nanocell.osSandboxEnabled).toBe(false);
        expect(ctx.nanocell.config.timezone).toBe('Asia/Shanghai');

        // Verify env merge precedence, timezone, and custom skill mount from nanocell.toml
        const sh = await (
          await ctx.shell.execute(
            ctx.shell.resolve({
              command:
                'echo "$TZ|$FROM_TOML|$OVERRIDDEN" && cat ~/.custom-skills/review-bot/SKILL.md',
            })
          )
        ).result();
        expect(sh.exitCode).toBe(0);
        expect(sh.stdout.text).toContain('Asia/Shanghai|yes|from-cordis');
        expect(sh.stdout.text).toContain('# Review Bot Skill');

        // Verify networkPolicy blocks loopback in shell (curl)
        const blockedCurl = await (
          await ctx.shell.execute(
            ctx.shell.resolve({ command: `curl -sf ${server.url}` })
          )
        ).result();
        expect(blockedCurl.exitCode).not.toBe(0);

        // Verify networkPolicy blocks loopback in PTC (fetch)
        const blockedPtc = await ctx.ptcRuntime.run(
          ctx.ptcRuntime.resolve({
            program: `
              try {
                await fetch(${JSON.stringify(server.url)});
                return { blocked: false };
              } catch (e) {
                return { blocked: true, msg: String(e) };
              }
            `,
            bindings: [],
          })
        );
        expect(blockedPtc.error).toBeUndefined();
        expect((blockedPtc.value as { blocked: boolean }).blocked).toBe(true);
      } finally {
        await fiber.dispose();
      }
    }
  );

  it.skipIf(!HAS_OFFICE_WASM)(
    'loads optional @nanocell/toolbox-office ToolPack, runs chart/qr/mmdc commands, and supports WASM HMR reload',
    { timeout: 60_000 },
    async () => {
      const workspaceDir = makeTempDir('dsh-e2e-office-');
      fs.writeFileSync(path.join(workspaceDir, 'sales.csv'), 'month,rev\nJan,10\nFeb,25\n');
      fs.writeFileSync(path.join(workspaceDir, 'flow.mmd'), 'flowchart LR\n  A[Start] --> B[Done]\n');

      const ctx = new Context();
      const fiber = ctx.plugin(dshNanocell, {
        cwd: workspaceDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        os: false,
        toolboxes: {
          office: { preset: 'media' },
        },
      });
      await fiber;

      try {
        expect(buildNanocellPromptSection(ctx.nanocell)).toContain('office');

        const res = await (
          await ctx.shell.execute(
            ctx.shell.resolve({
              command: [
                'set -e',
                'chart bar sales.csv -o chart.svg',
                'qr "https://nanocell.dev" -o code.svg',
                'mmdc -i flow.mmd -o flow.svg',
                'test -s chart.svg && test -s code.svg && test -s flow.svg',
                'echo "office-ok"',
              ].join('\n'),
            })
          )
        ).result();
        expect(res.exitCode, `stderr:\n${res.stderr.text}`).toBe(0);
        expect(res.stdout.text.trim()).toBe('office-ok');

        const loaded = ctx.nanocell.listLoadedPlugins();
        expect(loaded.some((p) => p.name === '@nanocell/toolbox-office')).toBe(true);
        expect(buildNanocellRuntimeContext(ctx.nanocell)).toContain('Active plugins:');

        // Trigger WASM HMR event and verify both shared + isolated engines reload without losing /tmp or workspace
        await (
          await ctx.shell.execute(ctx.shell.resolve({ command: 'echo kept > /tmp/hmr-keep.txt' }))
        ).result();
        const sharedBefore = getSharedNativeEngine();
        ctx.emit(
          'hmr/change',
          pathToFileURL(path.join(OFFICE_WASM_DIR, 'chart.wasm')).href
        );
        await new Promise((r) => setTimeout(r, 50));
        expect(getSharedNativeEngine()).not.toBe(sharedBefore);

        const afterHmr = await (
          await ctx.shell.execute(
            ctx.shell.resolve({
              command: 'cat /tmp/hmr-keep.txt && chart bar sales.csv -o chart2.svg && test -s chart2.svg && echo reloaded-ok',
            })
          )
        ).result();
        expect(afterHmr.exitCode, `stderr:\n${afterHmr.stderr.text}`).toBe(0);
        expect(afterHmr.stdout.text).toContain('kept');
        expect(afterHmr.stdout.text).toContain('reloaded-ok');
      } finally {
        await fiber.dispose();
      }
    }
  );

  it.skipIf(!HAS_TYPST_WASM)(
    'loads optional @nanocell/toolbox-typst ToolPack and compiles a PDF document',
    { timeout: 60_000 },
    async () => {
      const workspaceDir = makeTempDir('dsh-e2e-typst-');
      fs.writeFileSync(path.join(workspaceDir, 'doc.typ'), '= Nanocell DSH E2E\n\nHello Typst.\n');

      const ctx = new Context();
      const fiber = ctx.plugin(dshNanocell, {
        cwd: workspaceDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        os: false,
        toolboxes: { typst: true },
      });
      await fiber;

      try {
        const res = await (
          await ctx.shell.execute(
            ctx.shell.resolve({ command: 'typst compile doc.typ doc.pdf && head -c 5 doc.pdf' })
          )
        ).result();
        expect(res.exitCode, `stderr:\n${res.stderr.text}`).toBe(0);
        expect(res.stdout.text).toBe('%PDF-');
        expect(fs.existsSync(path.join(workspaceDir, 'doc.pdf'))).toBe(true);
      } finally {
        await fiber.dispose();
      }
    }
  );
});

describe('DSH E2E: default OS Sandbox fallback with per-session PolicyVfs enforcement', () => {
  it.skipIf(!HAS_NATIVE_OS_SANDBOX)(
    'defaults to os: { backend: "auto" }, escalates #!os scripts in workspace-write, and strictly blocks writes in read-only mode',
    { timeout: 60_000 },
    async () => {
      const workspaceDir = makeTempDir('dsh-e2e-os-');
      fs.writeFileSync(path.join(workspaceDir, 'seed.txt'), 'os-seed\n');

      const ctx = new Context();
      const fiber = ctx.plugin(dshNanocell, {
        cwd: workspaceDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        // Intentionally omit `os` to verify default `{ backend: 'auto' }`
      });
      await fiber;

      try {
        expect(ctx.nanocell.osSandboxEnabled).toBe(true);
        expect(ctx.nanocell.osSandboxAvailable).toBe(true);
        expect(buildNanocellPromptSection(ctx.nanocell)).toContain('OS Sandbox fallback');

        // 1. workspace-write: explicit `#!os` executes in native OS sandbox and syncs output back to workspace
        const osWrite = await (
          await ctx.shell.execute(
            ctx.shell.resolve({
              command: '#!os\ncat seed.txt && echo "from-os" > os-out.txt',
              sandboxPolicy: { mode: 'workspace-write', workspaceRoot: workspaceDir },
            })
          )
        ).result();
        expect(osWrite.exitCode, `stderr:\n${osWrite.stderr.text}`).toBe(0);
        expect(osWrite.stdout.text.trim()).toBe('os-seed');
        expect(fs.readFileSync(path.join(workspaceDir, 'os-out.txt'), 'utf8').trim()).toBe(
          'from-os'
        );

        // 2. read-only: OS Sandbox fallback strictly enforces per-call PolicyVfs (`workspaceReadOnly = true`)
        const osReadOnly = await (
          await ctx.shell.execute(
            ctx.shell.resolve({
              command: '#!os\necho "blocked" > ro-violation.txt',
              sandboxPolicy: { mode: 'read-only', workspaceRoot: workspaceDir },
            })
          )
        ).result();
        expect(osReadOnly.exitCode).not.toBe(0);
        expect(fs.existsSync(path.join(workspaceDir, 'ro-violation.txt'))).toBe(false);
      } finally {
        await fiber.dispose();
      }
    }
  );
});

describe('DSH E2E: multi-session concurrency & host access approval lifecycle', () => {
  it(
    'isolates concurrent sessions and drives the full /nanocell-access RPC approval -> upgrade -> revoke loop',
    { timeout: 60_000 },
    async () => {
      const base = makeTempDir('dsh-e2e-multi-');
      const wsA = path.join(base, 'ws-a');
      const wsB = path.join(base, 'ws-b');
      const outsideDir = path.join(base, 'outside-docs');
      fs.mkdirSync(wsA, { recursive: true });
      fs.mkdirSync(wsB, { recursive: true });
      fs.mkdirSync(outsideDir, { recursive: true });
      fs.writeFileSync(path.join(wsA, 'id.txt'), 'session-a\n');
      fs.writeFileSync(path.join(wsB, 'id.txt'), 'session-b\n');
      fs.writeFileSync(path.join(outsideDir, 'spec.md'), 'external-spec\n');
      fs.writeFileSync(path.join(outsideDir, '.env'), 'SECRET=top-secret\n');

      const sessionPolicies = new Map<string, SandboxExecutionPolicy>([
        ['sess-a', { mode: 'workspace-write', workspaceRoot: wsA, sessionId: 'sess-a' as SessionId }],
        ['sess-b', { mode: 'read-only', workspaceRoot: wsB, sessionId: 'sess-b' as SessionId }],
      ]);

      const ctx = new Context();
      ctx.provide('sessions' as never);
      ctx.set('sessions' as never, {
        get: (id: string) => (sessionPolicies.has(id) ? { id } : undefined),
        list: () => Array.from(sessionPolicies.keys()).map((id) => ({ id })),
      } as never);
      ctx.provide('sandboxPolicy' as never);
      ctx.set('sandboxPolicy' as never, {
        defaultMode: 'workspace-write' as SandboxMode,
        workspaceRoot: wsA,
        resolve: (opts?: { session?: { id?: string } }) =>
          (opts?.session?.id ? sessionPolicies.get(opts.session.id) : undefined) ?? {
            mode: 'workspace-write',
            workspaceRoot: wsA,
          },
      } as never);

      const fiber = ctx.plugin(dshNanocell, {
        cwd: wsA,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        os: false,
        browseHostRoot: true,
        hardDenyHostPaths: [path.join(outsideDir, '.env')],
      });
      await fiber;

      try {
        const policyA = sessionPolicies.get('sess-a')!;
        const policyB = sessionPolicies.get('sess-b')!;

        // 1. Concurrent shell + PTC runs across two sessions
        const [resA, resB, ptcA] = await Promise.all([
          (
            await ctx.shell.execute(
              ctx.shell.resolve({
                command: 'cat id.txt && echo ok > wrote-a.txt',
                sandboxPolicy: policyA,
              })
            )
          ).result(),
          (
            await ctx.shell.execute(
              ctx.shell.resolve({
                command: 'cat id.txt && (echo fail > wrote-b.txt 2>/dev/null; echo "rc=$?")',
                sandboxPolicy: policyB,
              })
            )
          ).result(),
          ctx.ptcRuntime.run(
            ctx.ptcRuntime.resolve({
              program: `
                import * as fs from 'node:fs';
                return fs.readFileSync('id.txt', 'utf8').trim();
              `,
              bindings: [],
              sandboxPolicy: policyA,
            })
          ),
        ]);

        expect(resA.exitCode).toBe(0);
        expect(resA.stdout.text.trim()).toBe('session-a');
        expect(fs.existsSync(path.join(wsA, 'wrote-a.txt'))).toBe(true);

        expect(resB.exitCode).toBe(0);
        expect(resB.stdout.text).toContain('session-b');
        expect(resB.stdout.text).not.toContain('rc=0');
        expect(fs.existsSync(path.join(wsB, 'wrote-b.txt'))).toBe(false);

        expect(ptcA.error).toBeUndefined();
        expect(ptcA.value).toBe('session-a');

        // 2. Session A attempts to read outsideDir under /host -> denied & queued in /nanocell-access
        const outsideHostPosix = `/host${fs.realpathSync(outsideDir).replace(/\\/g, '/')}`;
        const outsideGuestFile = `${outsideHostPosix}/spec.md`;
        const outsideGuestEnv = `${outsideHostPosix}/.env`;
        const outsideGuestNote = `${outsideHostPosix}/note.txt`;
        const deniedRead = await (
          await ctx.shell.execute(
            ctx.shell.resolve({
              command: `cat "${outsideGuestFile}"`,
              sandboxPolicy: policyA,
            })
          )
        ).result();
        expect(deniedRead.exitCode).not.toBe(0);
        expect(deniedRead.sandbox?.denied).toBe(true);

        const list1 = await ctx.nanocell.handleAccessRpc(
          NANOCELL_ACCESS_LIST,
          { sessionId: 'sess-a' },
          { principal: { kind: 'owner' } }
        );
        expect(list1.ok).toBe(true);
        const pending = (list1 as { ok: true; value: AccessListPayload }).value.pending;
        expect(pending.length).toBeGreaterThanOrEqual(1);
        const req = pending[0]!;

        // 3. Approve read-only -> read succeeds, write still denied, hard-denied .env still blocked
        const decideRes = await ctx.nanocell.handleAccessRpc(
          NANOCELL_ACCESS_DECIDE,
          { requestId: req.id, decision: 'allow-read' },
          { principal: { kind: 'owner' } }
        );
        expect(decideRes.ok).toBe(true);

        const readOk = await (
          await ctx.shell.execute(
            ctx.shell.resolve({ command: `cat "${outsideGuestFile}"`, sandboxPolicy: policyA })
          )
        ).result();
        expect(readOk.exitCode).toBe(0);
        expect(readOk.stdout.text.trim()).toBe('external-spec');

        const envBlocked = await (
          await ctx.shell.execute(
            ctx.shell.resolve({
              command: `cat "${outsideGuestEnv}"`,
              sandboxPolicy: policyA,
            })
          )
        ).result();
        expect(envBlocked.exitCode).not.toBe(0);

        const writeStillBlocked = await (
          await ctx.shell.execute(
            ctx.shell.resolve({
              command: `echo nope > "${outsideGuestNote}"`,
              sandboxPolicy: policyA,
            })
          )
        ).result();
        expect(writeStillBlocked.exitCode).not.toBe(0);

        // 4. Upgrade grant to write -> write succeeds and syncs to host
        const grantDir = req.grantDir;
        const setGrantRes = await ctx.nanocell.handleAccessRpc(
          NANOCELL_ACCESS_SET_GRANT,
          { sessionId: 'sess-a', grantDir, access: 'write' },
          { principal: { kind: 'owner' } }
        );
        expect(setGrantRes.ok).toBe(true);

        const writeOk = await (
          await ctx.shell.execute(
            ctx.shell.resolve({
              command: `echo approved-write > "${outsideGuestNote}"`,
              sandboxPolicy: policyA,
            })
          )
        ).result();
        expect(writeOk.exitCode).toBe(0);
        expect(fs.readFileSync(path.join(outsideDir, 'note.txt'), 'utf8').trim()).toBe(
          'approved-write'
        );

        // 5. Revoke grant -> read is blocked again
        const revokeRes = await ctx.nanocell.handleAccessRpc(
          NANOCELL_ACCESS_REVOKE,
          { sessionId: 'sess-a', grantDir },
          { principal: { kind: 'owner' } }
        );
        expect(revokeRes.ok).toBe(true);

        const readAfterRevoke = await (
          await ctx.shell.execute(
            ctx.shell.resolve({ command: `cat "${outsideGuestFile}"`, sandboxPolicy: policyA })
          )
        ).result();
        expect(readAfterRevoke.exitCode).not.toBe(0);
      } finally {
        await fiber.dispose();
      }
    }
  );
});

describe('DSH E2E: package artifacts & optional local dsh CLI smoke', () => {
  it('ships valid cordis.patch.yml, client bundle, and optionalDependencies for 0.3.0', () => {
    const pkgDir = path.resolve(import.meta.dirname, '..');
    const pkg = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8')) as {
      optionalDependencies?: Record<string, string>;
      dsh?: { bundle?: { patch?: string } };
    };
    expect(pkg.optionalDependencies?.['@nanocell/toolbox-office']).toBeDefined();
    expect(pkg.optionalDependencies?.['@nanocell/toolbox-typst']).toBeDefined();
    expect(pkg.optionalDependencies?.['@nanocell/runtime-wasm-os']).toBeDefined();

    const patchYml = fs.readFileSync(path.join(pkgDir, 'cordis.patch.yml'), 'utf8');
    expect(patchYml).toContain('id: fs-sandbox');
    expect(patchYml).toContain('id: bash-sandbox');
    expect(patchYml).toContain('id: ptc-runtime');
    expect(patchYml).toContain('@nanocell/dsh-nanocell');

    // Client bundle exists after build and has no Node.js runtime imports
    const clientBundle = path.join(pkgDir, 'dist/client.js');
    if (fs.existsSync(clientBundle)) {
      const code = fs.readFileSync(clientBundle, 'utf8');
      expect(code).not.toContain('node:fs');
      expect(code).not.toContain('@nanocell/native');
    }
  });

  const dshCheck = spawnSync('dsh', ['--version'], { encoding: 'utf8' });
  it.skipIf(dshCheck.status !== 0)('detects compatible local dsh CLI installation', () => {
    expect(dshCheck.stdout.trim()).toMatch(/^0\.[34]\./);
  });
});

describe('DSH E2E: WASI ToolPacks Settings auto-scan, bilingual metadata & live toggle', () => {
  it(
    'auto-scans official & custom local ToolPacks with ZH/EN descriptions and enforces owner RPC',
    { timeout: 30_000 },
    async () => {
      const base = makeTempDir('dsh-e2e-tb-scan-');
      const workspaceDir = path.join(base, 'ws');
      const scanDir = path.join(base, 'custom-packs');
      const acmeDir = path.join(scanDir, 'acme-pack');
      fs.mkdirSync(workspaceDir, { recursive: true });
      fs.mkdirSync(acmeDir, { recursive: true });
      fs.writeFileSync(
        path.join(acmeDir, 'nanocell-toolbox.toml'),
        [
          'schema_version = 1',
          'id = "acme-finance"',
          'name = "acme-finance-pack"',
          'version = "1.2.0"',
          'abi = "wasip3"',
          'title = "Acme Finance Tools"',
          'title_zh = "Acme 财务工具包"',
          'description = "Reconcile invoices and ledgers inside Nanocell."',
          'description_zh = "在 Nanocell 沙箱内进行发票与账本核对。"',
          '',
          '[[components]]',
          'id = "ledger"',
          'wasm = "wasm/ledger.wasm"',
          'commands = ["ledger"]',
        ].join('\n')
      );

      const ctx = new Context();
      const fiber = ctx.plugin(dshNanocell, {
        cwd: workspaceDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        os: false,
        toolboxScanDirs: [scanDir],
      });
      await fiber;

      try {
        // Non-owner RPC is denied
        const forbidden = await ctx.nanocell.handleToolboxesRpc(
          NANOCELL_TOOLBOXES_LIST,
          {},
          { principal: { kind: 'guest' } }
        );
        expect(forbidden.ok).toBe(false);
        if (!forbidden.ok) {
          expect(forbidden.error.code).toBe('nanocell/forbidden');
        }

        // Owner list returns auto-scanned official packs + custom local pack with bilingual copy
        const listRes = await ctx.nanocell.handleToolboxesRpc(
          NANOCELL_TOOLBOXES_LIST,
          {},
          { principal: { kind: 'owner' } }
        );
        expect(listRes.ok).toBe(true);
        const toolboxes = (listRes as { ok: true; value: ToolboxesListPayload }).value.toolboxes;

        const office = toolboxes.find((tb) => tb.id === 'office');
        const typst = toolboxes.find((tb) => tb.id === 'typst');
        const acme = toolboxes.find((tb) => tb.id === 'acme-finance');

        expect(office).toBeDefined();
        expect(office?.enabled).toBe(false);
        expect(office?.title.en).toContain('Office');
        expect(office?.title.zh).toContain('办公');
        expect(office?.description.zh).toContain('Rust');
        expect(office?.presets).toContain('media');

        expect(typst).toBeDefined();
        expect(typst?.enabled).toBe(false);
        expect(typst?.title.zh).toContain('Typst');
        expect(typst?.description.zh).toContain('排版');

        expect(acme).toBeDefined();
        expect(acme?.origin).toBe('user-dir');
        expect(acme?.available).toBe(false);
        expect(acme?.missingWasm).toEqual(['wasm/ledger.wasm']);
        expect(acme?.title).toEqual({ en: 'Acme Finance Tools', zh: 'Acme 财务工具包' });
        expect(acme?.description).toEqual({
          en: 'Reconcile invoices and ledgers inside Nanocell.',
          zh: '在 Nanocell 沙箱内进行发票与账本核对。',
        });

        // Attempting to enable a pack with missing WASM fails cleanly
        const enableMissing = await ctx.nanocell.handleToolboxesRpc(
          NANOCELL_TOOLBOXES_SET_ENABLED,
          { id: 'acme-finance', enabled: true },
          { principal: { kind: 'owner' } }
        );
        expect(enableMissing.ok).toBe(false);
        if (!enableMissing.ok) {
          expect(enableMissing.error.code).toBe('nanocell/toolbox-unavailable');
        }
      } finally {
        await fiber.dispose();
      }
    }
  );

  it.skipIf(!HAS_OFFICE_WASM)(
    'toggles office ToolPack live on an active cell without restart and persists across hot-reload',
    { timeout: 60_000 },
    async () => {
      const base = makeTempDir('dsh-e2e-tb-live-');
      const workspaceDir = path.join(base, 'ws');
      const statePath = path.join(base, 'toolboxes-state.json');
      fs.mkdirSync(workspaceDir, { recursive: true });
      fs.writeFileSync(path.join(workspaceDir, 'data.csv'), 'k,v\na,10\nb,20\n');

      const ctx = new Context();
      const fiber1 = ctx.plugin(dshNanocell, {
        cwd: workspaceDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        os: false,
        toolboxesStatePath: statePath,
      });
      await fiber1;

      try {
        // Materialize cell first and seed a /tmp marker to prove live toggling preserves cell state
        const before = await (
          await ctx.shell.execute(
            ctx.shell.resolve({ command: 'echo keep-me > /tmp/tb-live.txt && which chart || echo no-chart' })
          )
        ).result();
        expect(before.stdout.text).toContain('no-chart');

        // Enable `office` with preset `media` via Settings RPC -> works immediately on the SAME live cell
        const onRes = await ctx.nanocell.handleToolboxesRpc(
          NANOCELL_TOOLBOXES_SET_ENABLED,
          { id: 'office', enabled: true, preset: 'media' },
          { principal: { kind: 'owner' } }
        );
        expect(onRes.ok).toBe(true);
        expect(buildNanocellPromptSection(ctx.nanocell)).toContain('office');

        const afterOn = await (
          await ctx.shell.execute(
            ctx.shell.resolve({
              command: 'cat /tmp/tb-live.txt && chart bar data.csv -o live.svg && test -s live.svg && echo live-on-ok',
            })
          )
        ).result();
        expect(afterOn.exitCode, `stderr:\n${afterOn.stderr.text}`).toBe(0);
        expect(afterOn.stdout.text).toContain('keep-me');
        expect(afterOn.stdout.text).toContain('live-on-ok');

        // Disable `office` live -> command disappears immediately while /tmp survives
        const offRes = await ctx.nanocell.handleToolboxesRpc(
          NANOCELL_TOOLBOXES_SET_ENABLED,
          { id: 'office', enabled: false },
          { principal: { kind: 'owner' } }
        );
        expect(offRes.ok).toBe(true);

        const afterOff = await (
          await ctx.shell.execute(
            ctx.shell.resolve({ command: 'cat /tmp/tb-live.txt && (which chart || echo chart-gone)' })
          )
        ).result();
        expect(afterOff.stdout.text).toContain('keep-me');
        expect(afterOff.stdout.text).toContain('chart-gone');

        // Re-enable before hot-reload so we verify disk persistence
        const reOn = await ctx.nanocell.handleToolboxesRpc(
          NANOCELL_TOOLBOXES_SET_ENABLED,
          { id: 'office', enabled: true, preset: 'media' },
          { principal: { kind: 'owner' } }
        );
        expect(reOn.ok).toBe(true);
        expect(fs.existsSync(statePath)).toBe(true);
      } finally {
        await fiber1.dispose();
      }

      // Hot-reload plugin with same `toolboxesStatePath` -> office stays enabled automatically!
      const fiber2 = ctx.plugin(dshNanocell, {
        cwd: workspaceDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        os: false,
        toolboxesStatePath: statePath,
      });
      await fiber2;

      try {
        const persisted = ctx.nanocell.listScannedToolboxes().find((t) => t.id === 'office');
        expect(persisted?.enabled).toBe(true);
        expect(persisted?.activePreset).toBe('media');

        const sh = await (
          await ctx.shell.execute(
            ctx.shell.resolve({ command: 'chart bar data.csv -o persisted.svg && test -s persisted.svg && echo persisted-ok' })
          )
        ).result();
        expect(sh.exitCode, `stderr:\n${sh.stderr.text}`).toBe(0);
        expect(sh.stdout.text.trim()).toBe('persisted-ok');
      } finally {
        await fiber2.dispose();
      }
    }
  );

  it(
    'registers bilingual plugins.bundle.config in DSH Plugin Settings page and drives ToolboxesClientStore via RPC',
    { timeout: 30_000 },
    async () => {
      const workspaceDir = makeTempDir('dsh-e2e-tb-client-');
      const hostCtx = new Context();
      const hostFiber = hostCtx.plugin(dshNanocell, {
        cwd: workspaceDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        os: false,
      });
      await hostFiber;

      try {
        // Wire a mock browser client Context directly to `hostCtx.nanocell.handleToolboxesRpc`
        const registeredSlots: Array<{ name: string; key?: string; id?: string; label?: () => string }> = [];
        let currentLang: 'en' | 'zh' = 'zh';
        const dicts: Record<string, Record<string, Record<string, string>>> = {};

        const clientConnection: dshClient.ClientRpcConnection = {
          state: {
            getSnapshot: () => 'connected',
            subscribe: () => () => {},
          },
          rpc: {
            call: async (channel, method, payload) => {
              if (channel === '/nanocell-toolboxes') {
                return hostCtx.nanocell.handleToolboxesRpc(method, payload, {
                  principal: { kind: 'owner' },
                }) as never;
              }
              return hostCtx.nanocell.handleAccessRpc(method, payload, {
                principal: { kind: 'owner' },
              }) as never;
            },
          },
        };

        const clientCtx = new Context();
        clientCtx.provide('connection' as never);
        clientCtx.set('connection' as never, clientConnection as never);
        clientCtx.provide('locale' as never);
        clientCtx.set('locale' as never, {
          register: (ns: string, d: Record<string, Record<string, string>>) => {
            dicts[ns] = d;
            return () => {
              delete dicts[ns];
            };
          },
          bind: (ns: string) => (key: string) => dicts[ns]?.[currentLang]?.[key] ?? key,
        } as never);
        clientCtx.provide('sidebarRight' as never);
        clientCtx.set('sidebarRight' as never, {
          mounted: { getSnapshot: () => undefined, subscribe: () => () => {} },
          isExpanded: () => false,
          active: () => undefined,
          openTabIn: () => {},
        } as never);
        clientCtx.provide('sidebarRightTabs' as never);
        clientCtx.set('sidebarRightTabs' as never, {
          register: () => () => {},
        } as never);
        clientCtx.provide('slots' as never);
        clientCtx.set('slots' as never, {
          inject: (_name: string, cb: () => () => void) => cb(),
          register: (meta: { name: string; key?: string; id?: string; label?: () => string }) => {
            registeredSlots.push(meta);
            return () => {
              const idx = registeredSlots.indexOf(meta);
              if (idx >= 0) registeredSlots.splice(idx, 1);
            };
          },
        } as never);

        const clientFiber = clientCtx.plugin(dshClient.dshNanocellClient as never);
        await clientFiber;

        // Migrated to DSH's unified Plugin Settings page (`plugins.bundle.config` keyed by package name)
        const pluginConfigSlot = registeredSlots.find(
          (s) =>
            s.name === dshClient.NANOCELL_PLUGIN_CONFIG_SLOT &&
            s.key === dshClient.NANOCELL_PANEL_ID
        );
        expect(pluginConfigSlot).toBeDefined();
        // Legacy global Settings dialog slots are no longer registered
        expect(registeredSlots.some((s) => s.name === 'settings.section')).toBe(false);
        expect(registeredSlots.some((s) => s.name === 'settings.section.icon')).toBe(false);

        // Exercise ToolboxesClientStore directly against host RPC
        const store = new dshClient.ToolboxesClientStore(clientConnection);
        const stop = store.start();
        await store.refresh();
        expect(store.getSnapshot().toolboxes.some((tb) => tb.id === 'office')).toBe(true);

        await store.rescan();
        const office = store.getSnapshot().toolboxes.find((tb) => tb.id === 'office')!;
        const zhT = dshClient.createFallbackTranslate('zh');
        const enT = dshClient.createFallbackTranslate('en');
        expect(dshClient.pickBilingualText(office.title, zhT)).toContain('办公');
        expect(dshClient.pickBilingualText(office.title, enT)).toContain('Office');
        expect(dshClient.pickBilingualText(office.description, zhT)).toContain('WASI');
        expect(dshClient.pickBilingualText(office.description, enT)).toContain('WASI');
        expect(dshClient.formatToolboxBytes(1536 * 1024)).toBe('1.5 MB');

        if (HAS_OFFICE_WASM) {
          expect(await store.setEnabled('office', true, 'data')).toBe(true);
          expect(store.getSnapshot().toolboxes.find((tb) => tb.id === 'office')?.enabled).toBe(
            true
          );
          expect(store.getSnapshot().toolboxes.find((tb) => tb.id === 'office')?.activePreset).toBe(
            'data'
          );
        }

        stop();
        await clientFiber.dispose();
        expect(
          registeredSlots.some(
            (s) =>
              s.name === dshClient.NANOCELL_PLUGIN_CONFIG_SLOT &&
              s.key === dshClient.NANOCELL_PANEL_ID
          )
        ).toBe(false);
      } finally {
        await hostFiber.dispose();
      }
    }
  );
});

describe('DSH v0.4.0-alpha.1 compatibility', () => {
  it('ships v0.4.0-alpha.1 manifest compatibility metadata and disables pwsh-sandbox on Windows', () => {
    const pkgPath = path.join(REPO_ROOT, 'harnesses/dsh/package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
      engines?: { dsh?: string };
      dsh?: { client?: { inject?: string[] } };
      peerDependencies?: Record<string, string>;
    };
    expect(pkg.engines?.dsh).toBe('^0.4.0-alpha.1');
    expect(pkg.peerDependencies?.['@deepseek-ai/dsh-fs']).toBe('^0.4.0-alpha.1');
    expect(pkg.peerDependencies?.['@deepseek-ai/dsh-shell']).toBe('^0.4.0-alpha.1');
    expect(pkg.peerDependencies?.['@deepseek-ai/dsh-ptc-runtime']).toBe('^0.4.0-alpha.1');
    expect(pkg.peerDependencies?.['@deepseek-ai/cordis']).toBe('~4.2.2-alpha.3');
    expect(pkg.dsh?.client?.inject).toContain('@deepseek-ai/dsh-client-ui-plugin-manager');
    expect(pkg.dsh?.client?.inject).not.toContain('@deepseek-ai/dsh-client-ui-settings');

    const patchText = fs.readFileSync(
      path.join(REPO_ROOT, 'harnesses/dsh/cordis.patch.yml'),
      'utf8'
    );
    expect(patchText).toMatch(/- id: fs-sandbox\s+disabled: true/);
    expect(patchText).toMatch(/- id: bash-sandbox\s+disabled: true/);
    expect(patchText).toMatch(/- id: pwsh-sandbox\s+disabled: true/);
    expect(patchText).toMatch(/- id: ptc-runtime\s+disabled: true/);
  });

  it('registers nanocell_request_host_access with valid DSH v0.4 JSON Schema parameters & output', async () => {
    const workspaceDir = makeTempDir('dsh-v04-tool-schema-');
    const outsideDir = makeTempDir('dsh-v04-outside-');
    const ctx = new Context();
    const fakeTools = createFakeToolRegistry();
    ctx.provide('tools' as never);
    ctx.set('tools' as never, fakeTools.service as never);

    const fiber = ctx.plugin(dshNanocell, {
      cwd: workspaceDir,
      mountDshHome: false,
      mountAgentsHome: false,
      mountDshSkills: false,
      os: false,
      onAccessRequest: async () => 'allow-read',
    });
    await fiber;

    try {
      const def = fakeTools.registered.get('nanocell_request_host_access') as
        | ToolDefinition
        | undefined;
      expect(def).toBeDefined();
      expect(() => assertObjectJsonSchema(def!.parameters)).not.toThrow();
      expect(() => assertSupportedJsonSchema(def!.output.schema)).not.toThrow();
      expect(
        validateJsonSchemaValue(def!.parameters as never, {
          path: outsideDir,
          access: 'read',
          reason: 'Inspect specification',
        })
      ).toEqual([]);

      const output = await def!.execute(
        { path: outsideDir, access: 'read', reason: 'Inspect specification' },
        { agent: { session: { id: 'sess-schema' } } } as never
      );
      expect(validateJsonSchemaValue(def!.output.schema, output)).toEqual([]);
      const rendered = def!.output.render({}, output as never);
      expect(rendered).toHaveLength(1);
      expect(rendered[0]?.type).toBe('text');
      const parsed = JSON.parse((rendered[0] as { text: string }).text) as {
        granted: boolean;
        grantedAccess: string;
      };
      expect(parsed.granted).toBe(true);
      expect(parsed.grantedAccess).toBe('read');
    } finally {
      await fiber.dispose();
    }
  });

  it(
    'supports multi-directory workspaces (additionalWritableRoots) across workspace-write, read-only, upgrade, and dynamic removal',
    { timeout: 30_000 },
    async () => {
      const dirA = makeTempDir('dsh-v04-multidir-a-');
      const dirB = makeTempDir('dsh-v04-multidir-b-');
      fs.writeFileSync(path.join(dirA, 'main.txt'), 'from-a\n');
      fs.writeFileSync(path.join(dirB, 'extra.txt'), 'from-b\n');

      const sessionId = 'sess-multidir' as SessionId;
      let currentMode: SandboxMode = 'workspace-write';
      let currentAdditionalRoots: string[] | undefined = [dirB];

      const session = { id: sessionId, header: { cwd: dirA } };
      const ctx = new Context();
      ctx.provide('sessions' as never);
      ctx.set('sessions' as never, {
        get: (id: string) => (id === sessionId ? session : undefined),
        list: () => [session],
      } as never);
      ctx.provide('sandboxPolicy' as never);
      ctx.set('sandboxPolicy' as never, {
        defaultMode: 'workspace-write',
        workspaceRoot: dirA,
        resolve: (): SandboxExecutionPolicy => ({
          mode: currentMode,
          workspaceRoot: dirA,
          sessionId,
          ...(currentAdditionalRoots && currentAdditionalRoots.length > 0
            ? { additionalWritableRoots: currentAdditionalRoots }
            : {}),
        }),
      } as never);

      const fiber = ctx.plugin(dshNanocell, {
        cwd: dirA,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        browseHostRoot: true,
        os: false,
      });
      await fiber;

      try {
        // 1. In workspace-write: resolve path inside dirB WITHOUT cwd -> routes to session cell, rw without approval
        const extraTarget = await ctx.fs.resolve(path.join(dirB, 'extra.txt'));
        expect(await ctx.fs.readText(extraTarget)).toBe('from-b\n');
        await ctx.fs.writeText(extraTarget, 'updated-b\n');
        expect(fs.readFileSync(path.join(dirB, 'extra.txt'), 'utf8')).toBe('updated-b\n');
        expect(ctx.nanocell.accessGrants.snapshot(sessionId).pending).toHaveLength(0);

        const mountsRw = ctx.nanocell.listAccessibleMounts(sessionId);
        expect(
          mountsRw.some(
            (m) =>
              m.kind === 'extra-host' &&
              m.hostDir === fs.realpathSync(dirB) &&
              m.access === 'rw'
          )
        ).toBe(true);
        expect(
          buildNanocellRuntimeContext(ctx.nanocell, { session: { id: sessionId } })
        ).toContain(`Additional workspace dirs (rw): ${dirB}`);

        // 2. Switch to read-only: dirB stays readable without host-access approval, writes are denied
        currentMode = 'read-only';
        expect(await ctx.fs.readText(extraTarget)).toBe('updated-b\n');
        await expect(ctx.fs.writeText(extraTarget, 'blocked-ro\n')).rejects.toMatchObject({
          code: 'FS_SANDBOX_DENIED',
        });
        const shReadRo = await (
          await ctx.shell.execute(
            ctx.shell.resolve({
              command: `cat ${JSON.stringify(path.join(dirB, 'extra.txt'))}`,
              sandboxPolicy: {
                mode: 'read-only',
                workspaceRoot: dirA,
                sessionId,
                additionalWritableRoots: [dirB],
              },
            })
          )
        ).result();
        expect(shReadRo.exitCode).toBe(0);
        expect(shReadRo.stdout.text).toBe('updated-b\n');
        expect(ctx.nanocell.accessGrants.snapshot(sessionId).pending).toHaveLength(0);

        // 3. Switch back to workspace-write: dirB is writable again
        currentMode = 'workspace-write';
        await ctx.fs.writeText(extraTarget, 'rewritten-b\n');
        expect(fs.readFileSync(path.join(dirB, 'extra.txt'), 'utf8')).toBe('rewritten-b\n');

        // 4. Remove dirB from workspace environment mid-session: dynamically unmounts and requires approval again
        currentAdditionalRoots = undefined;
        const removedTarget = await ctx.fs.resolve(path.join(dirB, 'extra.txt'));
        await expect(ctx.fs.readText(removedTarget)).rejects.toMatchObject({
          code: 'FS_SANDBOX_DENIED',
        });
      } finally {
        await fiber.dispose();
      }
    }
  );

  it(
    'interrupts running Core/OS Sandbox commands via AbortSignal (Stop button) and kill(), and records execution timing events',
    { timeout: 30_000 },
    async () => {
      const workspaceDir = makeTempDir('dsh-stop-timing-');
      const ctx = new Context();
      const timings: NanocellExecTimingEvent[] = [];
      ctx.on(NANOCELL_EXEC_TIMING_EVENT, (ev) => {
        timings.push(ev);
      });

      const fiber = ctx.plugin(dshNanocell, {
        cwd: workspaceDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        os: HAS_NATIVE_OS_SANDBOX ? { backend: 'native', network: false } : false,
      });
      await fiber;

      try {
        // Warm up Core Sandbox so AOT compilation does not skew abort timing
        const warmup = await (
          await ctx.shell.execute(ctx.shell.resolve({ command: 'echo ready' }))
        ).result();
        expect(warmup.exitCode).toBe(0);

        // 1. Stop button (AbortSignal) interrupts Core Sandbox sleep promptly
        const coreAc = new AbortController();
        const tCoreStart = performance.now();
        const coreProc = await ctx.shell.execute(
          ctx.shell.resolve({ command: 'sleep 30', signal: coreAc.signal })
        );
        setTimeout(() => coreAc.abort(new Error('stop button')), 120);
        const coreRes = await coreProc.result();
        const coreElapsed = performance.now() - tCoreStart;
        expect(coreRes.aborted).toBe(true);
        expect(coreRes.timedOut).toBe(false);
        expect(coreRes.signal).toBe('SIGKILL');
        expect(coreElapsed).toBeLessThan(3_000);

        // 2. proc.kill() interrupts a running command promptly
        const killProc = await ctx.shell.execute(ctx.shell.resolve({ command: 'sleep 30' }));
        const tKillStart = performance.now();
        setTimeout(() => {
          killProc.kill();
        }, 120);
        const killRes = await killProc.result();
        expect(killRes.signal).toBe('SIGKILL');
        expect(performance.now() - tKillStart).toBeLessThan(3_000);

        // 3. Stop button interrupts OS Sandbox command (even with background grandchild)
        if (HAS_NATIVE_OS_SANDBOX) {
          const canRunSeatbelt =
            process.platform !== 'darwin' ||
            spawnSync('/usr/bin/sandbox-exec', ['-p', '(version 1)(allow default)', '/usr/bin/true'], {
              stdio: 'ignore',
              timeout: 5000,
            }).status === 0;
          if (canRunSeatbelt) {
            const osAc = new AbortController();
            const tOsStart = performance.now();
            const osProc = await ctx.shell.execute(
              ctx.shell.resolve({ command: '#!os\n(sleep 30 &) ; sleep 30', signal: osAc.signal })
            );
            setTimeout(() => osAc.abort(new Error('stop os')), 150);
            const osRes = await osProc.result();
            expect(osRes.aborted).toBe(true);
            expect(osRes.signal).toBe('SIGKILL');
            expect(performance.now() - tOsStart).toBeLessThan(3_000);
          }
        }

        // 4. PTC execution also emits timing telemetry
        const ptcRes = await ctx.ptcRuntime.run(
          ctx.ptcRuntime.resolve({
            program: 'return 40 + 2;',
            bindings: [],
          })
        );
        expect(ptcRes.error).toBeUndefined();
        expect(ptcRes.value).toBe(42);

        // 5. Verify Cordis event stream + ring buffer captured completed, aborted, killed, and ptc entries
        const recent = ctx.nanocell.listRecentTimings();
        expect(recent.length).toBeGreaterThanOrEqual(4);
        expect(timings.length).toBe(recent.length);
        expect(recent.some((e) => e.kind === 'shell' && e.status === 'completed')).toBe(true);
        expect(recent.some((e) => e.kind === 'shell' && e.status === 'aborted')).toBe(true);
        expect(recent.some((e) => e.kind === 'shell' && e.status === 'killed')).toBe(true);
        expect(recent.some((e) => e.kind === 'ptc' && e.status === 'completed')).toBe(true);
        for (const entry of recent) {
          expect(entry.totalMs).toBeGreaterThanOrEqual(0);
          expect(entry.commandPreview.length).toBeGreaterThan(0);
        }
      } finally {
        await fiber.dispose();
      }
    }
  );
});

describe('DSH E2E: Host Access folder tree subdirectory browsing & direct grants', () => {
  it(
    'lists host subdirectories via /nanocell-access list-dirs, merges into compact tree, and enforces direct RO/RW/revoke grants',
    { timeout: 30_000 },
    async () => {
      const base = makeTempDir('dsh-e2e-subdirs-');
      const wsDir = path.join(base, 'workspace');
      const docsDir = path.join(base, 'docs');
      const reportsDir = path.join(docsDir, 'reports');
      const q4Dir = path.join(reportsDir, 'q4');
      const hiddenDir = path.join(docsDir, '.hidden');
      const secretDir = path.join(docsDir, 'secrets');
      fs.mkdirSync(wsDir, { recursive: true });
      fs.mkdirSync(q4Dir, { recursive: true });
      fs.mkdirSync(hiddenDir, { recursive: true });
      fs.mkdirSync(secretDir, { recursive: true });
      fs.writeFileSync(path.join(reportsDir, 'summary.txt'), 'reports-summary\n');
      fs.writeFileSync(path.join(q4Dir, 'numbers.txt'), 'q4-revenue=100\n');
      fs.writeFileSync(path.join(secretDir, 'key.txt'), 'top-secret\n');

      const sessionId = 'sess-subdirs' as SessionId;
      const ctx = new Context();
      ctx.provide('sessions' as never);
      ctx.set('sessions' as never, {
        get: (id: string) => (id === sessionId ? { id, header: { cwd: wsDir } } : undefined),
        list: () => [{ id: sessionId, header: { cwd: wsDir } }],
      } as never);
      ctx.provide('sandboxPolicy' as never);
      ctx.set('sandboxPolicy' as never, {
        defaultMode: 'workspace-write',
        workspaceRoot: wsDir,
        resolve: (): SandboxExecutionPolicy => ({
          mode: 'workspace-write',
          workspaceRoot: wsDir,
          sessionId,
        }),
      } as never);

      const fiber = ctx.plugin(dshNanocell, {
        cwd: wsDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        browseHostRoot: true,
        hardDenyHostPaths: [secretDir],
        os: false,
      });
      await fiber;

      try {
        // 1. Non-owner is refused
        const deniedGuest = await ctx.nanocell.handleAccessRpc(
          NANOCELL_ACCESS_LIST_DIRS,
          { dir: docsDir },
          { principal: { kind: 'guest' } }
        );
        expect(deniedGuest.ok).toBe(false);

        // 2. Listing docsDir returns visible subdirs with hasChildren & hard-deny markers (dot-dir hidden by default)
        const listDefault = await ctx.nanocell.handleAccessRpc(
          NANOCELL_ACCESS_LIST_DIRS,
          { dir: docsDir },
          { principal: { kind: 'owner' } }
        );
        expect(listDefault.ok).toBe(true);
        const payloadDefault = (listDefault as { ok: true; value: AccessListDirsPayload }).value;
        expect(payloadDefault.truncated).toBe(false);
        expect(payloadDefault.entries.map((e) => e.name)).toEqual(['reports', 'secrets']);
        const reportsEntry = payloadDefault.entries.find((e) => e.name === 'reports')!;
        const secretsEntry = payloadDefault.entries.find((e) => e.name === 'secrets')!;
        expect(reportsEntry.hasChildren).toBe(true);
        expect(reportsEntry.denied).toBeUndefined();
        expect(secretsEntry.denied).toBe(true);
        expect(secretsEntry.hasChildren).toBe(false);

        // 3. Listing with includeHidden: true reveals `.hidden`
        const listHidden = await ctx.nanocell.handleAccessRpc(
          NANOCELL_ACCESS_LIST_DIRS,
          { dir: docsDir, includeHidden: true },
          { principal: { kind: 'owner' } }
        );
        expect(listHidden.ok).toBe(true);
        expect(
          (listHidden as { ok: true; value: AccessListDirsPayload }).value.entries.map((e) => e.name)
        ).toEqual(['.hidden', 'reports', 'secrets']);

        // 4. Listing inside a hard-denied directory is refused
        const listHardDenied = await ctx.nanocell.handleAccessRpc(
          NANOCELL_ACCESS_LIST_DIRS,
          { dir: secretDir },
          { principal: { kind: 'owner' } }
        );
        expect(listHardDenied.ok).toBe(false);
        if (!listHardDenied.ok) {
          expect(listHardDenied.error.code).toBe('nanocell/hard-denied');
        }

        // 5. Wire AccessClientStore -> listSubdirs -> buildCompactFolderTree -> direct setGrant(RO -> RW) -> revoke
        const clientConn: dshClient.ClientRpcConnection = {
          state: {
            getSnapshot: () => 'connected',
            subscribe: () => () => {},
          },
          rpc: {
            call: async (_channel, method, payload) =>
              ctx.nanocell.handleAccessRpc(method, payload, {
                principal: { kind: 'owner' },
              }) as never,
          },
        };
        const store = new dshClient.AccessClientStore(clientConn, { pollIntervalMs: 60_000 });
        const stop = store.start();
        try {
          store.setActiveSession(sessionId);
          await store.refresh(sessionId);

          const canonicalBase = fs.realpathSync(base);
          const baseEntries = await store.listSubdirs(canonicalBase);
          expect(baseEntries.map((e) => e.name)).toContain('docs');
          expect(baseEntries.map((e) => e.name)).toContain('workspace');

          const canonicalDocs = fs.realpathSync(docsDir);
          const docsEntries = await store.listSubdirs(canonicalDocs);
          expect(docsEntries.map((e) => e.name)).toEqual(['reports', 'secrets']);

          // Tree merges browsed subdirectories without duplicating workspace mount
          const tree = dshClient.buildCompactFolderTree(
            store.getSnapshot().snapshot.grants,
            store.getSnapshot().mounts,
            {
              [canonicalBase]: baseEntries,
              [canonicalDocs]: docsEntries,
            }
          );
          expect(tree.roots).toHaveLength(1);
          const baseNode = tree.roots[0]!;
          expect(baseNode.children.filter((c) => c.segments[0] === 'workspace')).toHaveLength(1);
          const docsNode = baseNode.children.find((c) => c.segments[0] === 'docs')!;
          expect(docsNode.browsed).toBe(true);
          expect(docsNode.children.map((c) => c.segments[0])).toEqual(['reports', 'secrets']);

          // Directly grant RO on browsed subdirectory `docs/reports`
          const canonicalReports = fs.realpathSync(reportsDir);
          expect(await store.setGrant(sessionId, canonicalReports, 'read')).toBe(true);

          const reportsTarget = await ctx.fs.resolve(path.join(reportsDir, 'summary.txt'));
          expect(await ctx.fs.readText(reportsTarget)).toBe('reports-summary\n');
          await expect(ctx.fs.writeText(reportsTarget, 'blocked-ro\n')).rejects.toMatchObject({
            code: 'FS_SANDBOX_DENIED',
          });

          // Upgrade subdirectory `docs/reports` to RW -> write succeeds and syncs to host
          expect(await store.setGrant(sessionId, canonicalReports, 'write')).toBe(true);
          await ctx.fs.writeText(reportsTarget, 'updated-via-tree\n');
          expect(fs.readFileSync(path.join(reportsDir, 'summary.txt'), 'utf8')).toBe(
            'updated-via-tree\n'
          );

          // Revoke subdirectory grant -> read is blocked again
          expect(await store.revoke(sessionId, canonicalReports)).toBe(true);
          await expect(ctx.fs.readText(reportsTarget)).rejects.toMatchObject({
            code: 'FS_SANDBOX_DENIED',
          });
        } finally {
          stop();
        }
      } finally {
        await fiber.dispose();
      }
    }
  );
});

describe('DSH E2E: read-only ctx.spillStore.root mount', () => {
  it(
    'mounts DSH ctx.spillStore.root read-only (readable via ctx.fs & bash, non-writable, hidden from Host Access tree)',
    { timeout: 30_000 },
    async () => {
      const base = makeTempDir('dsh-e2e-spill-mount-');
      const wsDir = path.join(base, 'ws');
      const spillRoot = path.join(base, 'dsh-spill-test');
      const spillFile = path.join(spillRoot, 'session-1', 'run_code.txt');
      fs.mkdirSync(wsDir, { recursive: true });
      fs.mkdirSync(path.dirname(spillFile), { recursive: true });
      fs.writeFileSync(spillFile, 'HEADER\nNEEDLE_FROM_SPILL\nFOOTER\n', 'utf8');

      const ctx = new Context();
      ctx.provide('spillStore' as never);
      ctx.set('spillStore' as never, { root: spillRoot } as never);

      const fiber = ctx.plugin(dshNanocell, {
        cwd: wsDir,
        mountDshHome: false,
        mountAgentsHome: false,
        mountDshSkills: false,
        browseHostRoot: true,
        os: false,
      });
      await fiber;

      try {
        const target = await ctx.fs.resolve(spillFile);
        expect(await ctx.fs.readText(target)).toBe('HEADER\nNEEDLE_FROM_SPILL\nFOOTER\n');

        const grepRes = await (
          await ctx.shell.execute(
            ctx.shell.resolve({ command: `grep -o "NEEDLE_FROM_SPILL" ${JSON.stringify(spillFile)}` })
          )
        ).result();
        expect(grepRes.exitCode, `stderr:\n${grepRes.stderr.text}`).toBe(0);
        expect(grepRes.stdout.text.trim()).toBe('NEEDLE_FROM_SPILL');

        await expect(ctx.fs.writeText(target, 'tamper')).rejects.toMatchObject({
          code: 'FS_SANDBOX_DENIED',
        });
        expect(ctx.nanocell.accessGrants.snapshot().pending).toHaveLength(0);

        const mounts = ctx.nanocell.listAccessibleMounts();
        expect(mounts.some((m) => m.hostDir === fs.realpathSync(spillRoot))).toBe(false);
      } finally {
        await fiber.dispose();
      }
    }
  );
});
