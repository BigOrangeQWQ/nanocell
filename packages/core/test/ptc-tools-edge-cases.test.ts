import { describe, expect, it } from 'vitest';
import { createNanocell, PtcReply } from '../src/index.js';

describe('PTC tools edge cases: multi-namespace, JSON/MCP formats, >50 disclosure, shell bridge, binary & concurrency', () => {
  it(
    'registers preset, default, MCP, OpenAI, and Anthropic JSON tools and routes disambiguated calls across JS, Python, and Bash',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      // 1. Preset tool
      cell.ptc.registerPreset({
        name: 'kv_echo',
        description: 'Echo structured key-value payload with cwd',
        parameters: {
          type: 'object',
          properties: {
            key: { type: 'string' },
            value: { type: 'object' },
          },
          required: ['key'],
        },
        execute: async (args: { key: string; value?: unknown }, req) => ({
          key: args.key,
          value: args.value ?? null,
          cwd: req.cwd,
          ns: req.namespace,
        }),
      });

      // 2. MCP server tools (`github`) including hyphenated tool name & `search` name collision
      cell.ptc.registerMcp(
        {
          server: 'github',
          description: 'GitHub repository and issue tools',
          tools: [
            {
              name: 'search',
              description: 'Search GitHub repositories',
              inputSchema: {
                type: 'object',
                properties: {
                  query: { type: 'string' },
                  limit: { type: 'integer' },
                },
                required: ['query'],
              },
              outputSchema: {
                type: 'object',
                properties: {
                  source: { type: 'string' },
                  hits: { type: 'array', items: { type: 'string' } },
                },
              },
            },
            {
              name: 'get-issue',
              description: 'Fetch a GitHub issue by number',
              inputSchema: {
                type: 'object',
                properties: {
                  owner: { type: 'string' },
                  number: { type: 'integer' },
                },
                required: ['owner', 'number'],
              },
            },
          ],
        },
        async (req) => {
          const a = req.args as Record<string, unknown>;
          if (req.name === 'search') {
            return { source: 'github', query: a.query, limit: a.limit ?? 5 };
          }
          if (req.name === 'get-issue') {
            return { source: 'github', issue: `${a.owner}#${a.number}` };
          }
          return PtcReply.error(`unknown github tool: ${req.name}`);
        }
      );

      // 3. OpenAI function tools JSON (`slack` namespace with colliding `search` tool)
      cell.ptc.registerJson(
        [
          {
            type: 'function',
            function: {
              name: 'search',
              description: 'Search Slack messages',
              parameters: {
                type: 'object',
                properties: {
                  query: { type: 'string' },
                  channel: { type: 'string' },
                },
                required: ['query'],
              },
            },
          },
          {
            type: 'function',
            function: {
              name: 'post_message',
              description: 'Post a Slack message',
              parameters: {
                type: 'object',
                properties: {
                  channel: { type: 'string' },
                  text: { type: 'string' },
                },
                required: ['channel', 'text'],
              },
            },
          },
        ],
        async (req) => {
          const a = req.args as Record<string, unknown>;
          return { source: 'slack', tool: req.name, args: a };
        },
        { defaultNamespace: 'slack', defaultNamespaceDescription: 'Slack workspace messaging' }
      );

      // 4. Anthropic `input_schema` JSON (`db` namespace) + hyphenated MCP namespace (`my-mcp`)
      cell.ptc.registerJson(
        {
          name: 'query_rows',
          description: 'Run a read-only SQL query',
          input_schema: {
            type: 'object',
            properties: {
              sql: { type: 'string' },
              params: { type: 'array', items: { type: 'string' } },
            },
            required: ['sql'],
          },
        },
        async (req) => {
          const a = req.args as { sql: string; params?: string[] };
          return { rows: [{ sql: a.sql, params: a.params ?? [] }] };
        },
        { defaultNamespace: 'db', defaultNamespaceDescription: 'Analytics database' }
      );
      cell.ptc.registerMcp(
        {
          server: 'my-mcp',
          description: 'Hyphenated MCP server',
          tools: [
            {
              name: 'ping',
              description: 'Ping hyphenated server',
              inputSchema: {
                type: 'object',
                properties: { msg: { type: 'string' } },
                required: ['msg'],
              },
            },
          ],
        },
        async (req) => ({ pong: (req.args as { msg?: string }).msg ?? '' })
      );

      // 5. CLI tool registered on `cell.registerTool` MUST remain isolated from `ptc`
      cell.registerTool('cli_only_cmd', async (req) => ({
        exitCode: 0,
        stdout: `cli:${req.args.join(',')}\n`,
        stderr: '',
      }));

      const snap = cell.snapshot('before-ptc-check');
      await cell.seedFiles({ '/work/nested/dir/info.txt': 'ok\n' });

      // Virtual ~/nanocell/tools stubs exist, are read-only, and are excluded from `cell.diff()`
      const toolsDir = cell.ptc.toolsDir;
      expect(cell.fs.exists(`${toolsDir}/index.d.ts`)).toBe(true);
      expect(cell.fs.exists(`${toolsDir}/__init__.pyi`)).toBe(true);
      expect(cell.fs.exists(`${toolsDir}/github.d.ts`)).toBe(true);
      expect(cell.fs.exists(`${toolsDir}/github.pyi`)).toBe(true);
      expect(cell.fs.exists(`${toolsDir}/slack.d.ts`)).toBe(true);
      expect(cell.fs.exists(`${toolsDir}/db.pyi`)).toBe(true);
      expect(cell.fs.readTextFile(`${toolsDir}/github.d.ts`)).toContain('search');
      expect(() => cell.fs.writeFile(`${toolsDir}/hack.txt`, 'nope')).toThrow();
      expect(cell.diff(snap.id).some((d) => d.path.startsWith(toolsDir))).toBe(false);

      // QuickJS: call preset, colliding namespaces (`github.search` vs `slack.search`),
      // hyphenated tool via bracket & `ptc.call`, Anthropic `db.query_rows`, Unicode args, and `ptc.list`
      const jsRes = await cell.execJs(
        `import ptc from 'ptc';
         const e = (await ptc.kv_echo({ key: '🚀中文', value: { nested: [1, true, null] } })).data;
         const gh = (await ptc.github.search({ query: 'nanocell', limit: 3 })).data;
         const sl = (await ptc.slack.search({ query: 'deploy', channel: '#ops' })).data;
         const iss = (await ptc.github['get-issue']({ owner: 'org', number: 77 })).data;
         const issEnv = await ptc.call('github.get-issue', { owner: 'org', number: 78 });
         const rows = (await ptc.db.query_rows({ sql: 'SELECT 1', params: ['p1'] })).data;
         const pongAlias = (await ptc.my_mcp.ping({ msg: 'alias' })).data;
         const pongBracket = (await ptc['my-mcp'].ping({ msg: 'bracket' })).data;
         const ghStub = ptc.list('github');
         const hasCliTool = 'cli_only_cmd' in ptc;
         return { e, gh, sl, iss, issEnv, rows, pongAlias, pongBracket, ghStubHasSearch: ghStub.includes('search'), hasCliTool };`,
        { cwd: '/work/nested/dir' }
      );
      expect(jsRes.exitCode, jsRes.error ?? jsRes.stderr).toBe(0);
      expect(jsRes.value).toEqual({
        e: {
          key: '🚀中文',
          value: { nested: [1, true, null] },
          cwd: '/work/nested/dir',
          ns: 'preset',
        },
        gh: { source: 'github', query: 'nanocell', limit: 3 },
        sl: { source: 'slack', tool: 'search', args: { query: 'deploy', channel: '#ops' } },
        iss: { source: 'github', issue: 'org#77' },
        issEnv: { ok: true, data: { source: 'github', issue: 'org#78' } },
        rows: { rows: [{ sql: 'SELECT 1', params: ['p1'] }] },
        pongAlias: { pong: 'alias' },
        pongBracket: { pong: 'bracket' },
        ghStubHasSearch: true,
        hasCliTool: false,
      });

      // Monty Python: positional args, keyword args, single dict arg, `ptc.call`, hyphenated ns alias, `ptc.list`, `ptc.all`
      expect(cell.fs.readTextFile(`${toolsDir}/github.pyi`)).toContain('ptc.call("github.get-issue"');
      const pyRes = await cell.execPy(
        `import ptc
e = (await ptc.kv_echo('py_key', {'a': 1}))['data']
gh = (await ptc.github.search(query='wasi', limit=2))['data']
sl = (await ptc.slack.search({'query': 'alert', 'channel': '#dev'}))['data']
iss_env = await ptc.call('github.get-issue', {'owner': 'acme', 'number': 10})
pong = (await ptc.my_mcp.ping('py-hyphen'))['data']
rows = (await ptc.db.query_rows('SELECT 2', ['x']))['data']
listing = ptc.list('slack')
all_doc = ptc.all()
(e, gh, sl, iss_env, pong, rows, 'post_message' in listing, 'github' in all_doc and 'db' in all_doc)`,
        { cwd: '/work/nested/dir' }
      );
      expect(pyRes.exitCode, pyRes.error ?? pyRes.stderr).toBe(0);
      expect(pyRes.value).toEqual([
        { key: 'py_key', value: { a: 1 }, cwd: '/work/nested/dir', ns: 'preset' },
        { source: 'github', query: 'wasi', limit: 2 },
        { source: 'slack', tool: 'search', args: { query: 'alert', channel: '#dev' } },
        { ok: true, data: { source: 'github', issue: 'acme#10' } },
        { pong: 'py-hyphen' },
        { rows: [{ sql: 'SELECT 2', params: ['x'] }] },
        true,
        true,
      ]);

      // Bash -> interpreter bridge (`python3` and `node` inside a pipeline calling PTC tools from nested cwd!)
      const bashBridge = await cell.exec(
        `cd /work/nested/dir
         python3 -c 'import json, ptc; print(json.dumps((await ptc.github.search(query="pipe", limit=1))["data"]))' \\
           | node -e 'const d = JSON.parse(stdin); const s = (await ptc.slack.post_message({ channel: "#ci", text: d.source + ":" + d.query })).data; console.log(JSON.stringify(s));' \\
           | jq -r '.args.text'`,
        { runtime: 'bash' }
      );
      expect(bashBridge.exitCode, bashBridge.stderr).toBe(0);
      expect(bashBridge.stdout.trim()).toBe('github:pipe');

      // CLI tool works in Bash and audit separates `ptc.call` vs `tool.call`
      const cliRes = await cell.exec(`cli_only_cmd a b`, { runtime: 'bash' });
      expect(cliRes.exitCode).toBe(0);
      expect(cliRes.stdout.trim()).toBe('cli:a,b');

      const ptcAudits = cell.audit.byKind('ptc.call');
      const toolAudits = cell.audit.byKind('tool.call');
      expect(ptcAudits.length).toBeGreaterThanOrEqual(14);
      expect(toolAudits.length).toBe(1);
    }
  );

  it(
    'enforces >50 progressive disclosure, hot-namespace ranking, dynamic register/unregister, binary NUL roundtrip, and error recovery',
    { timeout: 60_000 },
    async () => {
      let inFlight = 0;
      let maxObserved = 0;

      await using cell = createNanocell({
        os: false,
        limits: { maxConcurrentPtc: 3 },
      });

      // Register 2 preset tools + 60 tools across 6 namespaces (10 per namespace => 62 total > 50 threshold!)
      cell.ptc.registerPreset([
        {
          name: 'binary_xor',
          description: 'XOR binary payload with mask byte',
          returnsBinary: true,
          parameters: {
            type: 'object',
            properties: {
              mask: { type: 'integer' },
            },
            required: ['mask'],
          },
          execute: async (args: { mask: number }, req) => {
            const input = req.binaryInput ?? new Uint8Array();
            const out = new Uint8Array(input.length);
            for (let i = 0; i < input.length; i++) {
              out[i] = input[i]! ^ (args.mask & 0xff);
            }
            return PtcReply.binary(out, 'application/octet-stream');
          },
        },
        {
          name: 'flaky_op',
          description: 'Fails when fail=true, otherwise sleeps briefly to test concurrency',
          parameters: {
            type: 'object',
            properties: {
              id: { type: 'integer' },
              fail: { type: 'boolean' },
            },
            required: ['id'],
          },
          execute: async (args: { id: number; fail?: boolean }) => {
            if (args.fail) {
              throw new Error(`boom-${args.id}`);
            }
            inFlight += 1;
            maxObserved = Math.max(maxObserved, inFlight);
            await new Promise((r) => setTimeout(r, 15));
            inFlight -= 1;
            return { ok: args.id };
          },
        },
      ]);

      for (const ns of ['alpha', 'beta', 'gamma', 'delta', 'epsilon', 'zeta']) {
        const defs = Array.from({ length: 10 }, (_, idx) => ({
          name: `op_${idx}`,
          namespace: ns,
          namespaceDescription: `Namespace ${ns} operations`,
          description: `Run ${ns} operation #${idx}`,
          parameters: {
            type: 'object' as const,
            properties: { n: { type: 'integer' as const } },
            required: ['n'] as const,
          },
          execute: async (args: { n: number }) => ({ ns, idx, n: args.n }),
        }));
        for (const def of defs) {
          cell.ptc.register(def);
        }
      }

      // 1. Progressive disclosure (> 16 tools): uncalled namespaces appear in compact directory, preset is expanded
      const coldAll = cell.ptc.all('ts');
      expect(coldAll).toContain('binary_xor');
      expect(coldAll).toContain('flaky_op');
      expect(coldAll).toContain('// - zeta (10 tools):');
      expect(coldAll).toContain('~/nanocell/tools/zeta.d.ts');
      expect(coldAll).not.toContain('function op_9(');
      expect(coldAll).not.toContain('op_9');

      // 2. Calling tools in `zeta` promotes `zeta` into expanded section of `ptc.all()`
      const warmRes = await cell.execJs(`
        await ptc.zeta.op_0({ n: 1 });
        await ptc.zeta.op_1({ n: 2 });
        await ptc.zeta.op_0({ n: 3 });
        return ptc.all();
      `);
      expect(warmRes.exitCode, warmRes.error ?? warmRes.stderr).toBe(0);
      expect(String(warmRes.value)).toContain('op_0');
      expect(String(warmRes.value)).toContain('op_1');
      // Full namespace listing via `ptc.list('zeta')` still shows all 10 tools
      expect(cell.ptc.listNamespace('zeta', 'py')).toContain('op_9');

      // 3. Binary NUL-safe roundtrip in BOTH QuickJS (`Uint8Array`) and Monty (`bytes`)
      const jsBin = await cell.execJs(`
        const src = new Uint8Array([0, 1, 2, 0, 255, 128, 0, 65]);
        const encEnv = await ptc.call('binary_xor', { mask: 0x5a }, src);
        const decEnv = await ptc.binary_xor({ mask: 0x5a }, encEnv.binary);
        return {
          envOk: encEnv.ok === true && encEnv.mediaType === 'application/octet-stream',
          decOk: decEnv.ok === true,
          isU8: decEnv.binary instanceof Uint8Array,
          len: decEnv.binary.length,
          same: Array.from(decEnv.binary).join(',') === Array.from(src).join(','),
        };
      `);
      expect(jsBin.exitCode, jsBin.error ?? jsBin.stderr).toBe(0);
      expect(jsBin.value).toEqual({ envOk: true, decOk: true, isU8: true, len: 8, same: true });

      const pyBin = await cell.execPy(`
src = bytes([0, 1, 2, 0, 255, 128, 0, 65])
enc_env = await ptc_call('binary_xor', {'mask': 0x5a}, src)
dec_env = await ptc_call('binary_xor', {'mask': 0x5a}, enc_env['binary'])
(enc_env['ok'], dec_env['ok'], isinstance(dec_env['binary'], bytes), len(dec_env['binary']), dec_env['binary'] == src)
`);
      expect(pyBin.exitCode, pyBin.error ?? pyBin.stderr).toBe(0);
      expect(pyBin.value).toEqual([true, true, true, 8, true]);

      // 4. Concurrent Promise.all fan-out (9 calls) respects `maxConcurrentPtc: 3` + error envelope recovery
      const concRes = await cell.execJs(`
        const failed = await ptc.flaky_op({ id: 99, fail: true });
        const results = await Promise.all(
          Array.from({ length: 9 }, (_, i) => ptc.flaky_op({ id: i }))
        );
        return {
          failedOk: failed.ok,
          failedErr: String(failed.error || ''),
          sum: results.reduce((a, r) => a + r.data.ok, 0),
        };
      `);
      expect(concRes.exitCode, concRes.error ?? concRes.stderr).toBe(0);
      expect(concRes.value).toEqual({
        failedOk: false,
        failedErr: expect.stringContaining('boom-99'),
        sum: 36,
      });
      expect(maxObserved).toBeGreaterThanOrEqual(2);
      expect(maxObserved).toBeLessThanOrEqual(3);

      // 5. Python receives structured error envelope + concurrent asyncio.gather fan-out
      const pyErr = await cell.execPy(`
import asyncio
failed = await ptc.flaky_op(id=7, fail=True)
batch = await asyncio.gather(
    ptc.flaky_op(id=1),
    ptc.flaky_op(id=2),
    ptc.flaky_op(id=3),
    ptc.flaky_op(id=4),
)
(failed['ok'], failed['error'], sum(r['data']['ok'] for r in batch))
`);
      expect(pyErr.exitCode, pyErr.error ?? pyErr.stderr).toBe(0);
      expect((pyErr.value as [boolean, string, number])[0]).toBe(false);
      expect((pyErr.value as [boolean, string, number])[1]).toContain('boom-7');
      expect((pyErr.value as [boolean, string, number])[2]).toBe(10);

      // 6. Dynamic register & unregister live-syncs stubs and Bash `python3`/`node`
      cell.ptc.register({
        name: 'ephemeral_tool',
        namespace: 'dyn',
        description: 'Temporary tool',
        parameters: { type: 'object', properties: {} },
        execute: async () => ({ alive: true }),
      });
      expect(cell.fs.exists(`${cell.ptc.toolsDir}/dyn.d.ts`)).toBe(true);
      const liveCall = await cell.exec(
        `python3 -c 'import ptc; print((await ptc.dyn.ephemeral_tool())["data"]["alive"])'`,
        { runtime: 'bash' }
      );
      expect(liveCall.exitCode, liveCall.stderr).toBe(0);
      expect(liveCall.stdout.trim()).toBe('True');

      expect(cell.ptc.unregisterNamespace('dyn')).toBe(1);
      expect(cell.fs.exists(`${cell.ptc.toolsDir}/dyn.d.ts`)).toBe(false);
      const afterUnreg = await cell.exec(
        `python3 -c 'import ptc; print(await ptc.dyn.ephemeral_tool())'`,
        { runtime: 'bash' }
      );
      expect(afterUnreg.exitCode).not.toBe(0);
    }
  );
});
