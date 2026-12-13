# nanocell

Lightweight, zero-Linux-kernel / zero-Docker TypeScript sandbox monorepo for AI Agent tools and shell scripts (Node.js 24+).

## Deployment Modes

- **Minimal (L1 + L2 only, no Linux VM)**: Install only `@nanocell/core` (does **not** pull `@nanocell/runtime-wasm-os` / `unkernel`). All L1 JS/TS (`QuickJS`), L1 Python (`Monty`), and L2 Bash + 84+ RIIR tools work out of the box; `tier: 'auto'` stays strictly on L2. You can also enforce minimal mode at runtime via `createNanocell({ l3: false })` or `nanocell --no-l3` / `NANOCELL_NO_L3=1`.
- **Full (+ optional L3 Wasm-Linux fallback)**: Also install `@nanocell/runtime-wasm-os`. `@nanocell/core` auto-detects and dynamically imports it **only** when an L3 command is actually routed or escalated.

## Quickstart (SDK)

```ts
import { createNanocell } from '@nanocell/core';

await using cell = createNanocell({
  policy: {
    rules: [
      { prefix: '/work/secrets', access: 'deny' },
      { prefix: '/work/ro', access: 'ro' },
    ],
  },
});

// Register one host tool callable from L1, L2, and L3
cell.registerTool('sign', (req) => ({ exitCode: 0, stdout: `SIG:${req.args.join('-')}\n` }));

// L1 (QuickJS TS, ~2ms): compute and write to /work/data.json
await cell.runJs(`
  const sig = await tools.call('sign', ['v1']);
  fs.writeFile('/work/data.json', JSON.stringify({ sig: sig.stdout.trim(), items: [3, 1, 2] }));
`);

// L2 (Brush + RIIR toolbox): stays fast on L2 without booting Linux
const l2 = await cell.exec(`jq -r '.items[]' /work/data.json | sort -n`);

// L3 (unkernel Wasm-Linux): auto-routed for archive/Linux workloads
const l3 = await cell.exec(`tar -czf /work/out.tar.gz -C /work data.json && uname -s`);
```

## Quickstart (CLI)

```bash
# L1 TypeScript/JavaScript & Python
nanocell js 'const x: number = 21 * 2; console.log(x); return x;'
nanocell py 'sum(x * x for x in range(5))'

# L2 Bash + RIIR toolbox + shell-triggered node/qjs/python3 (auto-enables JSPI transparently on Node 24)
nanocell exec 'printf "b\na\nb\n" | sort | uniq -c; node -p "6*7"; python3 -c "print(6*7)"'

# Minimal L1+L2 mode (never loads or boots L3)
nanocell exec --no-l3 'echo "minimal deployment"'

# L3 minimal Wasm-Linux (requires optional @nanocell/runtime-wasm-os)
nanocell linux 'uname -a'

# Safe Copy-on-Write host directory editing (host stays untouched until --commit)
nanocell exec --dir ./my-repo --atomic --commit 'sed -i "s/foo/bar/g" /work/README.md'
```

## Development

Requires **Node.js 24+** and **pnpm 10+**.

```bash
pnpm install
pnpm build
pnpm typecheck
pnpm test
```
