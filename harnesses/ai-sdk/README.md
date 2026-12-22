# `@nanocell/ai-sdk`

Nanocell sandbox adapters for the **Vercel AI SDK** ecosystem — a drop-in local, containerless upgrade to `just-bash` with sub-millisecond Rust WASI CLI tools (`rg`, `jq`, `sed`, `awk`, `find`, `tar`, `diff`, `gzip`, `curl`, read-only `git`), in-process QuickJS TS/JS & Monty Python, transactional SQLite CoW snapshots/rollback, `PolicyVfs` path rules, and optional on-demand Wasm-Linux OS Sandbox.

Supports **both** Vercel AI SDK sandbox contracts in one lightweight package (only depends on `@nanocell/core` at runtime):

1. **`bash-tool`** (`vercel-labs/bash-tool`, AI SDK v6 & v7) via `createBashToolSandbox()`
2. **`@ai-sdk/tool-bash` & `@ai-sdk/harness`** (AI SDK v7 `Experimental_SandboxSession` / `HarnessV1NetworkSandboxSession`) via `createNanocellSandboxSession()`

## Usage with `bash-tool` (AI SDK v6 & v7)

```ts
import { generateText } from 'ai';
import { createBashTool } from 'bash-tool';
import { createBashToolSandbox } from '@nanocell/ai-sdk';

await using sandbox = createBashToolSandbox({
  os: false, // Core Sandbox only footprint (omit to allow lazy OS Sandbox fallback)
  policy: {
    rules: [{ prefix: '/workspace/secrets', access: 'deny' }],
  },
});

const { tools } = await createBashTool({
  sandbox,
  files: {
    'data.json': '{"items":[3,1,2]}\n',
  },
});

const result = await generateText({
  model,
  tools,
  prompt: 'Sort the items in data.json using jq and sort.',
});

// Full Nanocell API remains available via `sandbox.cell`:
const snap = sandbox.cell.snapshot('before-edit');
```

## Usage with `@ai-sdk/tool-bash` & `@ai-sdk/harness` (AI SDK v7)

```ts
import { generateText } from 'ai';
import { createBashTool } from '@ai-sdk/tool-bash';
import { createNanocellSandboxSession } from '@nanocell/ai-sdk';

await using session = await createNanocellSandboxSession({
  os: false,
  files: {
    'notes.txt': 'Apples: 10\nPears: 20\n',
  },
});

const bash = createBashTool();

const result = await generateText({
  model,
  tools: { bash },
  experimental_sandbox: session.restricted(),
  prompt: 'Read notes.txt and calculate the total with awk or python3.',
});
```

## Wrapping an Existing `Nanocell` Instance

If you already manage a `Nanocell` lifecycle yourself:

```ts
import { createNanocell } from '@nanocell/core';
import {
  createBashToolSandboxFromCell,
  createNanocellSandboxSessionFromCell,
  createNanocellNetworkSandboxSessionFromCell,
} from '@nanocell/ai-sdk';

await using cell = createNanocell({ os: false });

const bashToolSandbox = createBashToolSandboxFromCell(cell);
const restrictedSession = createNanocellSandboxSessionFromCell(cell);
const networkSession = createNanocellNetworkSandboxSessionFromCell(cell);
```
