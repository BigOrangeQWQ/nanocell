import { describe, expect, it } from 'vitest';
import { createBashTool as createVercelLabsBashTool, type Sandbox as BashToolSandbox } from 'bash-tool';
import { createBashTool as createAiSdkBashTool } from '@ai-sdk/tool-bash';
import type { HarnessV1NetworkSandboxSession } from '@ai-sdk/harness';
import { createNanocell } from '@nanocell/core';
import {
  NanocellSandboxCapabilityUnsupportedError,
  createBashToolSandbox,
  createBashToolSandboxFromCell,
  createNanocellNetworkSandboxSessionFromCell,
  createNanocellSandboxSession,
  createNanocellSandboxSessionFromCell,
} from '../src/index.js';

async function readStreamText(stream: ReadableStream<Uint8Array>): Promise<string> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) {
        chunks.push(value);
        total += value.byteLength;
      }
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(out);
}

describe('@nanocell/ai-sdk — bash-tool adapter', () => {
  it('integrates cleanly with vercel-labs/bash-tool (bash, readFile, writeFile)', async () => {
    await using sandbox = createBashToolSandbox({ l3: false });

    // Compile-time structural compatibility check against upstream `bash-tool` Sandbox
    const typedSandbox: BashToolSandbox = sandbox;

    const { tools } = await createVercelLabsBashTool({
      sandbox: typedSandbox,
      files: {
        'data/items.json': '{"items":[3,1,2]}\n',
        'notes.txt': 'alpha\nbeta\ngamma\n',
      },
    });

    const ctx = { toolCallId: 'tc-1', messages: [], context: {} };

    const bashOut = (await tools.bash.execute!(
      { command: `jq -r '.items[]' data/items.json | sort -n | tr '\\n' ','` },
      ctx
    )) as { stdout: string; stderr: string; exitCode: number };
    expect(bashOut.exitCode).toBe(0);
    expect(bashOut.stdout).toBe('1,2,3,');

    // In-process L1 Python + JS work out of the box via Nanocell shell shims
    const pyOut = (await tools.bash.execute!(
      { command: `python3 -c "print(sum([10, 20, 12]))"` },
      ctx
    )) as { stdout: string; stderr: string; exitCode: number };
    expect(pyOut.exitCode).toBe(0);
    expect(pyOut.stdout.trim()).toBe('42');

    // writeFile creates nested parent dirs and persists into the shared VFS
    const writeRes = await tools.writeFile.execute!(
      { path: 'nested/dir/out.txt', content: 'hello nanocell\n' },
      ctx
    );
    expect(writeRes).toEqual({ success: true });

    const readRes = await tools.readFile.execute!({ path: 'nested/dir/out.txt' }, ctx);
    expect(readRes).toEqual({ content: 'hello nanocell\n' });

    // Snapshot & rollback remain available via sandbox.cell
    const snap = sandbox.cell.snapshot('before-mutate');
    await tools.writeFile.execute!({ path: 'notes.txt', content: 'corrupted\n' }, ctx);
    expect(await sandbox.readFile('notes.txt')).toBe('corrupted\n');

    sandbox.cell.rollback(snap.id);
    expect(await sandbox.readFile('notes.txt')).toBe('alpha\nbeta\ngamma\n');
  });

  it('enforces PolicyVfs across bash, readFile, and writeFiles', async () => {
    await using sandbox = createBashToolSandbox({
      l3: false,
      policy: {
        rules: [
          { prefix: '/workspace/secret', access: 'deny' },
          { prefix: '/workspace/ro', access: 'ro' },
        ],
      },
      files: {
        'secret/token.txt': 'top-secret\n',
        'ro/config.json': '{"env":"prod"}\n',
      },
    });

    await expect(sandbox.readFile('secret/token.txt')).rejects.toThrow();
    expect(await sandbox.readFile('ro/config.json')).toBe('{"env":"prod"}\n');
    await expect(
      sandbox.writeFiles([{ path: 'ro/config.json', content: 'tampered' }])
    ).rejects.toThrow();

    const bashRes = await sandbox.executeCommand('cat /workspace/secret/token.txt');
    expect(bashRes.exitCode).not.toBe(0);
    expect(bashRes.stdout).not.toContain('top-secret');
  });

  it('createBashToolSandboxFromCell preserves caller ownership by default', async () => {
    await using cell = createNanocell({ l3: false, workDir: '/workspace' });
    const sandbox = createBashToolSandboxFromCell(cell);

    await sandbox.writeFiles([{ path: 'hello.txt', content: Buffer.from('world') }]);
    expect(await sandbox.readFile('hello.txt')).toBe('world');

    await sandbox.stop();
    await sandbox.stop(); // idempotent

    // Caller's cell must still be usable
    expect(cell.fs.readTextFile('hello.txt')).toBe('world');
  });
});

describe('@nanocell/ai-sdk — AI SDK v7 SandboxSession & @ai-sdk/tool-bash adapter', () => {
  it('integrates cleanly with @ai-sdk/tool-bash and satisfies HarnessV1NetworkSandboxSession', async () => {
    await using session = await createNanocellSandboxSession({
      l3: false,
      sandboxId: 'nb-session-1',
      files: {
        'numbers.txt': '30\n10\n20\n',
      },
    });

    // Compile-time structural compatibility check against upstream @ai-sdk/harness
    const networkSession: HarnessV1NetworkSandboxSession = session;
    expect(networkSession.id).toBe('nb-session-1');
    expect(networkSession.defaultWorkingDirectory).toBe('/work');
    expect(networkSession.ports).toEqual([]);

    const restricted = session.restricted();
    expect('stop' in restricted).toBe(false);
    expect('destroy' in restricted).toBe(false);
    expect('cell' in restricted).toBe(false);
    expect(restricted.description).toContain('Nanocell');
    expect(restricted.description).toContain('/work');

    const bashTool = createAiSdkBashTool({
      workingDirectory: '/work/sub',
      maxOutputLength: 100,
    });

    const out = await bashTool.execute(
      { command: 'pwd && sort -n /work/numbers.txt | tr "\\n" " "' },
      {
        toolCallId: 'tc-v7-1',
        messages: [],
        context: {},
        experimental_sandbox: restricted,
      }
    );
    expect(out).toEqual({
      stdout: '/work/sub\n10 20 30 ',
      stderr: '',
      exitCode: 0,
    });

    // Truncation via maxOutputLength works end-to-end through @ai-sdk/tool-bash
    const longOut = (await bashTool.execute(
      { command: `python3 -c "print('x' * 250, end='')"` },
      {
        toolCallId: 'tc-v7-2',
        messages: [],
        context: {},
        experimental_sandbox: restricted,
      }
    )) as { stdout: string; stderr: string; exitCode: number };
    expect(longOut.stdout).toContain('[Output truncated: 150 characters omitted.]');
  });

  it('implements full SandboxSession filesystem semantics', async () => {
    await using session = await createNanocellSandboxSession({ l3: false });
    const s = session.restricted();

    // Missing reads return null
    expect(await s.readFile({ path: 'missing.txt' })).toBeNull();
    expect(await s.readBinaryFile({ path: 'missing.txt' })).toBeNull();
    expect(await s.readTextFile({ path: 'missing.txt' })).toBeNull();
    expect(await s.stat({ path: 'missing.txt' })).toBeNull();
    expect(await s.listDirectory({ path: 'missing-dir' })).toBeNull();
    expect(await s.deleteFile({ path: 'missing.txt' })).toBe(false);

    // writeTextFile + readTextFile with 1-based inclusive startLine / endLine
    await s.writeTextFile({
      path: 'docs/lines.txt',
      content: 'line1\nline2\nline3\nline4',
    });
    expect(await s.readTextFile({ path: 'docs/lines.txt' })).toBe('line1\nline2\nline3\nline4');
    expect(
      await s.readTextFile({ path: 'docs/lines.txt', startLine: 2, endLine: 3 })
    ).toBe('line2\nline3');
    expect(
      await s.readTextFile({ path: 'docs/lines.txt', startLine: 3, endLine: 99 })
    ).toBe('line3\nline4');

    // writeBinaryFile + readBinaryFile
    const raw = new Uint8Array([0, 1, 2, 254, 255]);
    await s.writeBinaryFile({ path: 'bin/data.bin', content: raw });
    expect(await s.readBinaryFile({ path: 'bin/data.bin' })).toEqual(raw);

    // writeFile / readFile with ReadableStream
    const streamIn = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('stream-'));
        controller.enqueue(new TextEncoder().encode('payload'));
        controller.close();
      },
    });
    await s.writeFile({ path: 'streamed.txt', content: streamIn });
    const streamOut = await s.readFile({ path: 'streamed.txt' });
    expect(streamOut).not.toBeNull();
    expect(await readStreamText(streamOut!)).toBe('stream-payload');

    // Symlink handling for stat, listDirectory, deleteFile
    session.cell.fs.symlink('/work/streamed.txt', '/work/link.txt');
    expect(await s.stat({ path: 'link.txt' })).toEqual({ type: 'file', size: 14 });
    expect(await s.stat({ path: 'docs' })).toMatchObject({ type: 'directory' });

    const entries = await s.listDirectory({ path: '.' });
    expect(entries).not.toBeNull();
    const byName = new Map(entries!.map((e) => [e.name, e.type]));
    expect(byName.get('docs')).toBe('directory');
    expect(byName.get('streamed.txt')).toBe('file');
    expect(byName.get('link.txt')).toBe('symlink');

    // listDirectory on a file must reject (not return null)
    await expect(s.listDirectory({ path: 'streamed.txt' })).rejects.toThrow();

    // writeBinaryFile to a directory must reject
    await expect(
      s.writeBinaryFile({ path: 'docs', content: new Uint8Array([1]) })
    ).rejects.toThrow(/directory/i);

    // deleteFile on a directory must reject
    await expect(s.deleteFile({ path: 'docs' })).rejects.toThrow(/directory/i);

    // deleteFile on a symlink deletes the symlink itself, not the target
    expect(await s.deleteFile({ path: 'link.txt' })).toBe(true);
    expect(await s.stat({ path: 'link.txt' })).toBeNull();
    expect(await s.readTextFile({ path: 'streamed.txt' })).toBe('stream-payload');
  });

  it('supports run() env/cwd/maxOutputLength and spawn() streaming + stdin rejection', async () => {
    await using session = await createNanocellSandboxSession({
      l3: false,
      execOptions: { env: { BASE_VAR: 'from-base', OVERRIDE_ME: 'base' } },
    });
    const s = session.restricted();

    const envRes = await s.run({
      command: 'echo "$BASE_VAR:$OVERRIDE_ME:$EXTRA_VAR"',
      env: { OVERRIDE_ME: 'call', EXTRA_VAR: 'extra' },
    });
    expect(envRes.exitCode).toBe(0);
    expect(envRes.stdout.trim()).toBe('from-base:call:extra');

    const capped = await s.run({
      command: 'printf "abcdef"; printf "123456" >&2',
      maxOutputLength: 3,
    });
    expect(capped).toEqual({
      exitCode: 0,
      stdout: 'abc',
      stderr: '123',
      stdoutLength: 6,
      stderrLength: 6,
    });

    // Invalid maxOutputLength throws
    await expect(s.run({ command: 'echo hi', maxOutputLength: 0 })).rejects.toThrow();

    // Pre-aborted signal rejects before execution
    const aborted = new AbortController();
    aborted.abort(new Error('already-aborted'));
    await expect(
      s.run({ command: 'echo hi', abortSignal: aborted.signal })
    ).rejects.toThrow('already-aborted');

    // spawn() rejects stdin: true before starting command
    await expect(
      s.spawn({ command: 'cat', stdin: true })
    ).rejects.toThrow(/stdin/i);

    // spawn() streams stdout & stderr and resolves exitCode
    const proc = await s.spawn({
      command: 'echo out-line; echo err-line >&2; exit 7',
    });
    const [stdoutText, stderrText, waitRes] = await Promise.all([
      readStreamText(proc.stdout),
      readStreamText(proc.stderr),
      proc.wait(),
    ]);
    expect(stdoutText).toBe('out-line\n');
    expect(stderrText).toBe('err-line\n');
    expect(waitRes).toEqual({ exitCode: 7 });
  });

  it('supports templates, getPortEndpoint rejection, and FromCell wrappers', async () => {
    // Template prepares files via restricted session
    await using templated = await createNanocellSandboxSession({
      l3: false,
      template: {
        identity: 'seed-v1',
        async prepare({ session }) {
          await session.writeTextFile({ path: 'boot.txt', content: 'ready' });
        },
      },
    });
    expect(await templated.readTextFile({ path: 'boot.txt' })).toBe('ready');

    // getPortEndpoint rejects with HarnessCapabilityUnsupportedError
    await expect(templated.getPortEndpoint({ port: 3000 })).rejects.toBeInstanceOf(
      NanocellSandboxCapabilityUnsupportedError
    );

    // FromCell wrappers share cell state and do not close caller-owned cell by default
    await using cell = createNanocell({ l3: false });
    const restricted = createNanocellSandboxSessionFromCell(cell);
    const network = createNanocellNetworkSandboxSessionFromCell(cell, {
      sandboxId: 'wrapped-1',
    });
    await restricted.writeTextFile({ path: 'shared.txt', content: 'ok' });
    expect(await network.readTextFile({ path: 'shared.txt' })).toBe('ok');
    await network.destroy();
    expect(cell.fs.readTextFile('shared.txt')).toBe('ok');
  });
});
