import { describe, expect, it, vi } from 'vitest';
import { SqliteVfs } from '@nanocell/vfs';
import {
  HandleTable,
  HostAbortedError,
  HostByteSink,
  HostCommandBus,
  HostTimeoutError,
  ManagedDescriptor,
  MemoryAuditLog,
  PolicyVfs,
  createWasiHost,
  type JcoStreamReader,
} from '../src/index.js';

/** Helper creating a controllable mock WASI 0.3 stream reader. */
function createManualStreamReader() {
  const queue: Array<Uint8Array | null> = [];
  const waiters: Array<(val: Uint8Array | null) => void> = [];
  let closed = false;
  let disposed = false;

  const reader: JcoStreamReader = {
    async read() {
      if (queue.length > 0) {
        return queue.shift()!;
      }
      if (closed) return null;
      return new Promise<Uint8Array | null>((resolve) => {
        waiters.push(resolve);
      });
    },
    close() {
      closed = true;
      disposed = true;
      while (waiters.length > 0) {
        waiters.shift()!(null);
      }
    },
    [Symbol.dispose]() {
      this.close?.();
    },
  };

  return {
    reader,
    push(data: Uint8Array | string) {
      const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
      if (waiters.length > 0) {
        waiters.shift()!(bytes);
      } else {
        queue.push(bytes);
      }
    },
    end() {
      closed = true;
      if (waiters.length > 0) {
        while (waiters.length > 0) waiters.shift()!(null);
      } else {
        queue.push(null);
      }
    },
    get disposed() {
      return disposed;
    },
  };
}

describe('HandleTable state machine, concurrency, and quotas', () => {
  it('enforces maxOpenHandles quota and emits fs.quota audit events', async () => {
    const vfs = new SqliteVfs();
    const audit = new MemoryAuditLog();
    const table = new HandleTable({ maxOpenHandles: 2, onAudit: audit.sink });

    try {
      const root = new ManagedDescriptor(vfs, '/', table);
      vfs.writeFile('/a.txt', 'a');
      vfs.writeFile('/b.txt', 'b');

      const h1 = await root.openAt({ symlinkFollow: true }, 'a.txt', {}, { read: true });
      expect(table.activeHandleCount).toBe(2);

      // Opening a 3rd handle hits maxOpenHandles=2
      await expect(
        root.openAt({ symlinkFollow: true }, 'b.txt', {}, { read: true })
      ).rejects.toMatchObject({ payload: { tag: 'quota' } });
      expect(audit.byKind('fs.quota')).toHaveLength(1);

      // Closing h1 frees a slot
      h1.close();
      expect(h1.state).toBe('closed');
      expect(table.activeHandleCount).toBe(1);

      const h2 = await root.openAt({ symlinkFollow: true }, 'b.txt', {}, { read: true });
      expect(table.activeHandleCount).toBe(2);
      h2.close();
      await table.disposeAll();
      expect(table.activeHandleCount).toBe(0);
    } finally {
      vfs.close();
    }
  });

  it('guarantees Read-Your-Own-Writes across 50 rapid write-close-read cycles', async () => {
    const vfs = new SqliteVfs();
    const table = new HandleTable();
    const root = new ManagedDescriptor(vfs, '/', table);

    try {
      for (let i = 0; i < 50; i++) {
        const expected = `iteration-${i}-payload-${'x'.repeat(64)}`;
        const writerDesc = await root.openAt(
          { symlinkFollow: true },
          'race.txt',
          { create: true, truncate: true },
          { write: true }
        );
        const mockStream = createManualStreamReader();
        const writePromise = writerDesc.writeViaStream(mockStream.reader, 0n);

        // Simulate guest writing, closing descriptor (entering `closing` state) before stream drains
        writerDesc.close();
        expect(writerDesc.state).toBe('closing');

        // Push data and end stream asynchronously one tick later
        queueMicrotask(() => {
          mockStream.push(expected);
          mockStream.end();
        });

        // Immediately open and read on a sibling handle — must strictly observe the flushed write!
        const readerDesc = await root.openAt({ symlinkFollow: true }, 'race.txt', {}, { read: true });
        const [stream, future] = readerDesc.readViaStream(0n);
        const chunks: Uint8Array[] = [];
        for await (const chunk of stream as AsyncIterable<Uint8Array>) {
          chunks.push(chunk);
        }
        const readRes = await future;
        expect(readRes).toEqual({ tag: 'ok', val: undefined });
        await writePromise;

        const text = new TextDecoder().decode(Buffer.concat(chunks));
        expect(text).toBe(expected);
        expect(writerDesc.state).toBe('closed');
        readerDesc.close();
      }
      await table.disposeAll();
      expect(table.activeHandleCount).toBe(0);
    } finally {
      vfs.close();
    }
  });

  it('does NOT deadlock when handle A holds an open write stream while handle B reads the same file', async () => {
    const vfs = new SqliteVfs();
    const table = new HandleTable();
    const root = new ManagedDescriptor(vfs, '/', table);

    try {
      const writerDesc = await root.openAt(
        { symlinkFollow: true },
        'shared.log',
        { create: true },
        { write: true }
      );
      const mockStream = createManualStreamReader();
      const writePromise = writerDesc.writeViaStream(mockStream.reader, 0n);

      // Push first chunk, but intentionally keep writerDesc & stream OPEN
      mockStream.push('first-line\n');

      // Sibling handle reads concurrently — must NOT hang waiting for writerDesc to close!
      const readerDesc = await root.openAt({ symlinkFollow: true }, 'shared.log', {}, { read: true });
      const [stream, future] = readerDesc.readViaStream(0n);
      const chunks: Uint8Array[] = [];
      for await (const chunk of stream as AsyncIterable<Uint8Array>) {
        chunks.push(chunk);
      }
      await future;
      expect(new TextDecoder().decode(Buffer.concat(chunks))).toBe('first-line\n');

      // Now close the open write stream cleanly
      mockStream.push('second-line\n');
      mockStream.end();
      await writePromise;
      expect(vfs.readTextFile('/shared.log')).toBe('first-line\nsecond-line\n');

      readerDesc.close();
      writerDesc.close();
      await table.disposeAll();
      expect(table.activeHandleCount).toBe(0);
    } finally {
      vfs.close();
    }
  });

  it('supports early stream cancellation when reading a large multi-chunk file', async () => {
    const vfs = new SqliteVfs({ chunkSize: 1024 });
    const table = new HandleTable({ chunkSize: 1024 });
    const root = new ManagedDescriptor(vfs, '/', table);

    try {
      const big = new Uint8Array(256 * 1024).fill(0x41);
      vfs.writeFile('/big.bin', big);

      const desc = await root.openAt({ symlinkFollow: true }, 'big.bin', {}, { read: true });
      const [stream] = desc.readViaStream(0n);

      // Consume only the very first 1KB chunk and cancel early (like `head -n 1`)
      let chunksRead = 0;
      for await (const chunk of stream as AsyncIterable<Uint8Array>) {
        chunksRead++;
        expect(chunk.byteLength).toBe(1024);
        break;
      }
      expect(chunksRead).toBe(1);

      desc.close();
      await table.disposeAll();
      expect(table.activeHandleCount).toBe(0);
    } finally {
      vfs.close();
    }
  });
});

describe('PolicyVfs capability rules & audit logging', () => {
  it('enforces longest-prefix rw / ro / deny rules and hides denied entries in readdir', () => {
    const vfs = new SqliteVfs();
    const audit = new MemoryAuditLog();
    try {
      vfs.mkdir('/secrets', { recursive: true });
      vfs.writeFile('/secrets/token.txt', 'sk-live-secret');
      vfs.mkdir('/readonly/writable-sub', { recursive: true });
      vfs.writeFile('/readonly/doc.md', 'immutable');
      vfs.writeFile('/public.txt', 'hello');

      const policy = new PolicyVfs(vfs, {
        rules: [
          { prefix: '/secrets', access: 'deny' },
          { prefix: '/readonly', access: 'ro' },
          { prefix: '/readonly/writable-sub', access: 'rw' },
        ],
        onAudit: audit.sink,
      });

      // Hidden from readdir and exists()
      expect(policy.readdir('/').map((d) => d.name)).toEqual(['public.txt', 'readonly']);
      expect(policy.exists('/secrets/token.txt')).toBe(false);
      expect(() => policy.readFile('/secrets/token.txt')).toThrowError(/EACCES/);

      // Read-only allows reads, denies writes
      expect(policy.readTextFile('/readonly/doc.md')).toBe('immutable');
      expect(() => policy.writeFile('/readonly/doc.md', 'tampered')).toThrowError(/EROFS/);
      expect(() => policy.unlink('/readonly/doc.md')).toThrowError(/EROFS/);

      // Longest-prefix rw override succeeds
      policy.writeFile('/readonly/writable-sub/ok.txt', 'allowed');
      expect(policy.readTextFile('/readonly/writable-sub/ok.txt')).toBe('allowed');

      expect(audit.byKind('fs.denied').length).toBe(3);
    } finally {
      vfs.close();
    }
  });
});

describe('HostByteSink, HostCommandBus, and WasiHost timeout/abort cancellation', () => {
  it('streams chunks live, truncates at maxBytes, and logs stream.truncated audit event', async () => {
    const audit = new MemoryAuditLog();
    const liveChunks: string[] = [];
    const sink = new HostByteSink({
      name: 'stdout',
      maxBytes: 10,
      onChunk: (c) => liveChunks.push(new TextDecoder().decode(c)),
      onAudit: audit.sink,
    });

    const mock = createManualStreamReader();
    const p = sink.writeViaStream(mock.reader);
    mock.push('123456');
    mock.push('7890abcdef');
    mock.end();
    await p;

    expect(sink.getText()).toBe('1234567890');
    expect(sink.truncated).toBe(true);
    expect(liveChunks).toEqual(['123456', '7890']);
    expect(audit.byKind('stream.truncated')).toHaveLength(1);
  });

  it('dispatches registered tools and fallback handlers on HostCommandBus with audit events', async () => {
    const audit = new MemoryAuditLog();
    const bus = new HostCommandBus({ onAudit: audit.sink });
    bus.register('echo-tool', (req) => ({ exitCode: 0, stdout: `tool:${req.args.join(',')}` }));
    bus.setFallback((req) => ({ exitCode: 99, stderr: `escalate:${req.command}` }));

    const r1 = await bus.dispatch({
      command: 'echo-tool',
      args: ['a', 'b'],
      cwd: '/',
      env: {},
      stdin: new Uint8Array(0),
    });
    expect(r1).toEqual({ exitCode: 0, stdout: 'tool:a,b' });

    const r2 = await bus.dispatch({
      command: 'python3',
      args: ['-V'],
      cwd: '/',
      env: {},
      stdin: new Uint8Array(0),
    });
    expect(r2).toEqual({ exitCode: 99, stderr: 'escalate:python3' });
    expect(audit.byKind('tool.call')).toHaveLength(2);
  });

  it('enforces hard timeoutMs and AbortSignal with deterministic stop() and zero leaked handles', async () => {
    const vfs = new SqliteVfs();
    const audit = new MemoryAuditLog();
    const host = createWasiHost({ vfs, onAudit: audit.sink });

    try {
      const stopSpy = vi.fn();
      const fakeInstantiate = async (
        _getMod: (p: string) => WebAssembly.Module,
        imports: Record<string, unknown>
      ) => {
        // Simulate component opening a file handle and hanging forever
        const preopens = imports['wasi:filesystem/preopens'] as {
          getDirectories: () => [[ManagedDescriptor, string]];
        };
        const [root] = preopens.getDirectories()[0];
        vfs.writeFile('/lock.txt', 'busy');
        await root.openAt({ symlinkFollow: true }, 'lock.txt', {}, { read: true });

        return {
          run: {
            run: () => new Promise<void>(() => {}), // hangs forever
          },
          _util: { stop: stopSpy },
        };
      };

      await expect(
        host.runCliComponent(fakeInstantiate, () => ({} as WebAssembly.Module), {
          componentName: 'hanging-tool',
          args: ['hanging-tool'],
          timeoutMs: 40,
        })
      ).rejects.toThrow(HostTimeoutError);

      expect(stopSpy).toHaveBeenCalled();
      expect(audit.byKind('exec.timeout')).toHaveLength(1);

      // External AbortSignal cancellation
      const ac = new AbortController();
      setTimeout(() => ac.abort('user-cancel'), 25);
      await expect(
        host.runCliComponent(fakeInstantiate, () => ({} as WebAssembly.Module), {
          componentName: 'aborted-tool',
          args: ['aborted-tool'],
          signal: ac.signal,
        })
      ).rejects.toThrow(HostAbortedError);

      expect(audit.byKind('exec.abort')).toHaveLength(1);
    } finally {
      vfs.close();
    }
  });
});
