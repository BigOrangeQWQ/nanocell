import { future } from '@bytecodealliance/preview3-shim/future';
import { StreamReader } from '@bytecodealliance/preview3-shim/stream';
import type { AuditSink } from './audit.js';
import { makeDisposablePromise, type DisposablePromise } from './clocks.js';
import { toWasiErrorTag } from './errors.js';

export const DEFAULT_STREAM_CHUNK_SIZE = 64 * 1024;
const EMPTY_BYTES = new Uint8Array(0);

/**
 * Zero-copy fast path for buffers that already own their full ArrayBuffer
 * (e.g. `jco` lifted `.slice()` buffers or `TextEncoder.encode()`), while safely
 * detaching views into a larger backing buffer (e.g. Wasm linear memory).
 */
export function detachIfSharedView(chunk: Uint8Array): Uint8Array {
  if (chunk.byteLength === 0) return EMPTY_BYTES;
  if (chunk.byteOffset === 0 && chunk.byteLength === chunk.buffer.byteLength) {
    return chunk;
  }
  return chunk.slice();
}

export interface JcoStreamReader {
  read?(opts?: { count?: number }): Promise<unknown>;
  close?(): void;
  cancel?(reason?: unknown): unknown;
  [Symbol.dispose]?(): void;
  [Symbol.asyncIterator]?(): AsyncIterator<unknown>;
}

export function toByteChunk(value: unknown): Uint8Array {
  if (value instanceof Uint8Array) return value;
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (Array.isArray(value)) return Uint8Array.from(value);
  if (typeof value === 'number') return Uint8Array.of(value);
  return new Uint8Array(0);
}

export function disposeStreamReader(reader: JcoStreamReader | null | undefined): void {
  if (!reader) return;
  try {
    const dispose = reader[Symbol.dispose];
    if (typeof dispose === 'function') {
      dispose.call(reader);
    } else if (typeof reader.close === 'function') {
      reader.close();
    } else if (typeof reader.cancel === 'function') {
      void reader.cancel();
    }
  } catch {
    // Ignore errors when disposing an already-closed WASI stream reader
  }
}

export interface ConsumeStreamOptions {
  chunkSize?: number;
  signal?: AbortSignal;
}

/**
 * Pull byte chunks directly from a jco WASI 0.3 stream reader with zero extra
 * ReadableStream microtask layers and clean abort/disposal support.
 */
export async function consumeByteStream(
  reader: JcoStreamReader,
  onChunk: (chunk: Uint8Array) => void | Promise<void>,
  opts: ConsumeStreamOptions = {}
): Promise<void> {
  const chunkSize = opts.chunkSize ?? DEFAULT_STREAM_CHUNK_SIZE;
  const signal = opts.signal;

  const onAbort = () => disposeStreamReader(reader);
  if (signal) {
    if (signal.aborted) {
      disposeStreamReader(reader);
      return;
    }
    signal.addEventListener('abort', onAbort, { once: true });
  }

  try {
    if (typeof reader?.read === 'function') {
      while (!signal?.aborted) {
        const res = await reader.read({ count: chunkSize });
        if (res === null || res === undefined) break;
        if (typeof res === 'object' && 'done' in res && 'value' in res) {
          const iterRes = res as { done: boolean; value: unknown };
          if (iterRes.done) break;
          const chunk = toByteChunk(iterRes.value);
          if (chunk.byteLength > 0) {
            const ret = onChunk(chunk);
            if (ret instanceof Promise) await ret;
          }
        } else {
          const chunk = toByteChunk(res);
          if (chunk.byteLength > 0) {
            const ret = onChunk(chunk);
            if (ret instanceof Promise) await ret;
          }
        }
      }
      return;
    }

    if (typeof reader?.[Symbol.asyncIterator] === 'function') {
      for await (const value of reader as AsyncIterable<unknown>) {
        if (signal?.aborted) break;
        const chunk = toByteChunk(value);
        if (chunk.byteLength > 0) {
          const ret = onChunk(chunk);
          if (ret instanceof Promise) await ret;
        }
      }
    }
  } finally {
    signal?.removeEventListener('abort', onAbort);
  }
}

/**
 * Align a byte cut length down to a valid UTF-8 codepoint boundary so truncation
 * never splits a multi-byte character (CJK / Emoji) into replacement chars (U+FFFD).
 */
export function alignUtf8Boundary(buf: Uint8Array, maxLen: number): number {
  if (maxLen <= 0) return 0;
  if (maxLen >= buf.byteLength) return buf.byteLength;
  let cut = maxLen;
  // Walk back while landing on a UTF-8 continuation byte (10xxxxxx)
  while (cut > 0 && (buf[cut]! & 0xc0) === 0x80) {
    cut--;
  }
  return cut;
}

export interface HostByteSinkOptions {
  name: 'stdout' | 'stderr';
  maxBytes: number;
  onChunk?: (chunk: Uint8Array) => void;
  onAudit?: AuditSink;
  signal?: AbortSignal;
}

/**
 * Bounded, cancellable host sink for `wasi:cli/stdout` and `wasi:cli/stderr`.
 */
export class HostByteSink {
  private readonly name: 'stdout' | 'stderr';
  private readonly maxBytes: number;
  private readonly onChunk?: (chunk: Uint8Array) => void;
  private readonly onAudit?: AuditSink;
  private readonly signal?: AbortSignal;

  private readonly chunks: Uint8Array[] = [];
  private readonly activeReaders = new Set<JcoStreamReader>();
  private readonly activeWrites = new Set<Promise<unknown>>();
  private totalBytes = 0;
  private _truncated = false;
  private truncationAudited = false;
  private readonly decoder = new TextDecoder();

  constructor(opts: HostByteSinkOptions) {
    this.name = opts.name;
    this.maxBytes = opts.maxBytes;
    this.onChunk = opts.onChunk;
    this.onAudit = opts.onAudit;
    this.signal = opts.signal;
  }

  readonly writeViaStream = (
    data: unknown
  ): DisposablePromise<{ tag: 'ok'; val: undefined } | { tag: 'err'; val: { tag: string } }> => {
    const reader = data as JcoStreamReader;
    this.activeReaders.add(reader);
    const p = (async () => {
      try {
        await consumeByteStream(
          reader,
          (chunk) => {
            if (this.totalBytes >= this.maxBytes) {
              this.markTruncated();
              return;
            }
            const remaining = this.maxBytes - this.totalBytes;
            if (chunk.byteLength > remaining) {
              const safeCut = alignUtf8Boundary(chunk, remaining);
              if (safeCut > 0) {
                const kept = chunk.slice(0, safeCut);
                this.chunks.push(kept);
                this.totalBytes += kept.byteLength;
                this.onChunk?.(kept);
              }
              this.markTruncated();
            } else {
              const owned = detachIfSharedView(chunk);
              this.chunks.push(owned);
              this.totalBytes += owned.byteLength;
              this.onChunk?.(owned);
            }
          },
          { signal: this.signal }
        );
        return { tag: 'ok' as const, val: undefined };
      } catch (err) {
        return { tag: 'err' as const, val: { tag: toWasiErrorTag(err) } };
      } finally {
        this.activeReaders.delete(reader);
      }
    })();

    this.activeWrites.add(p);
    const cleanup = () => this.activeWrites.delete(p);
    p.then(cleanup, cleanup);
    return makeDisposablePromise(p, () => {
      this.activeReaders.delete(reader);
      disposeStreamReader(reader);
    });
  };

  /** Append raw bytes directly (used by WASI 0.2 fallback stderr adapter). */
  pushBytes(chunk: Uint8Array): void {
    if (chunk.byteLength === 0) return;
    if (this.totalBytes >= this.maxBytes) {
      this.markTruncated();
      return;
    }
    const remaining = this.maxBytes - this.totalBytes;
    if (chunk.byteLength > remaining) {
      const safeCut = alignUtf8Boundary(chunk, remaining);
      if (safeCut > 0) {
        const kept = chunk.slice(0, safeCut);
        this.chunks.push(kept);
        this.totalBytes += kept.byteLength;
        this.onChunk?.(kept);
      }
      this.markTruncated();
    } else {
      const owned = detachIfSharedView(chunk);
      this.chunks.push(owned);
      this.totalBytes += owned.byteLength;
      this.onChunk?.(owned);
    }
  }

  private markTruncated(): void {
    this._truncated = true;
    if (!this.truncationAudited) {
      this.truncationAudited = true;
      this.onAudit?.({
        ts: Date.now(),
        kind: 'stream.truncated',
        stream: this.name,
        maxBytes: this.maxBytes,
      });
    }
  }

  get truncated(): boolean {
    return this._truncated;
  }

  get byteLength(): number {
    return this.totalBytes;
  }

  getBytes(): Uint8Array {
    if (this.chunks.length === 0) return EMPTY_BYTES;
    if (this.chunks.length === 1) return this.chunks[0]!;
    const out = new Uint8Array(this.totalBytes);
    let pos = 0;
    for (const c of this.chunks) {
      out.set(c, pos);
      pos += c.byteLength;
    }
    return out;
  }

  getText(): string {
    if (this.chunks.length === 0) return '';
    if (this.chunks.length === 1) return this.decoder.decode(this.chunks[0]!);
    return this.decoder.decode(this.getBytes());
  }

  /** Dispose all open stream readers (used during abort/timeout teardown). */
  abort(): void {
    for (const r of [...this.activeReaders]) {
      disposeStreamReader(r);
    }
    this.activeReaders.clear();
  }

  [Symbol.dispose](): void {
    this.abort();
  }

  /** Wait for already-closing writes to drain (bounded by a short safety turn if aborted). */
  async drain(): Promise<void> {
    if (this.activeWrites.size === 0) return;
    if (this.signal?.aborted) {
      this.abort();
      await Promise.race([
        Promise.allSettled([...this.activeWrites]),
        new Promise<void>((r) => setImmediate(r)),
      ]);
      return;
    }
    while (this.activeWrites.size > 0) {
      await Promise.allSettled([...this.activeWrites]);
    }
  }
}

export function createHostInputStream(input?: Uint8Array | string | AsyncByteQueue) {
  if (input instanceof AsyncByteQueue) {
    const queue = input;
    return {
      readViaStream() {
        const { tx: futureTx, rx: futureRx } = future();
        async function* chunks() {
          try {
            while (true) {
              const chunk = await queue.pull();
              if (chunk === null) break;
              yield chunk;
            }
            void futureTx.write({ tag: 'ok', val: undefined });
          } catch (err) {
            void futureTx.write({ tag: 'err', val: { tag: toWasiErrorTag(err) } });
          }
        }
        return [new StreamReader(chunks()), futureRx];
      },
    };
  }

  const bytes =
    input === undefined
      ? new Uint8Array(0)
      : typeof input === 'string'
        ? new TextEncoder().encode(input)
        : input;

  return {
    readViaStream() {
      const { tx: futureTx, rx: futureRx } = future();
      async function* chunks() {
        if (bytes.byteLength > 0) {
          yield bytes;
        }
        void futureTx.write({ tag: 'ok', val: undefined });
      }
      return [new StreamReader(chunks()), futureRx];
    },
  };
}

/**
 * Bounded async byte queue with backpressure for piping bytes between a parent
 * WASI component (e.g. brush) and a host-spawned child component (e.g. coreutils/rg).
 */
export class AsyncByteQueue {
  private readonly chunks: Uint8Array[] = [];
  private _bufferedBytes = 0;
  private _closed = false;
  private _aborted = false;
  private readonly highWaterMark: number;
  private readonly onChange?: () => void;
  private pullWaiters: Array<() => void> = [];
  private spaceWaiters: Array<() => void> = [];

  constructor(opts: { highWaterMark?: number; onChange?: () => void } = {}) {
    this.highWaterMark = opts.highWaterMark ?? 64 * 1024;
    this.onChange = opts.onChange;
  }

  get bufferedBytes(): number {
    return this._bufferedBytes;
  }

  get closed(): boolean {
    return this._closed;
  }

  get aborted(): boolean {
    return this._aborted;
  }

  get isFull(): boolean {
    return this._bufferedBytes >= this.highWaterMark;
  }

  /** Non-blocking push. Returns false if closed/aborted or if queue is full when enforceLimit=true. */
  tryPush(chunk: Uint8Array, enforceLimit = true): boolean {
    if (this._closed || this._aborted) return false;
    if (chunk.byteLength === 0) return true;
    if (enforceLimit && this._bufferedBytes >= this.highWaterMark) return false;
    const owned = detachIfSharedView(chunk);
    this.chunks.push(owned);
    this._bufferedBytes += owned.byteLength;
    this.wakePullWaiters();
    this.onChange?.();
    return true;
  }

  /** Async push with backpressure — awaits until space is available or queue is closed/aborted. */
  async push(chunk: Uint8Array): Promise<boolean> {
    if (this._closed || this._aborted) return false;
    if (chunk.byteLength === 0) return true;
    while (this._bufferedBytes >= this.highWaterMark && !this._closed && !this._aborted) {
      await new Promise<void>((resolve) => {
        this.spaceWaiters.push(resolve);
      });
    }
    if (this._closed || this._aborted) return false;
    const owned = detachIfSharedView(chunk);
    this.chunks.push(owned);
    this._bufferedBytes += owned.byteLength;
    this.wakePullWaiters();
    this.onChange?.();
    return true;
  }

  /** Non-blocking pull up to `maxBytes`. Returns Uint8Array, 'pending', or 'eof'. */
  tryPull(maxBytes: number): { tag: 'data'; val: Uint8Array } | { tag: 'pending' } | { tag: 'eof' } {
    if (this.chunks.length === 0) {
      return this._closed || this._aborted ? { tag: 'eof' } : { tag: 'pending' };
    }
    const first = this.chunks[0]!;
    let out: Uint8Array;
    if (maxBytes > 0 && first.byteLength > maxBytes) {
      out = first.subarray(0, maxBytes);
      this.chunks[0] = first.subarray(maxBytes);
    } else {
      out = this.chunks.shift()!;
    }
    this._bufferedBytes -= out.byteLength;
    if (this._bufferedBytes < this.highWaterMark) {
      this.wakeSpaceWaiters();
    }
    return { tag: 'data', val: out };
  }

  /** Async pull next chunk, returning null on EOF/abort. */
  async pull(): Promise<Uint8Array | null> {
    while (this.chunks.length === 0) {
      if (this._closed || this._aborted) return null;
      await new Promise<void>((resolve) => {
        this.pullWaiters.push(resolve);
      });
    }
    const chunk = this.chunks.shift()!;
    this._bufferedBytes -= chunk.byteLength;
    if (this._bufferedBytes < this.highWaterMark) {
      this.wakeSpaceWaiters();
    }
    return chunk;
  }

  close(): void {
    if (this._closed) return;
    this._closed = true;
    this.wakePullWaiters();
    this.wakeSpaceWaiters();
    this.onChange?.();
  }

  abort(): void {
    this._aborted = true;
    this._closed = true;
    this.chunks.length = 0;
    this._bufferedBytes = 0;
    this.wakePullWaiters();
    this.wakeSpaceWaiters();
    this.onChange?.();
  }

  [Symbol.dispose](): void {
    this.abort();
  }

  private wakePullWaiters(): void {
    if (this.pullWaiters.length === 0) return;
    const waiters = this.pullWaiters;
    this.pullWaiters = [];
    for (const w of waiters) w();
  }

  private wakeSpaceWaiters(): void {
    if (this.spaceWaiters.length === 0) return;
    const waiters = this.spaceWaiters;
    this.spaceWaiters = [];
    for (const w of waiters) w();
  }
}

/**
 * Streaming sink for child-process `wasi:cli/stdout` and `wasi:cli/stderr` that
 * pushes chunks directly into an `AsyncByteQueue` with backpressure.
 */
export class QueuedByteSink {
  private readonly queue: AsyncByteQueue;
  private readonly signal?: AbortSignal;
  private readonly activeReaders = new Set<JcoStreamReader>();
  private readonly activeWrites = new Set<Promise<unknown>>();

  constructor(queue: AsyncByteQueue, signal?: AbortSignal) {
    this.queue = queue;
    this.signal = signal;
  }

  readonly writeViaStream = (
    data: unknown
  ): DisposablePromise<{ tag: 'ok'; val: undefined } | { tag: 'err'; val: { tag: string } }> => {
    const reader = data as JcoStreamReader;
    this.activeReaders.add(reader);
    const p = (async () => {
      try {
        // Pull chunk-by-chunk with async backpressure into the queue
        const chunkSize = DEFAULT_STREAM_CHUNK_SIZE;
        const onAbort = () => disposeStreamReader(reader);
        if (this.signal) {
          if (this.signal.aborted) {
            disposeStreamReader(reader);
            return { tag: 'err' as const, val: { tag: 'pipe' } };
          }
          this.signal.addEventListener('abort', onAbort, { once: true });
        }
        try {
          if (typeof reader?.read === 'function') {
            while (!this.signal?.aborted && !this.queue.aborted) {
              const res = await reader.read({ count: chunkSize });
              if (res === null || res === undefined) break;
              let chunk: Uint8Array;
              if (typeof res === 'object' && 'done' in res && 'value' in res) {
                const iterRes = res as { done: boolean; value: unknown };
                if (iterRes.done) break;
                chunk = toByteChunk(iterRes.value);
              } else {
                chunk = toByteChunk(res);
              }
              if (chunk.byteLength > 0) {
                const ok = await this.queue.push(chunk);
                if (!ok) {
                  disposeStreamReader(reader);
                  return { tag: 'err' as const, val: { tag: 'pipe' } };
                }
              }
            }
          } else if (typeof reader?.[Symbol.asyncIterator] === 'function') {
            for await (const value of reader as AsyncIterable<unknown>) {
              if (this.signal?.aborted || this.queue.aborted) break;
              const chunk = toByteChunk(value);
              if (chunk.byteLength > 0) {
                const ok = await this.queue.push(chunk);
                if (!ok) {
                  disposeStreamReader(reader);
                  return { tag: 'err' as const, val: { tag: 'pipe' } };
                }
              }
            }
          }
        } finally {
          this.signal?.removeEventListener('abort', onAbort);
        }
        return { tag: 'ok' as const, val: undefined };
      } catch (err) {
        return { tag: 'err' as const, val: { tag: toWasiErrorTag(err) } };
      } finally {
        this.activeReaders.delete(reader);
      }
    })();

    this.activeWrites.add(p);
    const cleanup = () => this.activeWrites.delete(p);
    p.then(cleanup, cleanup);
    return makeDisposablePromise(p, () => {
      this.activeReaders.delete(reader);
      disposeStreamReader(reader);
    });
  };

  pushBytes(chunk: Uint8Array): void {
    this.queue.tryPush(chunk, false);
  }

  abort(): void {
    for (const r of [...this.activeReaders]) {
      disposeStreamReader(r);
    }
    this.activeReaders.clear();
  }

  [Symbol.dispose](): void {
    this.abort();
  }

  async drain(): Promise<void> {
    if (this.activeWrites.size === 0) return;
    if (this.signal?.aborted || this.queue.aborted) {
      this.abort();
      await Promise.race([
        Promise.allSettled([...this.activeWrites]),
        new Promise<void>((r) => setImmediate(r)),
      ]);
      return;
    }
    while (this.activeWrites.size > 0) {
      await Promise.allSettled([...this.activeWrites]);
    }
  }
}
