import type { CollectedOutput, SubprocessOutputRead, SubprocessOutputReader } from '@deepseek-ai/dsh-subprocess';

/**
 * Bounded tail-retaining byte collector implementing DSH's cursor-free
 * {@link SubprocessOutputReader} contract.
 *
 * - Appends incoming byte chunks while keeping at most `maxBytes` of the tail.
 * - Independent readers read from their own whole-stream byte coordinate (`fromByte`).
 * - When `fromByte` has slid out of the retained tail window, reports `lossy: true`
 *   and returns the entire retained tail.
 */
export class BoundedOutputCollector implements SubprocessOutputReader {
  private readonly maxBytes: number;
  private chunks: Buffer[] = [];
  private retainedBytes = 0;
  private headOffset = 0;
  private totalBytes = 0;

  constructor(maxBytes: number) {
    this.maxBytes = Math.max(1, Math.floor(maxBytes));
  }

  append(chunk: Uint8Array): void {
    if (chunk.byteLength === 0) return;
    const buf = Buffer.isBuffer(chunk)
      ? Buffer.from(chunk)
      : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);

    this.totalBytes += buf.byteLength;

    if (buf.byteLength >= this.maxBytes) {
      const tail = buf.subarray(buf.byteLength - this.maxBytes);
      this.chunks = [Buffer.from(tail)];
      this.retainedBytes = tail.byteLength;
      this.headOffset = this.totalBytes - this.retainedBytes;
      return;
    }

    this.chunks.push(buf);
    this.retainedBytes += buf.byteLength;

    while (this.retainedBytes > this.maxBytes && this.chunks.length > 0) {
      const overflow = this.retainedBytes - this.maxBytes;
      const first = this.chunks[0]!;
      if (first.byteLength <= overflow) {
        this.chunks.shift();
        this.retainedBytes -= first.byteLength;
        this.headOffset += first.byteLength;
      } else {
        this.chunks[0] = first.subarray(overflow);
        this.retainedBytes -= overflow;
        this.headOffset += overflow;
      }
    }
  }

  appendText(text: string): void {
    if (!text) return;
    this.append(Buffer.from(text, 'utf8'));
  }

  /** Clear all retained output (used when Core Sandbox rolls back and escalates to OS Sandbox). */
  reset(): void {
    this.chunks = [];
    this.retainedBytes = 0;
    this.headOffset = 0;
    this.totalBytes = 0;
  }

  /** Current total bytes seen across the lifetime of this stream. */
  get length(): number {
    return this.totalBytes;
  }

  readFrom(fromByte: number): SubprocessOutputRead {
    const requested = Math.max(0, Math.floor(fromByte));
    const lossy = requested < this.headOffset;
    const effectiveStart = Math.max(requested, this.headOffset);

    if (effectiveStart >= this.totalBytes || this.retainedBytes === 0) {
      return {
        text: '',
        nextOffset: this.totalBytes,
        lossy,
      };
    }

    const joined =
      this.chunks.length === 1 ? this.chunks[0]! : Buffer.concat(this.chunks, this.retainedBytes);
    if (this.chunks.length > 1) {
      this.chunks = [joined];
    }

    const sliceStart = effectiveStart - this.headOffset;
    const slice = joined.subarray(sliceStart);

    return {
      text: slice.toString('utf8'),
      nextOffset: this.totalBytes,
      lossy,
    };
  }

  toCollectedOutput(): CollectedOutput {
    const read = this.readFrom(0);
    return {
      text: read.text,
      truncated: read.lossy,
    };
  }
}
