import { randomUUID } from 'node:crypto';
import {
  HostAbortedError,
  VfsError,
  createNanocell,
  joinPath,
  normalizePath,
  type Nanocell,
  type NanocellExecOptions,
  type NanocellOptions,
  type SeedFilesMap,
  type VfsDirent,
  type VfsStat,
} from '@nanocell/core';

export interface SandboxProcessOptions {
  command: string;
  workingDirectory?: string;
  env?: Record<string, string>;
  abortSignal?: AbortSignal;
}

export interface SandboxRunOptions extends SandboxProcessOptions {
  maxOutputLength?: number;
}

export interface SandboxRunResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  stdoutLength?: number;
  stderrLength?: number;
}

export interface SandboxSpawnOptions extends SandboxProcessOptions {
  stdin?: boolean;
}

export interface SandboxSpawnOptionsWithStdin extends SandboxProcessOptions {
  stdin: true;
}

export interface SandboxSpawnOptionsWithoutStdin extends SandboxProcessOptions {
  stdin?: false;
}

export interface SandboxProcess {
  readonly pid?: number;
  readonly stdout: ReadableStream<Uint8Array>;
  readonly stderr: ReadableStream<Uint8Array>;
  wait(): Promise<{ exitCode: number }>;
  kill(): Promise<void>;
}

export interface WritableSandboxProcess extends SandboxProcess {
  readonly stdin: WritableStream<Uint8Array>;
}

export interface SandboxPathOptions {
  path: string;
  abortSignal?: AbortSignal;
}

export interface SandboxReadTextFileOptions extends SandboxPathOptions {
  encoding?: string;
  startLine?: number;
  endLine?: number;
}

export interface SandboxWriteFileOptions<TContent> {
  path: string;
  content: TContent;
  abortSignal?: AbortSignal;
}

export interface SandboxWriteTextFileOptions extends SandboxWriteFileOptions<string> {
  encoding?: string;
}

export interface SandboxFileStat {
  type: 'file' | 'directory' | 'other';
  size: number;
}

export interface SandboxDirectoryEntry {
  name: string;
  type: 'file' | 'directory' | 'symlink' | 'other';
}

/**
 * Structurally compatible with `@ai-sdk/provider-utils`'s `Experimental_SandboxSession`
 * and directly accepted by `@ai-sdk/tool-bash` (`experimental_sandbox`).
 */
export interface NanocellSandboxSessionLike {
  readonly description: string;
  readonly readFile: (
    options: SandboxPathOptions
  ) => Promise<ReadableStream<Uint8Array> | null>;
  readonly readBinaryFile: (options: SandboxPathOptions) => Promise<Uint8Array | null>;
  readonly readTextFile: (options: SandboxReadTextFileOptions) => Promise<string | null>;
  readonly writeFile: (
    options: SandboxWriteFileOptions<ReadableStream<Uint8Array>>
  ) => Promise<void>;
  readonly writeBinaryFile: (
    options: SandboxWriteFileOptions<Uint8Array>
  ) => Promise<void>;
  readonly writeTextFile: (options: SandboxWriteTextFileOptions) => Promise<void>;
  readonly stat: (options: SandboxPathOptions) => Promise<SandboxFileStat | null>;
  readonly listDirectory: (
    options: SandboxPathOptions
  ) => Promise<Array<SandboxDirectoryEntry> | null>;
  readonly deleteFile: (options: SandboxPathOptions) => Promise<boolean>;
  readonly spawn: {
    (options: SandboxSpawnOptionsWithStdin): Promise<WritableSandboxProcess>;
    (options: SandboxSpawnOptionsWithoutStdin): Promise<SandboxProcess>;
    (options: SandboxSpawnOptions): Promise<SandboxProcess | WritableSandboxProcess>;
  };
  readonly run: (options: SandboxRunOptions) => Promise<SandboxRunResult>;
}

export interface NanocellPortEndpoint {
  readonly url: string;
  readonly headers?: Readonly<Record<string, string>>;
}

export interface NanocellSandboxTemplate {
  readonly identity: string;
  readonly prepare: (options: {
    readonly session: NanocellSandboxSessionLike;
    readonly abortSignal?: AbortSignal;
  }) => Promise<void>;
}

/**
 * Execution defaults applied to every `run()` / `spawn()` invocation on a session.
 */
export type NanocellSessionExecOptions = Omit<
  NanocellExecOptions,
  'cwd' | 'signal' | 'stdin' | 'onStdoutChunk' | 'onStderrChunk'
>;

export interface NanocellSandboxSessionFromCellOptions {
  /** Default execution options forwarded to `cell.exec(...)`. */
  execOptions?: NanocellSessionExecOptions;
}

export interface NanocellNetworkSandboxSessionFromCellOptions
  extends NanocellSandboxSessionFromCellOptions {
  /** Optional explicit session ID. Defaults to a random UUID. */
  sandboxId?: string;
  /**
   * Whether `stop()` / `destroy()` closes the underlying `Nanocell` instance.
   * Defaults to `false` when wrapping an existing cell, and `true` when created via
   * {@link createNanocellSandboxSession}.
   */
  ownCell?: boolean;
}

/**
 * Options for {@link createNanocellSandboxSession}.
 * Compatible with `@ai-sdk/harness`'s `HarnessV1SandboxSessionCreateOptions<NanocellOptions>`.
 */
export interface NanocellSandboxSessionCreateOptions extends NanocellOptions {
  /** Manually assign the ID of the newly created sandbox session. */
  readonly sandboxId?: string;
  /** Optional initial files to seed into the sandbox after creation (privileged bootstrap). */
  readonly files?: SeedFilesMap;
  /** Optional template prepared against `session.restricted()` after creation. */
  readonly template?: NanocellSandboxTemplate;
  /** Signal to abort creation or template preparation. */
  readonly abortSignal?: AbortSignal;
  /** Default execution options forwarded to `cell.exec(...)`. */
  readonly execOptions?: NanocellSessionExecOptions;
}

/**
 * Error thrown when a harness requests a capability Nanocell does not expose
 * (such as external HTTP/WebSocket port URLs on an in-process sandbox).
 */
export class NanocellSandboxCapabilityUnsupportedError extends Error {
  readonly harnessId = 'nanocell-sandbox';

  constructor(message: string) {
    super(message);
    this.name = 'HarnessCapabilityUnsupportedError';
  }
}

const NODE_BUFFER_ENCODINGS = new Set<string>([
  'utf8',
  'utf-8',
  'utf16le',
  'utf-16le',
  'ucs2',
  'ucs-2',
  'latin1',
  'binary',
  'ascii',
  'base64',
  'base64url',
  'hex',
]);

function createAbortError(signal: AbortSignal): unknown {
  return signal.reason ?? new DOMException('Aborted', 'AbortError');
}

function isVfsErrorCode(error: unknown, ...codes: string[]): boolean {
  if (error instanceof VfsError) {
    return codes.includes(error.code);
  }
  if (error != null && typeof error === 'object') {
    const code = (error as { code?: unknown }).code;
    if (typeof code === 'string' && codes.includes(code)) {
      return true;
    }
    const message = (error as { message?: unknown }).message;
    if (typeof message === 'string') {
      for (const c of codes) {
        if (message.includes(c)) return true;
      }
      if (codes.includes('ENOENT') && /no such file|not found|does not exist/i.test(message)) {
        return true;
      }
    }
  }
  return false;
}

function extractLines(
  text: string,
  startLine?: number,
  endLine?: number
): string {
  if (startLine == null && endLine == null) return text;
  const lineEnding = text.includes('\r\n')
    ? '\r\n'
    : text.includes('\n')
      ? '\n'
      : text.includes('\r')
        ? '\r'
        : '\n';
  const lines = text.split(lineEnding);
  const start = Math.max(1, startLine ?? 1) - 1;
  const end = Math.min(lines.length, endLine ?? lines.length);
  return lines.slice(start, end).join(lineEnding);
}

function decodeText(bytes: Uint8Array, encoding: string): string {
  const normalized = encoding.toLowerCase();
  if (NODE_BUFFER_ENCODINGS.has(normalized)) {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString(
      normalized as BufferEncoding
    );
  }
  return new TextDecoder(encoding).decode(bytes);
}

function encodeText(content: string, encoding: string): Uint8Array {
  const normalized = encoding.toLowerCase();
  if (NODE_BUFFER_ENCODINGS.has(normalized)) {
    const buf = Buffer.from(content, normalized as BufferEncoding);
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  return new TextEncoder().encode(content);
}

function bytesToStream(bytes: Uint8Array): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      if (bytes.byteLength > 0) {
        controller.enqueue(bytes);
      }
      controller.close();
    },
  });
}

async function collectStream(
  stream: ReadableStream<Uint8Array>,
  abortSignal?: AbortSignal
): Promise<Uint8Array> {
  abortSignal?.throwIfAborted();
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      abortSignal?.throwIfAborted();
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
  return out;
}

function mapStatType(stat: VfsStat): SandboxFileStat['type'] {
  if (stat.type === 'file') return 'file';
  if (stat.type === 'dir') return 'directory';
  return 'other';
}

function mapDirentType(entry: VfsDirent): SandboxDirectoryEntry['type'] {
  if (entry.type === 'file') return 'file';
  if (entry.type === 'dir') return 'directory';
  if (entry.type === 'symlink') return 'symlink';
  return 'other';
}

function validateMaxOutputLength(maxOutputLength: number): void {
  if (!Number.isSafeInteger(maxOutputLength) || maxOutputLength < 1) {
    throw new RangeError('maxOutputLength must be a positive safe integer.');
  }
}

/**
 * Tool-safe `Experimental_SandboxSession` backed by a {@link Nanocell} instance.
 *
 * Intentionally omits lifecycle/infra controls (`stop`, `destroy`, `cell`) so it can
 * safely be passed to tool `execute()` calls (for example via `@ai-sdk/tool-bash`'s
 * `experimental_sandbox` option or `session.restricted()`).
 */
export class NanocellSandboxSession implements NanocellSandboxSessionLike {
  readonly #cell: Nanocell;
  readonly #execOptions: NanocellSessionExecOptions | undefined;

  constructor(cell: Nanocell, options: NanocellSandboxSessionFromCellOptions = {}) {
    this.#cell = cell;
    this.#execOptions = options.execOptions;
  }

  get description(): string {
    const capabilities = this.#cell.os.available
      ? 'Core Sandbox (in-process JS/TS via QuickJS, Python via Monty, Brush Bash 5 + 90+ Rust WASI CLI tools: rg, jq, sed, awk, find, tar, diff, gzip, curl, read-only git) and optional OS Sandbox (on-demand Wasm-Linux or native OS sandbox).'
      : 'Core Sandbox (in-process JS/TS via QuickJS, Python via Monty, Brush Bash 5 + 90+ Rust WASI CLI tools: rg, jq, sed, awk, find, tar, diff, gzip, curl, read-only git).';
    return [
      `Nanocell local sandbox with ${capabilities}`,
      'Filesystem changes and executed commands share the same persistent transactional VFS.',
      `Current working directory: ${this.#cell.workDir}`,
    ].join('\n');
  }

  #resolvePath(filePath: string): string {
    return filePath.startsWith('/')
      ? normalizePath(filePath)
      : joinPath(this.#cell.workDir, filePath);
  }

  #mergeEnv(env?: Record<string, string>): Record<string, string> | undefined {
    const baseEnv = this.#execOptions?.env;
    if (!baseEnv && !env) return undefined;
    return { ...baseEnv, ...env };
  }

  readonly run = async (options: SandboxRunOptions): Promise<SandboxRunResult> => {
    const { command, workingDirectory, env, abortSignal, maxOutputLength } = options;
    abortSignal?.throwIfAborted();
    if (maxOutputLength !== undefined) {
      validateMaxOutputLength(maxOutputLength);
    }

    const cwd =
      workingDirectory !== undefined ? this.#resolvePath(workingDirectory) : this.#cell.workDir;

    let result;
    try {
      result = await this.#cell.exec(command, {
        ...this.#execOptions,
        cwd,
        env: this.#mergeEnv(env),
        signal: abortSignal,
      });
    } catch (error) {
      if (abortSignal?.aborted) {
        throw createAbortError(abortSignal);
      }
      throw error;
    }

    if (abortSignal?.aborted) {
      throw createAbortError(abortSignal);
    }

    if (maxOutputLength !== undefined) {
      return {
        exitCode: result.exitCode,
        stdout: result.stdout.slice(0, maxOutputLength),
        stderr: result.stderr.slice(0, maxOutputLength),
        stdoutLength: result.stdout.length,
        stderrLength: result.stderr.length,
      };
    }

    return {
      exitCode: result.exitCode,
      stdout: result.stdout,
      stderr: result.stderr,
    };
  };

  readonly spawn: NanocellSandboxSessionLike['spawn'] = (async (
    options: SandboxSpawnOptions
  ): Promise<SandboxProcess | WritableSandboxProcess> => {
    const { command, workingDirectory, env, abortSignal, stdin } = options;
    abortSignal?.throwIfAborted();
    if (stdin === true) {
      throw new Error('Nanocell sandbox sessions do not support writable stdin.');
    }

    const cwd =
      workingDirectory !== undefined ? this.#resolvePath(workingDirectory) : this.#cell.workDir;

    const killController = new AbortController();
    let killedByCaller = false;

    const onExternalAbort = (): void => {
      killController.abort(createAbortError(abortSignal!));
    };
    if (abortSignal) {
      if (abortSignal.aborted) {
        throw createAbortError(abortSignal);
      }
      abortSignal.addEventListener('abort', onExternalAbort, { once: true });
    }

    let stdoutController: ReadableStreamDefaultController<Uint8Array> | undefined;
    let stderrController: ReadableStreamDefaultController<Uint8Array> | undefined;
    const stdout = new ReadableStream<Uint8Array>({
      start(controller) {
        stdoutController = controller;
      },
    });
    const stderr = new ReadableStream<Uint8Array>({
      start(controller) {
        stderrController = controller;
      },
    });

    let sawStdoutChunk = false;
    let sawStderrChunk = false;
    const encoder = new TextEncoder();

    const execPromise = (async (): Promise<{ exitCode: number }> => {
      try {
        const result = await this.#cell.exec(command, {
          ...this.#execOptions,
          cwd,
          env: this.#mergeEnv(env),
          signal: killController.signal,
          onStdoutChunk(chunk) {
            sawStdoutChunk = true;
            if (chunk.byteLength > 0) {
              stdoutController?.enqueue(new Uint8Array(chunk));
            }
          },
          onStderrChunk(chunk) {
            sawStderrChunk = true;
            if (chunk.byteLength > 0) {
              stderrController?.enqueue(new Uint8Array(chunk));
            }
          },
        });

        if (!sawStdoutChunk && result.stdout.length > 0) {
          stdoutController?.enqueue(encoder.encode(result.stdout));
        }
        if (!sawStderrChunk && result.stderr.length > 0) {
          stderrController?.enqueue(encoder.encode(result.stderr));
        }

        stdoutController?.close();
        stderrController?.close();

        if (abortSignal?.aborted) {
          throw createAbortError(abortSignal);
        }
        return { exitCode: result.exitCode };
      } catch (error) {
        if (killedByCaller && !abortSignal?.aborted && error instanceof HostAbortedError) {
          stdoutController?.close();
          stderrController?.close();
          return { exitCode: 137 };
        }
        const finalError = abortSignal?.aborted ? createAbortError(abortSignal) : error;
        stdoutController?.error(finalError);
        stderrController?.error(finalError);
        throw finalError;
      } finally {
        abortSignal?.removeEventListener('abort', onExternalAbort);
      }
    })();

    // Prevent unhandled rejection if caller only kills or awaits later.
    execPromise.catch(() => {});

    return {
      stdout,
      stderr,
      async wait(): Promise<{ exitCode: number }> {
        return await execPromise;
      },
      async kill(): Promise<void> {
        if (!killController.signal.aborted) {
          killedByCaller = true;
          killController.abort(new DOMException('Process killed', 'AbortError'));
        }
        await execPromise.catch(() => {});
      },
    };
  }) as NanocellSandboxSessionLike['spawn'];

  readonly readBinaryFile = async ({
    path: filePath,
    abortSignal,
  }: SandboxPathOptions): Promise<Uint8Array | null> => {
    abortSignal?.throwIfAborted();
    const resolved = this.#resolvePath(filePath);
    try {
      const bytes = this.#cell.fs.readFile(resolved);
      return Buffer.isBuffer(bytes)
        ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
        : bytes;
    } catch (error) {
      if (isVfsErrorCode(error, 'ENOENT', 'ENOTDIR')) {
        return null;
      }
      throw error;
    }
  };

  readonly readFile = async (
    options: SandboxPathOptions
  ): Promise<ReadableStream<Uint8Array> | null> => {
    const bytes = await this.readBinaryFile(options);
    if (bytes == null) return null;
    return bytesToStream(bytes);
  };

  readonly readTextFile = async ({
    path: filePath,
    encoding = 'utf-8',
    startLine,
    endLine,
    abortSignal,
  }: SandboxReadTextFileOptions): Promise<string | null> => {
    const bytes = await this.readBinaryFile({ path: filePath, abortSignal });
    if (bytes == null) return null;
    const text = decodeText(bytes, encoding);
    return extractLines(text, startLine, endLine);
  };

  readonly writeBinaryFile = async ({
    path: filePath,
    content,
    abortSignal,
  }: SandboxWriteFileOptions<Uint8Array>): Promise<void> => {
    abortSignal?.throwIfAborted();
    const resolved = this.#resolvePath(filePath);
    try {
      const existing = this.#cell.fs.stat(resolved);
      if (existing.type === 'dir') {
        throw new Error(`Cannot write ${filePath}: it is a directory.`);
      }
    } catch (error) {
      if (!isVfsErrorCode(error, 'ENOENT', 'ENOTDIR')) {
        throw error;
      }
    }
    this.#cell.fs.writeFile(resolved, content, { recursive: true });
  };

  readonly writeFile = async ({
    path: filePath,
    content,
    abortSignal,
  }: SandboxWriteFileOptions<ReadableStream<Uint8Array>>): Promise<void> => {
    const bytes = await collectStream(content, abortSignal);
    await this.writeBinaryFile({ path: filePath, content: bytes, abortSignal });
  };

  readonly writeTextFile = async ({
    path: filePath,
    content,
    encoding = 'utf-8',
    abortSignal,
  }: SandboxWriteTextFileOptions): Promise<void> => {
    const bytes = encodeText(content, encoding);
    await this.writeBinaryFile({ path: filePath, content: bytes, abortSignal });
  };

  readonly stat = async ({
    path: filePath,
    abortSignal,
  }: SandboxPathOptions): Promise<SandboxFileStat | null> => {
    abortSignal?.throwIfAborted();
    const resolved = this.#resolvePath(filePath);
    try {
      const info = this.#cell.fs.stat(resolved);
      return {
        type: mapStatType(info),
        size: info.size,
      };
    } catch (error) {
      if (isVfsErrorCode(error, 'ENOENT', 'ENOTDIR')) {
        return null;
      }
      throw error;
    }
  };

  readonly listDirectory = async ({
    path: dirPath,
    abortSignal,
  }: SandboxPathOptions): Promise<Array<SandboxDirectoryEntry> | null> => {
    abortSignal?.throwIfAborted();
    const resolved = this.#resolvePath(dirPath);
    try {
      return this.#cell.fs.listDir(resolved).map((entry) => ({
        name: entry.name,
        type: mapDirentType(entry),
      }));
    } catch (error) {
      if (isVfsErrorCode(error, 'ENOENT')) {
        return null;
      }
      throw error;
    }
  };

  readonly deleteFile = async ({
    path: filePath,
    abortSignal,
  }: SandboxPathOptions): Promise<boolean> => {
    abortSignal?.throwIfAborted();
    const resolved = this.#resolvePath(filePath);
    let info: VfsStat | null = null;
    try {
      info = filePath.endsWith('/')
        ? this.#cell.fs.stat(resolved)
        : this.#cell.fs.lstat(resolved);
    } catch (error) {
      if (isVfsErrorCode(error, 'ENOENT', 'ENOTDIR')) {
        return false;
      }
      throw error;
    }
    if (info.type === 'dir') {
      throw new Error(`Cannot delete ${filePath}: it is a directory.`);
    }
    this.#cell.fs.rm(resolved);
    return true;
  };
}

/**
 * Full `@ai-sdk/harness` `HarnessV1NetworkSandboxSession`-compatible session backed by
 * a {@link Nanocell} instance.
 *
 * Exposes `cell` for Nanocell-specific operations (CoW snapshots, rollback, diffs,
 * host tool registration, direct JS/TS/Python execution), while `restricted()`
 * returns a narrowed {@link NanocellSandboxSession} safe to pass as `experimental_sandbox`
 * to `@ai-sdk/tool-bash` and other AI SDK tools.
 */
export class NanocellNetworkSandboxSession extends NanocellSandboxSession {
  readonly id: string;
  readonly defaultWorkingDirectory: string;
  readonly ports: ReadonlyArray<number> = [];
  readonly cell: Nanocell;

  readonly #ownCell: boolean;
  readonly #execOptions: NanocellSessionExecOptions | undefined;
  #stopped = false;

  constructor(
    cell: Nanocell,
    options: NanocellNetworkSandboxSessionFromCellOptions = {}
  ) {
    super(cell, { execOptions: options.execOptions });
    this.cell = cell;
    this.id = options.sandboxId ?? randomUUID();
    this.defaultWorkingDirectory = cell.workDir;
    this.#ownCell = options.ownCell ?? false;
    this.#execOptions = options.execOptions;
  }

  readonly getPortEndpoint = async (_options: {
    port: number;
    protocol?: 'http' | 'https' | 'ws';
  }): Promise<NanocellPortEndpoint> => {
    throw new NanocellSandboxCapabilityUnsupportedError(
      'Nanocell sandboxes run in-process and cannot expose an external port URL. Use a hosted sandbox (e.g. @ai-sdk/sandbox-vercel) for bridge-backed harness adapters.'
    );
  };

  readonly stop = async (): Promise<void> => {
    if (this.#stopped) return;
    this.#stopped = true;
    if (this.#ownCell) {
      await this.cell.close();
    }
  };

  readonly destroy = async (): Promise<void> => {
    await this.stop();
  };

  readonly restricted = (): NanocellSandboxSession => {
    return new NanocellSandboxSession(this.cell, {
      execOptions: this.#execOptions,
    });
  };

  async [Symbol.asyncDispose](): Promise<void> {
    await this.stop();
  }
}

/**
 * Wrap an existing {@link Nanocell} instance as a restricted, tool-safe
 * `Experimental_SandboxSession` (cannot stop/destroy the cell).
 */
export function createNanocellSandboxSessionFromCell(
  cell: Nanocell,
  options?: NanocellSandboxSessionFromCellOptions
): NanocellSandboxSession {
  return new NanocellSandboxSession(cell, options);
}

/**
 * Wrap an existing {@link Nanocell} instance as a full `HarnessV1NetworkSandboxSession`.
 * By default the caller retains ownership of `cell` (`ownCell: false`).
 */
export function createNanocellNetworkSandboxSessionFromCell(
  cell: Nanocell,
  options?: NanocellNetworkSandboxSessionFromCellOptions
): NanocellNetworkSandboxSession {
  return new NanocellNetworkSandboxSession(cell, {
    ownCell: false,
    ...options,
  });
}

/**
 * Create a new Vercel AI SDK v7 sandbox session (`HarnessV1NetworkSandboxSession` +
 * `Experimental_SandboxSession`) backed by Nanocell.
 *
 * Drop-in local upgrade to `@ai-sdk/sandbox-just-bash`'s
 * `createJustBashNetworkSandboxSession()`.
 *
 * @example
 * ```ts
 * import { createBashTool } from '@ai-sdk/tool-bash';
 * import { createNanocellSandboxSession } from '@nanocell/ai-sdk';
 *
 * await using session = await createNanocellSandboxSession({
 *   os: false,
 *   files: { 'notes.txt': 'hello from nanocell\n' },
 * });
 * const bash = createBashTool();
 * // Pass `experimental_sandbox: session.restricted()` to `generateText` / `ToolLoopAgent`
 * ```
 */
export async function createNanocellSandboxSession(
  options: NanocellSandboxSessionCreateOptions = {}
): Promise<NanocellNetworkSandboxSession> {
  const { sandboxId, files, template, abortSignal, execOptions, ...nanocellOptions } = options;
  abortSignal?.throwIfAborted();

  const cell = createNanocell(nanocellOptions);
  if (files) {
    cell.seedFiles(files);
  }
  const session = new NanocellNetworkSandboxSession(cell, {
    sandboxId,
    execOptions,
    ownCell: true,
  });

  try {
    await template?.prepare({
      session: session.restricted(),
      abortSignal,
    });
    return session;
  } catch (error) {
    await session.stop().catch(() => {});
    throw error;
  }
}
