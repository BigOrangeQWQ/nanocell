import {
  createNanocell,
  joinPath,
  normalizePath,
  type Nanocell,
  type NanocellExecOptions,
  type NanocellOptions,
  type SeedFilesMap,
} from '@nanocell/core';

/**
 * Default working directory for `bash-tool` sandboxes.
 * Matches `vercel-labs/bash-tool`'s `DEFAULT_DESTINATION = "/workspace"`.
 */
export const DEFAULT_BASH_TOOL_WORKDIR = '/workspace';

/**
 * Structural result shape expected by `bash-tool`'s `Sandbox.executeCommand`.
 */
export interface BashToolCommandResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

/**
 * File entry accepted by `bash-tool`'s `Sandbox.writeFiles`.
 */
export interface BashToolWriteFileEntry {
  path: string;
  content: string | Buffer | Uint8Array;
}

/**
 * Execution defaults applied to every command run through a {@link NanocellBashToolSandbox}.
 */
export type NanocellBashToolExecOptions = Omit<
  NanocellExecOptions,
  'cwd' | 'signal' | 'stdin'
>;

/**
 * Options for {@link createBashToolSandbox}.
 * Accepts all {@link NanocellOptions} (defaulting `workDir` to `'/workspace'`) plus
 * optional default execution overrides or an existing `Nanocell` instance to wrap.
 */
export interface NanocellBashToolSandboxOptions extends NanocellOptions {
  /** Wrap an existing `Nanocell` instance instead of creating a new one. */
  cell?: Nanocell;
  /**
   * Whether `stop()` / `close()` closes the underlying `Nanocell` instance.
   * Defaults to `true` when constructed internally, and `false` when `cell` is supplied.
   */
  ownCell?: boolean;
  /** Optional initial files to seed into the sandbox after creation (privileged bootstrap). */
  files?: SeedFilesMap;
  /** Default execution options forwarded to `cell.exec(...)` on every `executeCommand` call. */
  execOptions?: NanocellBashToolExecOptions;
}

/**
 * `bash-tool` (`vercel-labs/bash-tool`) compatible `Sandbox` backed by Nanocell.
 *
 * Pass directly to `createBashTool({ sandbox })` from `bash-tool` as a drop-in
 * local upgrade to `just-bash`, with full access to the underlying {@link Nanocell}
 * instance (`sandbox.cell`) for CoW snapshots, rollback, diffs, JS/TS/Python execution,
 * and host tool registration.
 */
export interface NanocellBashToolSandbox {
  /** Underlying Nanocell instance backing this sandbox. */
  readonly cell: Nanocell;
  /** Execute a Bash command inside the sandbox. */
  executeCommand(command: string): Promise<BashToolCommandResult>;
  /** Read a UTF-8 text file from the sandbox (enforcing `PolicyVfs`). */
  readFile(filePath: string): Promise<string>;
  /** Write one or more files into the sandbox, creating parent directories automatically. */
  writeFiles(files: Array<BashToolWriteFileEntry>): Promise<void>;
  /** Stop the sandbox and release owned resources. Idempotent. */
  stop(): Promise<void>;
  /** Alias for {@link stop}. Idempotent. */
  close(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}

function resolveSandboxPath(workDir: string, filePath: string): string {
  return filePath.startsWith('/') ? normalizePath(filePath) : joinPath(workDir, filePath);
}

/**
 * Wrap an existing {@link Nanocell} instance as a `bash-tool`-compatible `Sandbox`.
 * By default the caller retains ownership of `cell` (`ownCell: false`).
 */
export function createBashToolSandboxFromCell(
  cell: Nanocell,
  options: Pick<NanocellBashToolSandboxOptions, 'execOptions' | 'ownCell'> = {}
): NanocellBashToolSandbox {
  const ownCell = options.ownCell ?? false;
  const execOptions = options.execOptions;
  let stopped = false;

  const stop = async (): Promise<void> => {
    if (stopped) return;
    stopped = true;
    if (ownCell) {
      await cell.close();
    }
  };

  return {
    cell,
    async executeCommand(command: string): Promise<BashToolCommandResult> {
      const result = await cell.exec(command, {
        ...execOptions,
        cwd: cell.workDir,
      });
      return {
        stdout: result.stdout,
        stderr: result.stderr,
        exitCode: result.exitCode,
      };
    },
    async readFile(filePath: string): Promise<string> {
      const resolved = resolveSandboxPath(cell.workDir, filePath);
      return cell.fs.readTextFile(resolved);
    },
    async writeFiles(files: Array<BashToolWriteFileEntry>): Promise<void> {
      for (const file of files) {
        const resolved = resolveSandboxPath(cell.workDir, file.path);
        const data =
          typeof file.content === 'string'
            ? file.content
            : file.content instanceof Uint8Array
              ? file.content
              : new Uint8Array(file.content);
        cell.fs.writeFile(resolved, data, { recursive: true });
      }
    },
    stop,
    close: stop,
    async [Symbol.asyncDispose](): Promise<void> {
      await stop();
    },
  };
}

/**
 * Create a new `bash-tool`-compatible `Sandbox` backed by Nanocell.
 *
 * Defaults `workDir` to `'/workspace'` to match `bash-tool`'s default destination.
 *
 * @example
 * ```ts
 * import { createBashTool } from 'bash-tool';
 * import { createBashToolSandbox } from '@nanocell/ai-sdk';
 *
 * await using sandbox = createBashToolSandbox({ os: false });
 * const { tools } = await createBashTool({
 *   sandbox,
 *   files: { 'src/index.ts': 'export const answer = 42;\n' },
 * });
 * ```
 */
export function createBashToolSandbox(
  options: NanocellBashToolSandboxOptions = {}
): NanocellBashToolSandbox {
  const { cell: existingCell, ownCell, files, execOptions, ...nanocellOptions } = options;
  if (existingCell) {
    if (files) existingCell.seedFiles(files);
    return createBashToolSandboxFromCell(existingCell, {
      execOptions,
      ownCell: ownCell ?? false,
    });
  }

  const cell = createNanocell({
    workDir: DEFAULT_BASH_TOOL_WORKDIR,
    ...nanocellOptions,
  });
  if (files) {
    cell.seedFiles(files);
  }

  return createBashToolSandboxFromCell(cell, {
    execOptions,
    ownCell: ownCell ?? true,
  });
}
