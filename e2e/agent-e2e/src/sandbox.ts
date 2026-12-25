import type { Nanocell, NanocellExecResult } from '@nanocell/core';
import type { AgentRuntime, CommandRecord } from './types.js';

export interface AgentSandboxOptions {
  /** Working directory for `exec` and relative `cell.fs` paths. Defaults to the cell's workDir. */
  cwd?: string;
  timeoutMs?: number;
  /** Cap how much of each stdout/stderr is kept on the record (the transcript). */
  maxCaptureBytes?: number;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Thin, observable wrapper around a {@link Nanocell} cell. Everything a simulated agent does
 * goes through here, so the run can be replayed and asserted on without touching the agent
 * policy itself.
 */
export class AgentSandbox {
  readonly records: CommandRecord[] = [];
  private step = 0;

  constructor(
    readonly cell: Nanocell,
    private readonly defaults: AgentSandboxOptions = {}
  ) {}

  get cwd(): string {
    return this.defaults.cwd ?? this.cell.workDir ?? '/work';
  }

  /** Resolve a path the way a shell would: absolute stays, relative is under {@link cwd}. */
  private resolve(path: string): string {
    if (path.startsWith('/')) return path;
    return `${this.cwd.replace(/\/+$/, '')}/${path.replace(/^\.\/+/, '')}`;
  }

  private capture(text: string): string {
    const limit = this.defaults.maxCaptureBytes ?? 4000;
    return text.length > limit ? `${text.slice(0, limit)}…[truncated]` : text;
  }

  private record(partial: Omit<CommandRecord, 'step'>): CommandRecord {
    const record: CommandRecord = { step: ++this.step, ...partial };
    this.records.push(record);
    return record;
  }

  /** Run a shell command (or Core Sandbox script) through the runtime router and record the result. */
  async exec(
    command: string,
    options: { runtime?: AgentRuntime; timeoutMs?: number } = {}
  ): Promise<CommandRecord> {
    const started = performance.now();
    let result: NanocellExecResult;
    try {
      result = await this.cell.exec(command, {
        runtime: options.runtime ?? 'auto',
        cwd: this.cwd,
        timeoutMs: options.timeoutMs ?? this.defaults.timeoutMs ?? 180_000,
      });
    } catch (error) {
      this.record({
        action: 'exec',
        command,
        runtime: options.runtime,
        exitCode: 70,
        durationMs: Math.round(performance.now() - started),
        stdout: '',
        stderr: errorMessage(error),
      });
      throw error;
    }

    return this.record({
      action: 'exec',
      command,
      ...(result.runtime ? { runtime: result.runtime } : {}),
      ...(result.escalatedFrom ? { escalatedFrom: result.escalatedFrom } : {}),
      exitCode: result.exitCode,
      durationMs: Math.round(result.durationMs ?? performance.now() - started),
      stdout: this.capture(result.stdout),
      stderr: this.capture(result.stderr),
    });
  }

  /** Read a text file through the sandbox filesystem facade. */
  read(path: string): string {
    const started = performance.now();
    const content = this.cell.fs.readTextFile(this.resolve(path));
    this.record({
      action: 'read',
      command: `read ${path}`,
      exitCode: 0,
      durationMs: Math.round(performance.now() - started),
      stdout: this.capture(content),
      stderr: '',
    });
    return content;
  }

  /** Create or overwrite a text file, creating parent directories as needed. */
  write(path: string, content: string): void {
    const started = performance.now();
    this.cell.fs.writeFile(this.resolve(path), content, { recursive: true });
    this.record({
      action: 'write',
      command: `write ${path}`,
      exitCode: 0,
      durationMs: Math.round(performance.now() - started),
      stdout: `${content.length} bytes`,
      stderr: '',
    });
  }

  /** List a directory. */
  list(path = '.'): string[] {
    const started = performance.now();
    const entries = this.cell.fs.listDir(this.resolve(path));
    const names = entries.map((entry) => entry.name).sort();
    this.record({
      action: 'list',
      command: `list ${path}`,
      exitCode: 0,
      durationMs: Math.round(performance.now() - started),
      stdout: names.join('\n'),
      stderr: '',
    });
    return names;
  }

  /** Runtimes that actually served commands so far, in first-use order. */
  runtimesUsed(): string[] {
    const runtimes: string[] = [];
    for (const record of this.records) {
      if (record.runtime && !runtimes.includes(record.runtime)) runtimes.push(record.runtime);
    }
    return runtimes;
  }
}
