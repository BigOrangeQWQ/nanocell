/** Execution runtimes understood by `@nanocell/core`'s `cell.exec`. */
export type AgentRuntime = 'auto' | 'ts' | 'js' | 'py' | 'bash' | 'os';

/** One thing a simulated agent asked the sandbox to do. */
export type AgentDecision =
  | { type: 'exec'; command: string; runtime?: AgentRuntime; timeoutMs?: number }
  | { type: 'read'; path: string }
  | { type: 'write'; path: string; content: string }
  | { type: 'list'; path?: string }
  | { type: 'finish'; summary: string };

export type AgentActionKind = AgentDecision['type'];

/** A resolved step: what was asked and what the sandbox actually did. */
export interface CommandRecord {
  /** 1-based step counter, shared by every action kind. */
  step: number;
  action: AgentActionKind;
  /** Command line for `exec`, `read <path>` / `write <path>` / `list <path>` otherwise. */
  command: string;
  /** Which runtime actually served an `exec` (`ts`, `js`, `py`, `bash`, `os`). */
  runtime?: string;
  /** Set when the router escalated the command from another runtime. */
  escalatedFrom?: string;
  exitCode: number;
  durationMs: number;
  stdout: string;
  stderr: string;
}

export interface AgentEvent {
  step: number;
  decision: AgentDecision;
  record: CommandRecord;
}
