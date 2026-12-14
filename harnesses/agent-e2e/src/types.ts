/** Execution tiers understood by `@nanocell/core`'s `cell.exec`. */
export type AgentTier = 'auto' | 'l1' | 'l2' | 'l3' | 'py';

/** One thing a simulated agent asked the sandbox to do. */
export type AgentDecision =
  | { type: 'exec'; command: string; tier?: AgentTier; timeoutMs?: number }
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
  /** Which tier actually served an `exec` (`l1`, `py`, `l2`, `l3`). */
  tier?: string;
  /** Set when the router escalated the command from another tier. */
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
