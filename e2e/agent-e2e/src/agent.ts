import type { AgentSandbox } from './sandbox.js';
import type { AgentDecision, AgentEvent, AgentRuntime, CommandRecord } from './types.js';

/** What a policy gets to look at before choosing the next action. */
export interface AgentObservation {
  /** Number of actions completed so far. */
  step: number;
  goal: string;
  /** Result of the previous action, or `null` on the first turn. */
  last: CommandRecord | null;
  /** Every record so far, oldest first. */
  history: readonly CommandRecord[];
}

/** Decides the next action from the observation. Mirrors one model turn of a real agent. */
export type AgentPolicy = (observation: AgentObservation) => AgentDecision | Promise<AgentDecision>;

export type AgentStopReason = 'finished' | 'max-steps' | 'error';

export interface AgentRunResult {
  goal: string;
  finished: boolean;
  stopReason: AgentStopReason;
  finishSummary?: string;
  error?: string;
  steps: number;
  records: CommandRecord[];
}

export interface AgentLoopOptions {
  goal: string;
  maxSteps?: number;
  onEvent?: (event: AgentEvent) => void;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

async function executeDecision(sandbox: AgentSandbox, decision: AgentDecision): Promise<CommandRecord> {
  switch (decision.type) {
    case 'exec':
      return sandbox.exec(decision.command, {
        ...(decision.runtime ? { runtime: decision.runtime } : {}),
        ...(decision.timeoutMs ? { timeoutMs: decision.timeoutMs } : {}),
      });
    case 'read':
      sandbox.read(decision.path);
      break;
    case 'write':
      sandbox.write(decision.path, decision.content);
      break;
    case 'list':
      sandbox.list(decision.path ?? '.');
      break;
    case 'finish':
      break;
  }

  const record = sandbox.records.at(-1);
  if (!record) throw new Error(`action ${decision.type} produced no record`);
  return record;
}

/**
 * Drive a policy against a sandbox until it finishes, runs out of steps, or the policy throws.
 * The loop does not know anything about the scenario; it is just the agent's turn-taking.
 */
export async function runAgentLoop(
  sandbox: AgentSandbox,
  policy: AgentPolicy,
  options: AgentLoopOptions
): Promise<AgentRunResult> {
  const maxSteps = options.maxSteps ?? 40;
  let steps = 0;

  const result = (partial: Partial<AgentRunResult> & Pick<AgentRunResult, 'finished' | 'stopReason'>): AgentRunResult => ({
    goal: options.goal,
    steps,
    records: sandbox.records,
    ...partial,
  });

  while (true) {
    if (steps >= maxSteps) {
      return result({ finished: false, stopReason: 'max-steps' });
    }

    let decision: AgentDecision;
    try {
      decision = await policy({
        step: steps,
        goal: options.goal,
        last: sandbox.records.at(-1) ?? null,
        history: sandbox.records,
      });
    } catch (error) {
      return result({ finished: false, stopReason: 'error', error: errorMessage(error) });
    }

    if (decision.type === 'finish') {
      return result({ finished: true, stopReason: 'finished', finishSummary: decision.summary });
    }

    let record: CommandRecord;
    try {
      record = await executeDecision(sandbox, decision);
    } catch (error) {
      return result({ finished: false, stopReason: 'error', error: errorMessage(error) });
    }

    steps += 1;
    options.onEvent?.({ step: steps, decision, record });
  }
}

/** Decision builders handed to scenario scripts. They only build decisions; the loop runs them. */
export interface AgentToolkit {
  exec(command: string, options?: { runtime?: AgentRuntime; timeoutMs?: number }): AgentDecision;
  read(path: string): AgentDecision;
  write(path: string, content: string): AgentDecision;
  list(path?: string): AgentDecision;
}

export const agentTools: AgentToolkit = {
  exec(command, options = {}) {
    return { type: 'exec', command, ...options };
  },
  read(path) {
    return { type: 'read', path };
  },
  write(path, content) {
    return { type: 'write', path, content };
  },
  list(path = '.') {
    return { type: 'list', path };
  },
};

/**
 * A scenario is written as an async generator: `yield` a decision, get the resulting
 * {@link CommandRecord} back, decide again. Returning a string finishes the run with that
 * summary, which keeps "agents" readable while still letting them branch on real output.
 */
export type AgentScript = (
  tools: AgentToolkit
) => AsyncGenerator<AgentDecision, string, CommandRecord>;

export function scriptedPolicy(script: AgentScript, tools: AgentToolkit = agentTools): AgentPolicy {
  const iterator = script(tools);
  let started = false;

  return async (observation) => {
    const input = started
      ? (observation.last ?? (undefined as unknown as CommandRecord))
      : (undefined as unknown as CommandRecord);
    const next = await iterator.next(input);
    started = true;

    if (next.done) {
      return { type: 'finish', summary: next.value ?? 'done' };
    }
    return next.value;
  };
}
