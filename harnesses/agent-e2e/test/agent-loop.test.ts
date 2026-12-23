import { describe, expect, it } from 'vitest';
import { createNanocell } from '@nanocell/core';
import {
  AgentSandbox,
  buildAgentReport,
  formatAgentReport,
  runAgentLoop,
  scriptedPolicy,
  type AgentScript,
  type AgentToolkit,
} from '../src/index.js';

const seed = {
  'proj/calc.py': 'def add(a, b):\n    return a - b\n',
  'proj/test_calc.py': 'from calc import add\nassert add(2, 3) == 5, "add is broken"\nprint("ok")\n',
};

describe('simulated agent loop (Core Sandbox only)', () => {
  it('runs a read → edit → failing test → passing test cycle in one cell', async () => {
    await using cell = createNanocell({ workDir: '/work', os: false }).seedFiles(seed);
    const sandbox = new AgentSandbox(cell, { cwd: '/work/proj' });

    const script: AgentScript = async function* (tools: AgentToolkit) {
      const first = yield tools.exec('python3 test_calc.py', { runtime: 'bash' });
      if (first.exitCode === 0) return 'nothing to fix';

      const file = yield tools.read('calc.py');
      yield tools.write('calc.py', file.stdout.replace('a - b', 'a + b'));

      const second = yield tools.exec('python3 test_calc.py', { runtime: 'bash' });
      if (second.exitCode !== 0) return 'still failing';

      // Core Sandbox Python (Monty) in the same cell, same VFS.
      yield tools.exec('print(2 + 3)', { runtime: 'py' });

      return 'fixed add()';
    };

    const run = await runAgentLoop(sandbox, scriptedPolicy(script), { goal: 'fix add', maxSteps: 10 });

    expect(run.finished).toBe(true);
    expect(run.finishSummary).toBe('fixed add()');
    expect(run.steps).toBe(5);
    expect(sandbox.runtimesUsed()).toEqual(['bash', 'py']);
    expect(run.records.map((record) => record.action)).toEqual(['exec', 'read', 'write', 'exec', 'exec']);

    // The failing run came first, the fixed run passed, and the Python snippet ran in the same cell.
    const [firstTest, , , secondTest, pyStep] = run.records;
    expect(firstTest?.exitCode).toBe(1);
    expect(secondTest?.exitCode).toBe(0);
    expect(secondTest?.stdout).toBe('ok\n');
    expect(pyStep?.runtime).toBe('py');
    expect(pyStep?.stdout).toBe('5\n');
    expect(sandbox.cell.fs.readTextFile('/work/proj/calc.py')).toContain('a + b');

    const report = buildAgentReport({ scenario: 'unit', run, wallMilliseconds: 1, checks: [] });
    expect(report.commands).toBe(3);
    expect(report.runtimes.bash?.count).toBe(2);
    expect(report.runtimes.py?.count).toBe(1);
    expect(formatAgentReport(report)).toContain('Simulated agent E2E: unit');
  });

  it('stops at maxSteps without hanging', async () => {
    await using cell = createNanocell({ workDir: '/work', os: false });
    const sandbox = new AgentSandbox(cell);
    const script: AgentScript = async function* (tools) {
      while (true) {
        yield tools.exec('echo tick', { runtime: 'bash' });
      }
    };

    const run = await runAgentLoop(sandbox, scriptedPolicy(script), { goal: 'never finishes', maxSteps: 3 });

    expect(run.finished).toBe(false);
    expect(run.stopReason).toBe('max-steps');
    expect(run.steps).toBe(3);
    expect(run.records).toHaveLength(3);
  });

  it('turns a policy exception into an error stop instead of rejecting', async () => {
    await using cell = createNanocell({ workDir: '/work', os: false });
    const sandbox = new AgentSandbox(cell);

    const run = await runAgentLoop(
      sandbox,
      () => {
        throw new Error('model exploded');
      },
      { goal: 'boom' }
    );

    expect(run.finished).toBe(false);
    expect(run.stopReason).toBe('error');
    expect(run.error).toContain('model exploded');
  });
});
