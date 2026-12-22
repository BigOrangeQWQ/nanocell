import { describe, expect, it } from 'vitest';
import { createNanocell } from '@nanocell/core';
import {
  AgentSandbox,
  createPythonProjectScript,
  pythonProjectFiles,
  PYTHON_PROJECT_DIR,
  PYTHON_PROJECT_GOAL,
  runAgentLoop,
  scriptedPolicy,
  verifyPythonProject,
} from '../src/index.js';

/**
 * Slow, network-dependent scenario (downloads pytest and a managed Python via uv and boots
 * the Debian OS Sandbox image). Opt in with NANOCELL_E2E_OS=1 so the default `pnpm test` stays fast
 * and offline; the standalone runner `pnpm --filter @nanocell/agent-e2e e2e` always runs it.
 */
const enabled = process.env.NANOCELL_E2E_OS === '1';

describe.runIf(enabled)('simulated agent: python project (Core Sandbox + OS Sandbox)', () => {
  it(
    'fixes the project with uv/pytest, fetches a page with curl and commits with git',
    async () => {
      await using cell = createNanocell({
        workDir: '/work',
        files: pythonProjectFiles,
        os: { network: true },
      });
      const sandbox = new AgentSandbox(cell, { cwd: PYTHON_PROJECT_DIR, timeoutMs: 600_000 });

      const run = await runAgentLoop(sandbox, scriptedPolicy(createPythonProjectScript()), {
        goal: PYTHON_PROJECT_GOAL,
        maxSteps: 40,
      });

      const checks = verifyPythonProject(run, sandbox);
      const failed = checks.filter((check) => !check.passed).map((check) => `${check.name}${check.detail ? ` (${check.detail})` : ''}`);
      expect(failed).toEqual([]);
      expect(run.finished).toBe(true);
      expect(run.records.filter((record) => record.command.includes('pytest')).length).toBeGreaterThanOrEqual(3);
    },
    600_000
  );
});
