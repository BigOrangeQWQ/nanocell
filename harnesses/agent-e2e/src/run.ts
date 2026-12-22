import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { createNanocell } from '@nanocell/core';
import {
  AgentSandbox,
  buildAgentReport,
  createPythonProjectScript,
  formatAgentReport,
  pythonProjectFiles,
  PYTHON_PROJECT_DIR,
  PYTHON_PROJECT_GOAL,
  runAgentLoop,
  scriptedPolicy,
  verifyPythonProject,
} from './index.js';

/**
 * JSPI (`WebAssembly.Suspending`) is only needed by the Wasm-Linux OS Sandbox on Node 24 where it is still behind a
 * flag; the Core Sandbox works without it. Re-exec ourselves once with the flag instead of failing.
 */
function ensureJspi(): void {
  if ('Suspending' in WebAssembly) return;
  if (process.env.NANOCELL_JSPI_REEXEC === '1') return;
  const nodeMajor = Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10);
  if (nodeMajor < 24) return;

  const result = spawnSync(
    process.execPath,
    ['--experimental-wasm-jspi', ...process.argv.slice(1)],
    { stdio: 'inherit', env: { ...process.env, NANOCELL_JSPI_REEXEC: '1' } }
  );
  process.exit(result.status ?? 1);
}

const here = path.dirname(fileURLToPath(import.meta.url));
const reportDir = process.env.AGENT_E2E_REPORT_DIR ?? path.resolve(here, '../report');

async function main(): Promise<void> {
  ensureJspi();

  const started = performance.now();
  const cell = createNanocell({
    workDir: '/work',
    files: pythonProjectFiles,
    os: { network: true },
  });
  const sandbox = new AgentSandbox(cell, { cwd: PYTHON_PROJECT_DIR, timeoutMs: 600_000 });

  try {
    const run = await runAgentLoop(sandbox, scriptedPolicy(createPythonProjectScript()), {
      goal: PYTHON_PROJECT_GOAL,
      maxSteps: 40,
      onEvent(event) {
        const { record } = event;
        const line = record.command.split('\n')[0]?.slice(0, 88) ?? '';
        console.error(
          `[step ${String(event.step).padStart(2)}] ${record.action.padEnd(5)} runtime=${(record.runtime ?? '-').padEnd(4)} exit=${String(record.exitCode).padStart(3)} ${String(record.durationMs).padStart(6)} ms  ${line}`
        );
      },
    });

    const checks = verifyPythonProject(run, sandbox);
    const report = buildAgentReport({
      scenario: 'python-project (Core Sandbox + OS Sandbox, uv/curl/git)',
      run,
      wallMilliseconds: performance.now() - started,
      checks,
    });

    fs.mkdirSync(reportDir, { recursive: true });
    fs.writeFileSync(path.join(reportDir, 'agent-e2e-report.json'), JSON.stringify(report, null, 2));
    fs.writeFileSync(path.join(reportDir, 'agent-e2e-report.md'), formatAgentReport(report));

    console.log(formatAgentReport(report));

    const failed = checks.filter((check) => !check.passed);
    console.error(
      `agent-e2e: ${failed.length === 0 ? `all ${checks.length} checks passed` : `${failed.length}/${checks.length} checks FAILED`}`
    );
    process.exitCode = failed.length === 0 ? 0 : 1;
  } finally {
    await cell.close();
  }
}

await main();
