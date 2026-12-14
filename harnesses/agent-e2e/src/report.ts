import type { AgentRunResult } from './agent.js';
import type { CommandRecord } from './types.js';

export interface TierStats {
  count: number;
  milliseconds: number;
}

export interface AgentCheck {
  name: string;
  passed: boolean;
  detail?: string;
}

export interface AgentReport {
  scenario: string;
  goal: string;
  finished: boolean;
  stopReason: AgentRunResult['stopReason'];
  finishSummary?: string;
  error?: string;
  steps: number;
  wallMilliseconds: number;
  commandMilliseconds: number;
  commands: number;
  actions: Record<string, number>;
  tiers: Record<string, TierStats>;
  escalations: number;
  checks: AgentCheck[];
  transcript: CommandRecord[];
}

export interface BuildReportOptions {
  scenario: string;
  run: AgentRunResult;
  wallMilliseconds: number;
  checks?: AgentCheck[];
}

/** Aggregate a finished run into the shape the CLI/tests assert on. */
export function buildAgentReport(options: BuildReportOptions): AgentReport {
  const { run } = options;
  const tiers: Record<string, TierStats> = {};
  const actions: Record<string, number> = {};
  let commandMilliseconds = 0;
  let commands = 0;
  let escalations = 0;

  for (const record of run.records) {
    actions[record.action] = (actions[record.action] ?? 0) + 1;
    if (record.action === 'exec') {
      commands += 1;
      commandMilliseconds += record.durationMs;
      const key = record.tier ?? 'unknown';
      const stats = (tiers[key] ??= { count: 0, milliseconds: 0 });
      stats.count += 1;
      stats.milliseconds += record.durationMs;
      if (record.escalatedFrom) escalations += 1;
    }
  }

  return {
    scenario: options.scenario,
    goal: run.goal,
    finished: run.finished,
    stopReason: run.stopReason,
    ...(run.finishSummary ? { finishSummary: run.finishSummary } : {}),
    ...(run.error ? { error: run.error } : {}),
    steps: run.steps,
    wallMilliseconds: Math.round(options.wallMilliseconds),
    commandMilliseconds: Math.round(commandMilliseconds),
    commands,
    actions,
    tiers,
    escalations,
    checks: options.checks ?? [],
    transcript: run.records,
  };
}

function shorten(text: string, max = 96): string {
  const oneLine = text.replace(/\s+/g, ' ').trim();
  return oneLine.length > max ? `${oneLine.slice(0, max - 1)}…` : oneLine;
}

function escapePipes(text: string): string {
  return text.replace(/\|/g, '\\|');
}

/** Render the report as Markdown (used by the CLI and by CI job summaries). */
export function formatAgentReport(report: AgentReport): string {
  const lines: string[] = [];
  lines.push(`## Simulated agent E2E: ${report.scenario}`);
  lines.push('');
  lines.push(`- goal: ${report.goal}`);
  lines.push(
    `- outcome: **${report.finished ? 'finished' : `stopped (${report.stopReason})`}** in ${report.steps} steps, ${report.wallMilliseconds} ms wall` +
      ` (${report.commands} commands, ${report.commandMilliseconds} ms inside commands)`
  );
  lines.push(`- tiers: ${Object.entries(report.tiers).map(([tier, s]) => `${tier}×${s.count} (${s.milliseconds} ms)`).join(', ') || '—'}`);
  lines.push(`- escalations: ${report.escalations}`);
  if (report.finishSummary) lines.push(`- agent summary: ${report.finishSummary}`);
  if (report.error) lines.push(`- error: ${report.error}`);
  lines.push('');
  lines.push('### Transcript');
  lines.push('');
  lines.push('| # | action | tier | exit | ms | command | output |');
  lines.push('| ---: | --- | --- | ---: | ---: | --- | --- |');
  for (const record of report.transcript) {
    const output = [record.stdout, record.stderr].filter(Boolean).join(' ');
    lines.push(
      `| ${record.step} | ${record.action} | ${record.tier ?? '—'} | ${record.exitCode} | ${record.durationMs} | \`${escapePipes(shorten(record.command, 72)).replace(/`/g, "'")}\` | ${escapePipes(shorten(output))} |`
    );
  }
  if (report.checks.length > 0) {
    lines.push('');
    lines.push('### Checks');
    lines.push('');
    for (const check of report.checks) {
      lines.push(`- ${check.passed ? '✅' : '❌'} ${check.name}${check.detail ? ` — ${check.detail}` : ''}`);
    }
  }
  lines.push('');
  return lines.join('\n');
}
