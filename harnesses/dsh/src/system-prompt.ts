import * as fs from 'node:fs';
import * as path from 'node:path';
import type { Context } from '@deepseek-ai/cordis';
import { joinPath } from '@nanocell/core';
import { toPosixHostPath } from '@nanocell/harness-runtime';
import type { NanocellService } from './service.js';

interface AssembleContextLike {
  readonly session?: {
    readonly id?: string;
    readonly meta?: { readonly cwd?: string };
  };
  readonly agent?: {
    readonly session?: {
      readonly id?: string;
      readonly meta?: { readonly cwd?: string };
    };
  };
}

interface SystemPromptServiceLike {
  section(def: {
    readonly name: string;
    readonly order: number;
    readonly text: string | ((ctx: AssembleContextLike) => string);
    readonly interpolate?: boolean;
  }): () => void;
  context(def: {
    readonly name: string;
    readonly order: number;
    readonly text: string | ((ctx: AssembleContextLike) => string);
    readonly interpolate?: boolean;
    readonly required?: boolean;
  }): () => void;
}

export const NANOCELL_PROMPT_SECTION_NAME = 'nanocell:sandbox';
export const NANOCELL_PROMPT_CONTEXT_NAME = 'nanocell:workspace';

/** Build the static Nanocell sandbox & workspace prompt section. */
export function buildNanocellPromptSection(svc: NanocellService): string {
  const cfg = svc.config;
  const workspaceGuest = joinPath(cfg.agentHome, 'workspace');
  const lines = [
    '## Nanocell Sandbox Environment',
    `- You are executing inside a Nanocell sandbox (WASI Bash 5 shell over an isolated virtual filesystem).`,
    `- Default working directory & workspace: \`${workspaceGuest}\` (\`~/workspace\`). Shell commands and relative file paths start in this workspace by default. Relative paths, \`~/workspace/...\`, \`${workspaceGuest}/...\`, and the host workspace path all refer to the same live workspace files.`,
    `- Temporary scratch directory: \`${cfg.tmpPath}\` is writable in memory and isolated from the host workspace.`,
    `- Available CLI tools: all installed sandbox CLIs across execution tiers (L1/L2/L3) are mounted in the read-only virtual directory \`/usr/bin\`. Query available tools via \`ls /usr/bin\`, \`which <cmd>\`, or reading \`/usr/bin/<cmd>\` (which reports the backing tier) before assuming a command exists or is missing.`,
  ];

  if (cfg.browseHostRoot) {
    lines.push(
      `- Host filesystem discovery: directories outside the workspace can be listed/inspected under \`${cfg.hostPrefix}/...\` (browse-only). Reading or writing outside the workspace requires user approval${
        cfg.provideAccessTool
          ? ' — call `nanocell_request_host_access(path, access, reason)` to request `read` or `write` access to a host directory, or trigger an access attempt so it appears in the user\'s Host Access approval queue.'
          : ' via the user\'s Host Access panel.'
      }`
    );
  }

  return lines.join('\n');
}

/** Build the dynamic per-session workspace & active-grants runtime context snapshot. */
export function buildNanocellRuntimeContext(
  svc: NanocellService,
  assembleCtx?: AssembleContextLike
): string {
  const cfg = svc.config;
  const session = assembleCtx?.session ?? assembleCtx?.agent?.session;
  const sessionId = session?.id ? String(session.id) : undefined;
  const policy = svc.resolvePolicyForSession(sessionId);
  const rawWorkspace = session?.meta?.cwd ?? policy.workspaceRoot;
  let workspaceHost: string;
  try {
    workspaceHost = fs.realpathSync(rawWorkspace);
  } catch {
    workspaceHost = path.resolve(rawWorkspace);
  }
  const workspaceGuest = joinPath(cfg.agentHome, 'workspace');

  const wsMode = policy.mode === 'read-only' ? 'ro' : 'rw';
  const dshMode =
    policy.mode === 'danger-full-access'
      ? 'rw'
      : policy.mode === 'read-only'
        ? 'ro'
        : cfg.dshHomeMode === 'cow'
          ? 'rw'
          : 'ro';

  const lines = [
    `Nanocell sandbox paths (mode: ${policy.mode}):`,
    `- Workspace (default CWD): ${workspaceGuest} (~/workspace) -> host: ${workspaceHost} (${wsMode})`,
    `- DSH config: ${joinPath(cfg.agentHome, '.dsh')} (${dshMode})`,
    `- Temp scratch: ${cfg.tmpPath} (${policy.mode === 'read-only' ? 'ro' : 'rw'}, ephemeral)`,
    `- Available CLIs: /usr/bin (ro, virtual directory listing all available L1/L2/L3 CLI tools; inspect with \`ls /usr/bin\` or \`which <cmd>\`)`,
  ];

  if (cfg.browseHostRoot) {
    if (policy.mode === 'danger-full-access') {
      lines.push(`- Host filesystem root: ${cfg.hostPrefix} (rw, full access)`);
    } else {
      lines.push(
        `- Host browse root: ${cfg.hostPrefix} (directory listing only; host reads/writes outside workspace require approval)`
      );
    }
  }

  const grants = policy.mode === 'danger-full-access' ? [] : svc.accessGrants.listGrants(sessionId);
  if (grants.length > 0) {
    lines.push('- Authorized extra host folders (this session):');
    for (const grant of grants) {
      const mode = grant.access === 'write' ? 'rw' : 'ro';
      const guestAlias = `${cfg.hostPrefix}${toPosixHostPath(grant.grantDir)}`;
      lines.push(`  - ${grant.grantDir} (${mode}) -> ${guestAlias}`);
    }
  }

  return lines.join('\n');
}

/**
 * Optionally register Nanocell's static sandbox guidance (`section`) and dynamic
 * per-session workspace/grants snapshot (`context`) whenever both `nanocell` and
 * DSH's `systemPrompt` service are available.
 */
export function registerNanocellSystemPrompt(ctx: Context): void {
  ctx.inject(['nanocell', 'systemPrompt'], (scope) => {
    const svc = scope.get('nanocell') as NanocellService | undefined;
    const sp = scope.get('systemPrompt') as SystemPromptServiceLike | undefined;
    if (!svc || !sp || typeof sp.section !== 'function' || typeof sp.context !== 'function') {
      return;
    }

    scope.effect(
      () =>
        sp.section({
          name: NANOCELL_PROMPT_SECTION_NAME,
          order: 1005, // right alongside TOOL_BASH (1000)
          interpolate: false,
          text: () => buildNanocellPromptSection(svc),
        }),
      'nanocell:system-prompt-section'
    );

    scope.effect(
      () =>
        sp.context({
          name: NANOCELL_PROMPT_CONTEXT_NAME,
          order: 112, // right after WORKING_DIRECTORY (100) and SANDBOX_POLICY (110)
          required: true,
          interpolate: false,
          text: (assembleCtx) => buildNanocellRuntimeContext(svc, assembleCtx),
        }),
      'nanocell:system-prompt-context'
    );
  });
}
