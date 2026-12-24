import * as fs from 'node:fs';
import * as path from 'node:path';
import type { Context } from '@deepseek-ai/cordis';
import { joinPath } from '@nanocell/core';
import { toPosixHostPath } from '@nanocell/harness-runtime';
import type { NanocellService } from './service.js';

interface AssembleContextLike {
  readonly session?: {
    readonly id?: string;
    readonly header?: { readonly cwd?: string };
    readonly meta?: { readonly cwd?: string };
  };
  readonly agent?: {
    readonly session?: {
      readonly id?: string;
      readonly header?: { readonly cwd?: string };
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

/** Build the static Nanocell sandbox guidance section (prompt-cache friendly). */
export function buildNanocellPromptSection(svc: NanocellService): string {
  const cfg = svc.config;
  const workspaceGuest = joinPath(cfg.agentHome, 'workspace');
  const lines = [
    '## Nanocell Sandbox',
    `- Core Sandbox (WASI Bash 5 + in-process \`python3\` & \`node\`/\`ts\`/\`tsx\` + pure-Rust CLI tools: \`rg\`/\`grep\`, \`jq\`/\`yq\`/\`tomlq\`/\`xq\`, \`sqlite3\`, \`iconv\`, \`patch\`, \`bc\`, \`archive\`/\`tar\`/\`zip\`/\`gzip\`/\`7z\`/\`zstd\`, \`date\`/\`cal\`/\`dadd\`/\`ddiff\`, \`timeout\`, \`curl\`/\`wget\`/\`xh\`, read-only \`git\`). Relative paths, \`~/workspace\`, \`${workspaceGuest}\`, and the host workspace path all refer to the same live workspace.`,
    '- Check available CLI tools via `ls /usr/bin` or `which <cmd>` (read `/usr/bin/<cmd>` for its runtime).',
  ];

  if (svc.configuredToolboxes.length > 0) {
    lines.push(
      `- Loaded optional WASI ToolPacks: ${svc.configuredToolboxes.join(', ')} (commands available in \`/usr/bin\`).`
    );
  }

  if (svc.osSandboxAvailable) {
    lines.push(
      '- Automatic OS Sandbox fallback is enabled for workloads unsupported by the Core Sandbox (or explicit `#!os` scripts) under the same session file policy.'
    );
  }

  if (cfg.browseHostRoot) {
    lines.push(
      `- Outside the workspace, directories under \`${cfg.hostPrefix}\` can be browsed; ${
        cfg.provideAccessTool
          ? 'when read/write approval is required, call `nanocell_request_host_access(path, access, reason)`.'
          : 'read/write access is managed via the Host Access panel when approval is required.'
      }`
    );
  }

  return lines.join('\n');
}

/** Build the compact dynamic per-session workspace & active-grants runtime context. */
export function buildNanocellRuntimeContext(
  svc: NanocellService,
  assembleCtx?: AssembleContextLike
): string {
  const cfg = svc.config;
  const session = assembleCtx?.session ?? assembleCtx?.agent?.session;
  const sessionId = session?.id ? String(session.id) : undefined;
  const policy = svc.resolvePolicyForSession(sessionId);
  const rawWorkspace =
    session?.meta?.cwd ??
    (svc.sandboxPolicyService ? policy.workspaceRoot : session?.header?.cwd ?? policy.workspaceRoot);
  let workspaceHost: string;
  try {
    workspaceHost = fs.realpathSync(rawWorkspace);
  } catch {
    workspaceHost = path.resolve(rawWorkspace);
  }
  const workspaceGuest = joinPath(cfg.agentHome, 'workspace');

  const wsMode = policy.mode === 'read-only' ? 'ro' : 'rw';
  const tmpMode = policy.mode === 'read-only' ? 'ro' : 'rw';

  const mounts: string[] = [`Scratch: ${cfg.tmpPath} (${tmpMode}, ephemeral)`];

  if (cfg.mountDshHome) {
    const dshMode =
      policy.mode === 'danger-full-access'
        ? 'rw'
        : policy.mode === 'read-only'
          ? 'ro'
          : cfg.dshHomeMode === 'cow'
            ? 'rw'
            : 'ro';
    mounts.push(`DSH config: ${joinPath(cfg.agentHome, '.dsh')} (${dshMode})`);
  }

  if (cfg.browseHostRoot) {
    mounts.push(
      policy.mode === 'danger-full-access'
        ? `Host root: ${cfg.hostPrefix} (rw, full access)`
        : `Host root: ${cfg.hostPrefix} (list-only; approval required for read/write)`
    );
  }

  const runtimeMeta: string[] = [`mode: ${policy.mode}`];
  if (cfg.timezone) {
    runtimeMeta.push(`tz: ${cfg.timezone}`);
  }
  if (svc.osSandboxAvailable) {
    runtimeMeta.push('os-fallback: on');
  }

  const lines = [
    `Nanocell runtime (${runtimeMeta.join(', ')}):`,
    `- Workspace (CWD): ${workspaceGuest} -> ${workspaceHost} (${wsMode})`,
  ];

  if (policy.additionalWritableRoots && policy.additionalWritableRoots.length > 0) {
    lines.push(
      `- Additional workspace dirs (${wsMode}): ${policy.additionalWritableRoots.join(', ')}`
    );
  }

  lines.push(`- ${mounts.join(' | ')}`);

  const loadedPlugins = svc.listLoadedPlugins();
  if (loadedPlugins.length > 0) {
    const summary = loadedPlugins.map((p) =>
      p.commands.length > 0 ? `${p.id} (${p.commands.slice(0, 6).join(', ')}${p.commands.length > 6 ? ', …' : ''})` : p.id
    );
    lines.push(`- Active plugins: ${summary.join(' | ')}`);
  } else if (svc.configuredToolboxes.length > 0) {
    lines.push(`- Configured toolboxes: ${svc.configuredToolboxes.join(', ')}`);
  }

  const grants = policy.mode === 'danger-full-access' ? [] : svc.accessGrants.listGrants(sessionId);
  if (grants.length > 0) {
    lines.push('- Extra host grants:');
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
