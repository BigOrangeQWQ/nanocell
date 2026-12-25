import * as path from 'node:path';
import type { Context } from '@deepseek-ai/cordis';
import { joinPath } from '@nanocell/core';
import {
  isSubpathOrEqual,
  toPosixHostPath,
  type HostAccessKind,
} from '@nanocell/harness-runtime';

interface ToolRegistryLike {
  register(tool: unknown): () => void;
}

interface ToolExecLike {
  readonly signal?: AbortSignal;
  readonly agent?: {
    readonly session?: {
      readonly id?: string;
    };
  };
}

/**
 * Resolve a model-supplied path (either a host path like `/Users/alice/docs/a.md`,
 * a sandbox `/host/...` path like `/host/Users/alice/docs/a.md`, or a Windows
 * `/host/mnt/c/Users/alice/docs/a.md` path) into an absolute host OS path.
 */
function toHostRequestPath(rawPath: string, hostPrefix: string): string {
  const trimmed = rawPath.trim();
  if (!trimmed) {
    throw new Error('path must be a non-empty absolute host or /host/... path');
  }
  if (isSubpathOrEqual(trimmed, hostPrefix)) {
    const stripped = trimmed === hostPrefix ? '/' : trimmed.slice(hostPrefix.length);
    const winMnt = /^\/mnt\/([a-zA-Z])(?:\/(.*))?$/.exec(stripped);
    if (winMnt) {
      const drive = winMnt[1]!.toUpperCase();
      const rest = winMnt[2] ?? '';
      return path.resolve(`${drive}:\\${rest.replace(/\//g, '\\')}`);
    }
    return path.resolve(stripped || '/');
  }
  return path.resolve(trimmed);
}

/**
 * Register the model-facing `nanocell_request_host_access` tool on DSH's `ctx.tools`
 * (when `ctx.tools` is available in the Cordis app).
 *
 * Allows the LLM to explicitly request session-scoped `read` or `write` access to any
 * host directory/file outside the workspace. File paths are automatically promoted to
 * their parent directory, and pending requests appear in the DSH Access Panel.
 */
export function registerHostAccessTool(ctx: Context): void {
  ctx.inject(['nanocell', 'tools'], (scope) => {
    const tools = scope.get('tools') as ToolRegistryLike | undefined;
    if (!tools?.register) return;

    scope.effect(
      () =>
        tools.register({
          name: 'nanocell_request_host_access',
          description:
            'Request session-scoped read or write permission for a host directory or file outside the workspace. ' +
            'Directory listings under /host are browsable without approval, while reading file contents or writing requires user approval in the Access panel. ' +
            'File paths are automatically promoted to their parent directory.',
          parameters: {
            type: 'object',
            additionalProperties: false,
            properties: {
              path: {
                type: 'string',
                description:
                  'Absolute host path (e.g. "/Users/alice/docs/spec.md") or sandbox /host/... path to request access for.',
              },
              access: {
                type: 'string',
                enum: ['read', 'write'],
                description:
                  '"read" to read files under the directory, or "write" to read and modify files under the directory.',
              },
              reason: {
                type: 'string',
                description:
                  'Short, clear explanation shown to the user describing why this host access is needed.',
              },
            },
            required: ['path', 'access', 'reason'],
          },
          output: {
            schema: {
              type: 'object',
              additionalProperties: false,
              properties: {
                content: { type: 'string' },
              },
              required: ['content'],
            },
            render: (_args: unknown, value: { content: string }) => [
              { type: 'text' as const, text: value.content },
            ],
          },
          async execute(
            args: { path: string; access: HostAccessKind; reason: string },
            exec?: ToolExecLike
          ) {
            const svc = scope.nanocell;
            const hostPath = toHostRequestPath(args.path, svc.config.hostPrefix);
            const sessionId = exec?.agent?.session?.id
              ? String(exec.agent.session.id)
              : undefined;
            const policy = svc.resolvePolicyForSession(sessionId);

            const res = await svc.requestHostAccess({
              hostPath,
              access: args.access,
              reason: args.reason,
              source: 'tool',
              policy,
              sessionId,
              signal: exec?.signal,
            });

            const guestDir = joinPath(svc.config.hostPrefix, toPosixHostPath(res.grantDir));
            return {
              content: JSON.stringify({
                granted: res.granted,
                grantedAccess: res.grantedAccess ?? null,
                grantDir: res.grantDir,
                guestPath: guestDir,
                status: res.request?.status ?? (res.granted ? 'approved' : 'denied'),
              }),
            };
          },
          presentCall: (args: { path?: string; access?: string }) => ({
            card: 'generic',
            title: `Request host ${args.access ?? 'read'} access`,
            kind: 'other',
            rawInput: args.path ?? '',
          }),
        }),
      'nanocell:access-tool'
    );
  });
}
