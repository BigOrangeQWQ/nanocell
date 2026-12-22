import * as fs from 'node:fs';
import * as path from 'node:path';
import type { HostMountInfo, HostMountMode } from '@nanocell/native';
import { normalizePath } from '@nanocell/vfs';
import type { AuditSink, HostCommandHandler } from '@nanocell/wasi-host';
import {
  resolveMountMode,
  type MountRequestHandler,
  type MountRequestOptions,
  type MountRequestOutcome,
  type NanocellMountConfig,
} from './types.js';

export interface MountApprovalDeps {
  auditSink: AuditSink;
  onMountRequest?: MountRequestHandler;
  mount: (cfg: NanocellMountConfig) => HostMountInfo;
  listMounts: () => HostMountInfo[];
}

/**
 * Request mounting a host directory through the host's `onMountRequest` approval handler.
 * Always fails closed (`'deny'`) when no `onMountRequest` handler is configured.
 */
export async function executeMountRequest(
  req: MountRequestOptions,
  deps: MountApprovalDeps
): Promise<MountRequestOutcome> {
  const absHost = path.resolve(req.hostDir);
  const baseName =
    path.basename(absHost).replace(/[^a-zA-Z0-9._-]/g, '_') || 'host';
  const guestPath = normalizePath(req.guestPath ?? `/mnt/${baseName}`);
  const requestedMode: HostMountMode = resolveMountMode(req, 'ro');

  if (guestPath === '/' || guestPath === '/dev' || guestPath.startsWith('/dev/')) {
    const reason = `cannot mount at reserved guest path '${guestPath}'`;
    deps.auditSink({ ts: Date.now(), kind: 'mount.denied', hostDir: absHost, guestPath, reason });
    return { granted: false, mode: 'deny', hostDir: absHost, guestPath, reason };
  }

  if (!fs.existsSync(absHost) || !fs.statSync(absHost).isDirectory()) {
    const reason = `host directory does not exist: ${absHost}`;
    deps.auditSink({ ts: Date.now(), kind: 'mount.denied', hostDir: absHost, guestPath, reason });
    return { granted: false, mode: 'deny', hostDir: absHost, guestPath, reason };
  }

  deps.auditSink({
    ts: Date.now(),
    kind: 'mount.requested',
    hostDir: absHost,
    guestPath,
    mode: requestedMode,
    reason: req.reason,
  });

  if (!deps.onMountRequest) {
    const reason = 'mount request denied (no host approval handler configured)';
    deps.auditSink({ ts: Date.now(), kind: 'mount.denied', hostDir: absHost, guestPath, reason });
    return { granted: false, mode: 'deny', hostDir: absHost, guestPath, reason };
  }

  const rawDecision = await deps.onMountRequest({
    hostDir: absHost,
    guestPath,
    mode: requestedMode,
    reason: req.reason,
  });

  const normalized =
    typeof rawDecision === 'string'
      ? { decision: rawDecision }
      : rawDecision;
  const finalGuest = normalized.guestPath ? normalizePath(normalized.guestPath) : guestPath;

  if (normalized.decision === 'deny') {
    const reason = normalized.reason ?? 'denied by host policy';
    deps.auditSink({
      ts: Date.now(),
      kind: 'mount.denied',
      hostDir: absHost,
      guestPath: finalGuest,
      reason,
    });
    return { granted: false, mode: 'deny', hostDir: absHost, guestPath: finalGuest, reason };
  }

  const finalMode: HostMountMode = normalized.decision;
  deps.mount({ hostDir: absHost, guestPath: finalGuest, mode: finalMode });
  deps.auditSink({
    ts: Date.now(),
    kind: 'mount.granted',
    hostDir: absHost,
    guestPath: finalGuest,
    mode: finalMode,
  });
  return {
    granted: true,
    mode: finalMode,
    hostDir: absHost,
    guestPath: finalGuest,
  };
}

type ParsedMountArgs =
  | { action: 'list'; json: boolean }
  | {
      action: 'mount';
      hostDir: string;
      guestPath?: string;
      mode: HostMountMode;
      reason?: string;
      json: boolean;
    }
  | { action: 'error'; message: string };

function parseMountCommandArgs(args: string[]): ParsedMountArgs {
  if (args.length === 0) {
    return {
      action: 'error',
      message:
        'usage: nanocell-mount list | nanocell-mount <hostDir> [guestPath] [--ro|--cow] [--reason <text>]',
    };
  }
  if (args[0] === 'list' || args[0] === '--list') {
    return { action: 'list', json: args.includes('--json') };
  }
  if (args.length === 1 && args[0]!.trim().startsWith('{')) {
    try {
      const parsed = JSON.parse(args[0]!) as {
        hostDir?: string;
        guestPath?: string;
        mode?: HostMountMode;
        ro?: boolean;
        reason?: string;
      };
      if (!parsed.hostDir) {
        return { action: 'error', message: 'JSON payload missing required field "hostDir"' };
      }
      const mode: HostMountMode = resolveMountMode(parsed, 'ro');
      return {
        action: 'mount',
        hostDir: parsed.hostDir,
        guestPath: parsed.guestPath,
        mode,
        reason: parsed.reason,
        json: true,
      };
    } catch (err) {
      return {
        action: 'error',
        message: `invalid JSON mount request: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  let mode: HostMountMode = 'ro';
  let reason: string | undefined;
  let json = false;
  const positional: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--ro') {
      mode = 'ro';
    } else if (a === '--cow') {
      mode = 'cow';
    } else if (a === '--json') {
      json = true;
    } else if (a === '--reason') {
      reason = args[++i];
    } else {
      positional.push(a);
    }
  }
  if (!positional[0]) {
    return { action: 'error', message: 'missing <hostDir> argument' };
  }
  return {
    action: 'mount',
    hostDir: positional[0],
    guestPath: positional[1],
    mode,
    reason,
    json,
  };
}

/** Create the `nanocell-mount` HostCommandBus CLI handler for Core Sandbox and OS Sandbox shells. */
export function createMountCommandHandler(
  requestMount: (req: MountRequestOptions) => Promise<MountRequestOutcome>,
  listMounts: () => HostMountInfo[],
  forceJson = false
): HostCommandHandler {
  return async (req) => {
    const parsed = parseMountCommandArgs(req.args);
    if (parsed.action === 'error') {
      return { exitCode: 2, stderr: `${parsed.message}\n` };
    }
    if (parsed.action === 'list') {
      const mounts = listMounts();
      if (forceJson || parsed.json) {
        return { exitCode: 0, stdout: `${JSON.stringify(mounts)}\n` };
      }
      const lines = mounts.map((m) => `${m.guestPath}\t${m.mode}\t${m.hostDir}`);
      return { exitCode: 0, stdout: lines.length ? `${lines.join('\n')}\n` : '' };
    }

    const outcome = await requestMount({
      hostDir: parsed.hostDir,
      guestPath: parsed.guestPath,
      mode: parsed.mode,
      reason: parsed.reason,
    });

    if (forceJson || parsed.json) {
      return {
        exitCode: outcome.granted ? 0 : 1,
        stdout: `${JSON.stringify(outcome)}\n`,
        stderr: outcome.granted ? '' : `mount denied: ${outcome.reason ?? 'denied'}\n`,
      };
    }

    if (!outcome.granted) {
      return {
        exitCode: 1,
        stderr: `mount denied: ${outcome.reason ?? 'denied'}\n`,
      };
    }
    return {
      exitCode: 0,
      stdout: `mounted ${outcome.hostDir} at ${outcome.guestPath} (${outcome.mode})\n`,
    };
  };
}
