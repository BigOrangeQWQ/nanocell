import type { AuditSink } from './audit.js';

export interface HostCommandRequest {
  command: string;
  args: string[];
  cwd: string;
  env: Record<string, string>;
  stdin: Uint8Array;
}

export interface HostCommandResponse {
  exitCode: number;
  stdout?: Uint8Array | string;
  stderr?: Uint8Array | string;
}

export type HostCommandHandler = (
  req: HostCommandRequest
) => Promise<HostCommandResponse> | HostCommandResponse;

/**
 * Shared external CLI command dispatch bus dedicated to Shell tiers:
 * L2 (Brush ProcessLauncher) and L3 (Wasm-Linux / OS sandbox shims).
 *
 * Structured L1 code-tier tool calls use `PtcToolBus` instead.
 */
export class HostCommandBus {
  private readonly handlers = new Map<string, HostCommandHandler>();
  private fallbackHandler: HostCommandHandler | null = null;
  private readonly onAudit?: AuditSink;

  constructor(opts?: { onAudit?: AuditSink }) {
    this.onAudit = opts?.onAudit;
  }

  register(name: string, handler: HostCommandHandler): this {
    this.handlers.set(name, handler);
    return this;
  }

  unregister(name: string): boolean {
    return this.handlers.delete(name);
  }

  setFallback(handler: HostCommandHandler | null): this {
    this.fallbackHandler = handler;
    return this;
  }

  has(name: string): boolean {
    return this.handlers.has(name);
  }

  hasHandlerFor(name: string): boolean {
    return this.handlers.has(name) || this.fallbackHandler !== null;
  }

  list(): string[] {
    return Array.from(this.handlers.keys()).sort();
  }

  async dispatch(req: HostCommandRequest): Promise<HostCommandResponse | null> {
    const handler = this.handlers.get(req.command) ?? this.fallbackHandler;
    if (!handler) return null;

    const start = Date.now();
    const res = await handler(req);
    this.onAudit?.({
      ts: Date.now(),
      kind: 'tool.call',
      command: req.command,
      args: req.args,
      exitCode: res.exitCode,
      durationMs: Date.now() - start,
    });
    return res;
  }
}
