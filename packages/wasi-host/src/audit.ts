export type AuditEvent =
  | { ts: number; kind: 'exec.start'; component: string; args: string[] }
  | { ts: number; kind: 'exec.end'; component: string; exitCode: number; durationMs: number }
  | { ts: number; kind: 'exec.timeout'; component: string; timeoutMs: number }
  | { ts: number; kind: 'exec.abort'; component: string }
  | { ts: number; kind: 'fs.denied'; path: string; op: string; reason: string }
  | { ts: number; kind: 'fs.quota'; path: string; limit: string }
  | { ts: number; kind: 'stream.truncated'; stream: 'stdout' | 'stderr'; maxBytes: number }
  | { ts: number; kind: 'tool.call'; command: string; args: string[]; exitCode: number; durationMs: number }
  | { ts: number; kind: 'ptc.call'; tool: string; ok: boolean; durationMs: number }
  | { ts: number; kind: 'mount.requested'; hostDir: string; guestPath: string; mode: 'ro' | 'cow'; reason?: string }
  | { ts: number; kind: 'mount.granted'; hostDir: string; guestPath: string; mode: 'ro' | 'cow' }
  | { ts: number; kind: 'mount.denied'; hostDir: string; guestPath: string; reason?: string }
  | { ts: number; kind: 'mount.unmounted'; guestPath: string };

export type AuditSink = (event: AuditEvent) => void;

export class MemoryAuditLog {
  private readonly events: AuditEvent[] = [];

  readonly sink: AuditSink = (event) => {
    this.events.push(event);
  };

  list(): readonly AuditEvent[] {
    return this.events;
  }

  byKind<K extends AuditEvent['kind']>(kind: K): Extract<AuditEvent, { kind: K }>[] {
    return this.events.filter((e): e is Extract<AuditEvent, { kind: K }> => e.kind === kind);
  }

  clear(): void {
    this.events.length = 0;
  }
}
