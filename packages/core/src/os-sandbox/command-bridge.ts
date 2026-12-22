import * as fs from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import type { HostCommandBus } from '@nanocell/wasi-host';

interface BridgeRpcRequest {
  command: string;
  args: string[];
  cwd: string;
  env: Record<string, string>;
  stdinBase64: string;
}

interface BridgeRpcResponse {
  exitCode: number;
  stdoutBase64: string;
  stderrBase64: string;
}

const INTERPRETER_NAMES = new Set(['node', 'qjs', 'python', 'python3']);

/**
 * Local Unix-domain-socket bridge that exposes Nanocell's `HostCommandBus` tools
 * (e.g. `cell.registerTool(...)` / `nanocell-mount`) as real executable shims inside
 * host-process OS Sandbox backends (`bwrap`, `seatbelt`) and Docker sidecar containers.
 *
 * Interpreter shims (`node`, `qjs`, `python`, `python3`) are excluded so OS Sandbox escalations
 * run the real native/Linux interpreters without looping back into the Core Sandbox.
 */
export class HostCommandBridge {
  readonly baseDir: string;
  readonly binDir: string;
  readonly socketPath: string;
  private readonly commandBus: HostCommandBus;
  private readonly guestSocketPath: string;
  private readonly nodeExecutable: string;
  private server: net.Server | null = null;
  private syncedNames = new Set<string>();
  private closed = false;

  constructor(
    commandBus: HostCommandBus,
    opts?: {
      /** Path to the socket as observed inside the guest (differs from host path in Docker). */
      guestSocketPath?: string;
      /** Node executable invoked by generated shims (defaults to `process.execPath` for OS sandboxes). */
      nodeExecutable?: string;
    }
  ) {
    this.commandBus = commandBus;
    const rawDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nc-bus-'));
    this.baseDir = fs.realpathSync(rawDir);
    this.binDir = path.join(this.baseDir, 'bin');
    fs.mkdirSync(this.binDir, { recursive: true, mode: 0o755 });
    this.socketPath = path.join(this.baseDir, 'bus.sock');
    this.guestSocketPath = opts?.guestSocketPath ?? this.socketPath;
    this.nodeExecutable = opts?.nodeExecutable ?? process.execPath;
  }

  async start(): Promise<void> {
    if (this.server) return;
    const server = net.createServer((socket) => {
      const chunks: Buffer[] = [];
      let handled = false;

      const processPayload = async (rawLine: string) => {
        if (handled) return;
        handled = true;
        try {
          const req = JSON.parse(rawLine) as BridgeRpcRequest;
          const stdin = req.stdinBase64 ? Buffer.from(req.stdinBase64, 'base64') : new Uint8Array(0);
          const res = await this.commandBus.dispatch({
            command: req.command,
            args: req.args ?? [],
            cwd: req.cwd ?? '/',
            env: req.env ?? {},
            stdin,
          });
          let resp: BridgeRpcResponse;
          if (!res) {
            resp = {
              exitCode: 127,
              stdoutBase64: '',
              stderrBase64: Buffer.from(`${req.command}: command not found\n`, 'utf8').toString('base64'),
            };
          } else {
            const outBuf =
              res.stdout === undefined
                ? Buffer.alloc(0)
                : typeof res.stdout === 'string'
                  ? Buffer.from(res.stdout, 'utf8')
                  : Buffer.from(res.stdout);
            const errBuf =
              res.stderr === undefined
                ? Buffer.alloc(0)
                : typeof res.stderr === 'string'
                  ? Buffer.from(res.stderr, 'utf8')
                  : Buffer.from(res.stderr);
            resp = {
              exitCode: res.exitCode,
              stdoutBase64: outBuf.toString('base64'),
              stderrBase64: errBuf.toString('base64'),
            };
          }
          socket.end(`${JSON.stringify(resp)}\n`);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const resp: BridgeRpcResponse = {
            exitCode: 1,
            stdoutBase64: '',
            stderrBase64: Buffer.from(`nanocell bridge error: ${msg}\n`, 'utf8').toString('base64'),
          };
          socket.end(`${JSON.stringify(resp)}\n`);
        }
      };

      socket.on('data', (chunk) => {
        chunks.push(chunk);
        const buf = Buffer.concat(chunks);
        const nl = buf.indexOf(0x0a);
        if (nl !== -1) {
          void processPayload(buf.subarray(0, nl).toString('utf8'));
        }
      });
      socket.on('end', () => {
        if (!handled && chunks.length > 0) {
          void processPayload(Buffer.concat(chunks).toString('utf8').trim());
        }
      });
    });

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(this.socketPath, () => {
        try {
          fs.chmodSync(this.socketPath, 0o666);
        } catch {
          // ignore
        }
        resolve();
      });
    });
    server.unref();
    this.server = server;
    this.syncShims();
  }

  /**
   * Generate or refresh executable shim scripts in `this.binDir` for every custom
   * command registered on `this.commandBus`.
   */
  syncShims(): void {
    const names = this.commandBus
      .list()
      .filter((n) => !INTERPRETER_NAMES.has(n) && !n.includes('/') && !n.startsWith('host.'));

    for (const name of names) {
      if (this.syncedNames.has(name)) continue;
      const shimPath = path.join(this.binDir, name);
      const sockJson = JSON.stringify(this.guestSocketPath);
      const cmdJson = JSON.stringify(name);
      const script = [
        '#!/bin/sh',
        `exec ${shellQuote(this.nodeExecutable)} -e '`,
        'const net = require("node:net");',
        'const chunks = [];',
        'process.stdin.on("data", c => chunks.push(c));',
        'process.stdin.on("end", () => {',
        `  const sock = net.createConnection(${sockJson});`,
        '  const payload = JSON.stringify({',
        `    command: ${cmdJson},`,
        '    args: process.argv.slice(1),',
        '    cwd: process.cwd(),',
        '    env: process.env,',
        '    stdinBase64: Buffer.concat(chunks).toString("base64")',
        '  }) + "\\n";',
        '  const respChunks = [];',
        '  sock.on("connect", () => sock.write(payload));',
        '  sock.on("data", d => respChunks.push(d));',
        '  sock.on("end", () => {',
        '    try {',
        '      const r = JSON.parse(Buffer.concat(respChunks).toString("utf8").trim());',
        '      if (r.stdoutBase64) process.stdout.write(Buffer.from(r.stdoutBase64, "base64"));',
        '      if (r.stderrBase64) process.stderr.write(Buffer.from(r.stderrBase64, "base64"));',
        '      process.exit(r.exitCode ?? 0);',
        '    } catch (e) {',
        '      process.stderr.write(String(e) + "\\n");',
        '      process.exit(1);',
        '    }',
        '  });',
        '  sock.on("error", e => { process.stderr.write("nanocell-bridge: " + e.message + "\\n"); process.exit(127); });',
        '});',
        '\' "$@"',
        '',
      ].join('\n');
      fs.writeFileSync(shimPath, script, { mode: 0o755 });
      this.syncedNames.add(name);
    }
  }

  async stop(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    const srv = this.server;
    this.server = null;
    if (srv) {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
    try {
      fs.rmSync(this.baseDir, { recursive: true, force: true });
    } catch {
      // best-effort cleanup
    }
  }
}

function shellQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}
