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
const MAX_BRIDGE_PAYLOAD_BYTES = 16 * 1024 * 1024;

function isAllowedBridgeCommand(name: string): boolean {
  return (
    name.length > 0 &&
    name !== '.' &&
    name !== '..' &&
    !INTERPRETER_NAMES.has(name) &&
    !name.includes('/') &&
    !name.includes('\\') &&
    !name.startsWith('host.')
  );
}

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
  readonly socketDir: string;
  readonly socketPath: string;
  private readonly commandBus: HostCommandBus;
  private readonly guestSocketPath: string;
  private readonly nodeExecutable: string;
  private readonly socketMode: number;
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
      /** File mode applied to the Unix domain socket (defaults to `0o600`; Docker may pass `0o666`). */
      socketMode?: number;
    }
  ) {
    this.commandBus = commandBus;
    const rawDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nc-bus-'));
    this.baseDir = fs.realpathSync(rawDir);
    this.binDir = path.join(this.baseDir, 'bin');
    this.socketDir = path.join(this.baseDir, 'sock');
    fs.mkdirSync(this.binDir, { recursive: true, mode: 0o755 });
    fs.mkdirSync(this.socketDir, { recursive: true, mode: 0o700 });
    this.socketPath = path.join(this.socketDir, 'bus.sock');
    this.guestSocketPath = opts?.guestSocketPath ?? this.socketPath;
    this.nodeExecutable = opts?.nodeExecutable ?? process.execPath;
    this.socketMode = opts?.socketMode ?? 0o600;
  }

  async start(): Promise<void> {
    if (this.server) return;
    const server = net.createServer((socket) => {
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let handled = false;

      const processPayload = async (rawLine: string) => {
        if (handled) return;
        handled = true;
        try {
          const req = JSON.parse(rawLine) as BridgeRpcRequest;
          if (
            typeof req?.command !== 'string' ||
            !isAllowedBridgeCommand(req.command) ||
            !this.syncedNames.has(req.command)
          ) {
            const resp: BridgeRpcResponse = {
              exitCode: 127,
              stdoutBase64: '',
              stderrBase64: Buffer.from(
                `${String(req?.command ?? '')}: command not permitted over bridge\n`,
                'utf8'
              ).toString('base64'),
            };
            socket.end(`${JSON.stringify(resp)}\n`);
            return;
          }
          const stdin = req.stdinBase64 ? Buffer.from(req.stdinBase64, 'base64') : new Uint8Array(0);
          const res = await this.commandBus.dispatch({
            command: req.command,
            args: Array.isArray(req.args) ? req.args.map(String) : [],
            cwd: typeof req.cwd === 'string' ? req.cwd : '/',
            env: req.env && typeof req.env === 'object' ? req.env : {},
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
        if (handled) return;
        totalBytes += chunk.byteLength;
        if (totalBytes > MAX_BRIDGE_PAYLOAD_BYTES) {
          handled = true;
          const resp: BridgeRpcResponse = {
            exitCode: 1,
            stdoutBase64: '',
            stderrBase64: Buffer.from(
              `nanocell bridge error: request exceeds ${MAX_BRIDGE_PAYLOAD_BYTES} bytes limit\n`,
              'utf8'
            ).toString('base64'),
          };
          socket.end(`${JSON.stringify(resp)}\n`, () => socket.destroy());
          return;
        }
        const nlInChunk = chunk.indexOf(0x0a);
        if (nlInChunk !== -1) {
          chunks.push(chunk.subarray(0, nlInChunk));
          void processPayload(Buffer.concat(chunks).toString('utf8'));
        } else {
          chunks.push(chunk);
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
          fs.chmodSync(this.socketPath, this.socketMode);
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
    const names = this.commandBus.list().filter(isAllowedBridgeCommand);

    for (const name of names) {
      if (this.syncedNames.has(name)) continue;
      const shimPath = path.join(this.binDir, name);
      const sockJson = JSON.stringify(this.guestSocketPath);
      const cmdJson = JSON.stringify(name);
      const jsBody = [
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
      ].join('\n');
      const script = [
        '#!/bin/sh',
        `exec ${shellQuote(this.nodeExecutable)} -e ${shellQuote(jsBody)} "$@"`,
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
