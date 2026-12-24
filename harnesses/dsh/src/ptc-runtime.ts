import { performance } from 'node:perf_hooks';
import type { Context } from '@deepseek-ai/cordis';
import {
  PtcRuntime,
  PtcRuntimeError,
  RESERVED_BINDING_GLOBALS,
  RESERVED_BINDING_WORDS,
  RESERVED_ERROR_MEMBERS,
  type PtcBindingNamespace,
  type PtcJsonValue,
  type PtcOutput,
  type PtcProgramFormat,
  type PtcRunFailure,
  type PtcRunRequest,
  type PtcRunResult,
  type PtcRunSpec,
} from '@deepseek-ai/dsh-ptc-runtime';
import type { SandboxMode } from '@deepseek-ai/dsh-sandbox';
import {
  HostAbortedError,
  HostTimeoutError,
  PtcReply,
  PtcToolBus,
  QuickJsRuntime,
  type PtcToolDefinition,
  type PtcUsageSnapshot,
} from '@nanocell/core';
import type { HarnessCell } from '@nanocell/harness-runtime';
import type { NanocellExecTimingStatus } from './protocol.js';
import type { NanocellService } from './service.js';

function previewProgram(raw: string, maxLen = 160): string {
  const singleLine = raw.replace(/\s+/g, ' ').trim();
  return singleLine.length <= maxLen ? singleLine : `${singleLine.slice(0, maxLen - 1)}…`;
}

export const NANOCELL_PTC_EXECUTION_INSTRUCTIONS =
  'Programs run in Nanocell\'s in-process QuickJS sandbox against the session workspace and file policy. ' +
  'Call host tools as `await tools.<name>(args)` (or via `import ptc from "ptc"` with `ptc.all()` for a lightweight directory + hot working set, `ptc.search(query, limit?, namespace?)` for BM25 tool search, `ptc.list(namespace)` for full namespace declarations, and `await ptc.<namespace>.<name>(args)`; type declarations live under `~/nanocell/tools/`), ' +
  'use built-in stdlib (`node:fs`, `node:path`, `zod`, `dayjs`, `yaml`, `toml`, `csv`, `papaparse`, `uuid`, `nanoid`, `dotenv`) and HTTP (`fetch` / `import axios from "axios"`), and select output with `inspect(...values)`; ' +
  'top-level await is allowed in the function body.';

const IDENTIFIER = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const DEFAULT_TIMEOUT_MS = 120_000;
const MAX_TIMEOUT_MS = 600_000;
const QUICKJS_MAX_OUTPUT_BYTES = 1024 * 1024;

function invalidArgument(message: string): never {
  throw new PtcRuntimeError(`nanocell-ptc-runtime: ${message}`, 'PTC_RUNTIME_INVALID_ARGUMENT');
}

function validateBindings(bindings: readonly PtcBindingNamespace[]): void {
  const globals = new Set<string>();
  for (const namespace of bindings) {
    if (
      !IDENTIFIER.test(namespace.global) ||
      RESERVED_BINDING_WORDS.has(namespace.global)
    ) {
      invalidArgument(`binding global ${JSON.stringify(namespace.global)} is not a usable identifier`);
    }
    if (RESERVED_BINDING_GLOBALS.has(namespace.global)) {
      invalidArgument(`reserved binding global ${JSON.stringify(namespace.global)}`);
    }
    if (globals.has(namespace.global)) {
      invalidArgument(`duplicate binding global ${JSON.stringify(namespace.global)}`);
    }
    globals.add(namespace.global);
  }

  const errorClasses = new Set<string>();
  for (const namespace of bindings) {
    const descriptor = namespace.errorClass;
    if (descriptor === undefined) continue;
    if (!IDENTIFIER.test(descriptor.name) || RESERVED_BINDING_WORDS.has(descriptor.name)) {
      invalidArgument(
        `binding error class ${JSON.stringify(descriptor.name)} is not a usable identifier`
      );
    }
    if (RESERVED_BINDING_GLOBALS.has(descriptor.name)) {
      invalidArgument(`reserved binding global ${JSON.stringify(descriptor.name)}`);
    }
    if (globals.has(descriptor.name) || errorClasses.has(descriptor.name)) {
      invalidArgument(`duplicate injected global ${JSON.stringify(descriptor.name)}`);
    }
    if (
      descriptor.memberNameProperty.length === 0 ||
      RESERVED_ERROR_MEMBERS.has(descriptor.memberNameProperty)
    ) {
      invalidArgument(
        `binding error member property ${JSON.stringify(descriptor.memberNameProperty)} is not usable`
      );
    }
    errorClasses.add(descriptor.name);
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function constructorName(value: unknown): string {
  try {
    const constructor = (value as { constructor?: { name?: unknown } } | null)?.constructor;
    return typeof constructor?.name === 'string' ? constructor.name : '';
  } catch {
    return '';
  }
}

function isPtcImageLike(value: unknown): value is {
  path: string;
  attachment: Record<string, unknown>;
} {
  return (
    isRecord(value) &&
    constructorName(value) === 'PtcImage' &&
    typeof value.path === 'string' &&
    isRecord(value.attachment)
  );
}

function isPtcInspectableLike(value: unknown): value is {
  value: PtcJsonValue;
  text: string;
} {
  if (!isRecord(value) || typeof value.text !== 'string' || !('value' in value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return (
    constructorName(value) === 'PtcInspectableValue' ||
    (prototype !== null && prototype !== Object.prototype)
  );
}

function bindingError(error: unknown): string {
  if (error instanceof Error) return error.message;
  try {
    return String(error);
  } catch {
    return '[unrenderable error]';
  }
}

function encodeBindingResult(value: unknown): Record<string, unknown> {
  if (isPtcImageLike(value)) {
    return { type: 'image', path: value.path, attachment: value.attachment };
  }
  if (isPtcInspectableLike(value)) {
    return { type: 'inspectable', value: value.value, text: value.text };
  }
  return { type: 'json', value: value as PtcJsonValue };
}

function normalizePtcOutput(value: unknown): PtcOutput[] {
  if (!Array.isArray(value)) return [];
  const output: PtcOutput[] = [];
  for (const item of value) {
    if (!isRecord(item)) continue;
    if (item.type === 'text' && typeof item.text === 'string') {
      output.push({ type: 'text', text: item.text });
    } else if (item.type === 'image' && isRecord(item.attachment)) {
      output.push(item as unknown as PtcOutput);
    }
  }
  return output;
}

function embedJson(value: unknown): string {
  return JSON.stringify(value)
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function splitLeadingImports(program: string): { imports: string; body: string } {
  const lines = program.split('\n');
  const importLines: string[] = [];
  const bodyLines: string[] = [];
  let inImport = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (inImport) {
      importLines.push(line);
      bodyLines.push('');
      if (/\bfrom\s+['"][^'"]+['"]\s*;?\s*$/.test(trimmed) || trimmed.endsWith(';')) {
        inImport = false;
      }
      continue;
    }
    if (/^import(?:\s+|\{)/.test(trimmed) && !/^import\s*\(/.test(trimmed)) {
      importLines.push(line);
      bodyLines.push('');
      const complete =
        /^import\s+['"][^'"]+['"]\s*;?\s*$/.test(trimmed) ||
        /\bfrom\s+['"][^'"]+['"]\s*;?\s*$/.test(trimmed);
      if (!complete) {
        inImport = true;
      }
      continue;
    }
    bodyLines.push(line);
  }
  return {
    imports: importLines.length > 0 ? `${importLines.join('\n')}\n` : '',
    body: bodyLines.join('\n'),
  };
}

/**
 * Build a TypeScript function-body that installs the binding namespaces and
 * `inspect`, runs the caller's program in the same async scope, and returns a
 * JSON envelope containing outputs, optional error text, and optional completion.
 */
function buildProgramSource(spec: PtcRunSpec): string {
  const { imports: hoistedImports, body: programBody } = splitLeadingImports(spec.program);
  const meta = {
    discardCompletion: spec.discardCompletion === true,
    namespaces: spec.bindings.map((namespace) => ({
      global: namespace.global,
      functions: Object.keys(namespace.functions),
      errorClass: namespace.errorClass ?? null,
    })),
  };
  const prelude = `${hoistedImports}
const __ptcMeta = ${embedJson(meta)};
const __ptcBridge = globalThis.ptc;
const __ptcOut = [];
const __ptcInspectCache = new WeakMap();
const __ptcImageCache = new WeakMap();

function __ptcErrorText(error) {
  try {
    if (error && typeof error === "object" && typeof error.stack === "string" && error.stack.length > 0) return error.stack;
    return String(error);
  } catch (_) {
    return "[unrenderable thrown value]";
  }
}

function __ptcFormat(value, seen) {
  if (typeof value === "string") return value;
  if (typeof value === "undefined") return "undefined";
  if (value === null) return "null";
  if (typeof value === "number" || typeof value === "boolean" || typeof value === "symbol" || typeof value === "bigint") return String(value);
  if (typeof value === "function") return "[Function: " + (value.name || "anonymous") + "]";
  if (__ptcInspectCache.has(value)) return __ptcInspectCache.get(value);
  if (value instanceof Error) return value.stack || (value.name + ": " + value.message);
  if (__ptcImageCache.has(value)) return "[Image]";
  const path = seen || [];
  if (path.indexOf(value) >= 0) return "[Circular]";
  path.push(value);
  try {
    const text = JSON.stringify(value);
    return text === undefined ? String(value) : text;
  } catch (_) {
    return String(value);
  } finally {
    path.pop();
  }
}

globalThis.inspect = function inspect(...values) {
  let group = [];
  for (const value of values) {
    if (value !== null && typeof value === "object" && __ptcImageCache.has(value)) {
      if (group.length > 0) {
        __ptcOut.push({ type: "text", text: group.join(" ") + "\\n" });
        group = [];
      }
      __ptcOut.push({ type: "image", attachment: __ptcImageCache.get(value) });
    } else {
      group.push(__ptcFormat(value, []));
    }
  }
  if (group.length > 0) __ptcOut.push({ type: "text", text: group.join(" ") + "\\n" });
};

class __PtcImage {
  constructor(path, attachment) {
    this.path = path;
    this.attachment = attachment;
    __ptcImageCache.set(this, attachment);
  }
}
globalThis.Image = __PtcImage;

function __ptcInstallBindings() {
  for (const namespace of __ptcMeta.namespaces) {
    let ErrorClass = Error;
    if (namespace.errorClass) {
      const descriptor = namespace.errorClass;
      ErrorClass = class extends Error {
        constructor(message) {
          super(message);
          this.name = descriptor.name;
        }
      };
      globalThis[descriptor.name] = ErrorClass;
    }
    const target = Object.create(null);
    const ptcNsObj =
      __ptcBridge &&
      typeof __ptcBridge[namespace.global] === "object" &&
      __ptcBridge[namespace.global] !== null
        ? __ptcBridge[namespace.global]
        : null;
    for (const name of namespace.functions) {
      const toolId = namespace.global + "." + name;
      const call = async (args) => {
        let normalizedArgs;
        const hasArgs = args !== undefined;
        if (hasArgs) {
          try {
            normalizedArgs = JSON.parse(JSON.stringify(args));
          } catch (error) {
            throw new Error("tool arguments must be lossless JSON: " + __ptcErrorText(error));
          }
        }
        const reply = await __ptcBridge.call(toolId, {
          __dshEnvelope: true,
          hasArgs,
          args: normalizedArgs,
        });
        if (!reply || !reply.ok) {
          throw new Error(reply && reply.error ? reply.error : "PTC binding bridge failed");
        }
        const envelope = reply.data;
        if (!envelope || typeof envelope !== "object") {
          throw new Error("PTC binding bridge returned invalid payload");
        }
        if (!envelope.ok) {
          const failure = new ErrorClass(String(envelope.message || "tool call failed"));
          if (namespace.errorClass) failure[namespace.errorClass.memberNameProperty] = name;
          throw failure;
        }
        const result = envelope.result;
        if (result.type === "inspectable") {
          if (result.value !== null && typeof result.value === "object") {
            __ptcInspectCache.set(result.value, result.text);
          }
          return result.value;
        }
        if (result.type === "image") {
          return new __PtcImage(result.path, result.attachment);
        }
        return result.value;
      };
      if (
        ptcNsObj &&
        name !== "toString" &&
        name !== "valueOf" &&
        name !== "__proto__" &&
        name !== "prototype" &&
        name !== "constructor"
      ) {
        const existing = ptcNsObj[name];
        if (existing && typeof existing.toString === "function") {
          Object.defineProperty(call, "toString", {
            value: existing.toString,
            configurable: true,
          });
        }
        ptcNsObj[name] = call;
      }
      Object.defineProperty(target, name, { enumerable: true, value: call });
    }
    globalThis[namespace.global] = target;
  }
}
__ptcInstallBindings();

let __ptcCompletion;
let __ptcFailure;
try {
  __ptcCompletion = await (async () => {
${programBody}
  })();
} catch (error) {
  __ptcFailure = __ptcErrorText(error);
}
const __ptcResult = { output: __ptcOut };
if (__ptcFailure !== undefined) {
  __ptcResult.error = __ptcFailure;
} else if (!__ptcMeta.discardCompletion) {
  __ptcResult.hasValue = true;
  __ptcResult.value = __ptcCompletion;
}
return __ptcResult;
`;
  return prelude;
}

/**
 * Nanocell-backed PTC provider.
 *
 * Programs execute in the in-process Core Sandbox QuickJS runtime against a PolicyVfs
 * view of the session's shared HarnessCell. Host bindings are bridged through
 * a temporary HostCommandBus entry on that runtime, so their results cross as
 * lossless JSON (with inspectable/image envelopes) without granting host Node
 * access to the program.
 */
export class NanocellPtcRuntime extends PtcRuntime {
  readonly language = 'typescript';
  readonly isolation = 'quickjs';

  private readonly active = new Set<AbortController>();
  private readonly inFlight = new Set<Promise<unknown>>();
  private readonly usageByCell = new WeakMap<HarnessCell, PtcUsageSnapshot>();
  private readonly syncedToolSigByCell = new WeakMap<HarnessCell, string>();
  private disposed = false;

  constructor(ctx: Context) {
    super(ctx);
    ctx.effect(
      () => async () => {
        this.disposed = true;
        for (const controller of this.active) controller.abort();
        this.active.clear();
        if (this.inFlight.size > 0) {
          await Promise.allSettled(Array.from(this.inFlight));
        }
      },
      'nanocell-ptc-runtime:lifecycle'
    );
  }

  override get programFormat(): PtcProgramFormat {
    return 'function-body';
  }

  override get executionInstructions(): string {
    return NANOCELL_PTC_EXECUTION_INSTRUCTIONS;
  }

  override get sandboxMode(): SandboxMode | undefined {
    const svc = this.ctx.get('nanocell') as NanocellService | undefined;
    return svc?.sandboxPolicyService?.defaultMode ?? svc?.defaultMode;
  }

  override get timeout(): { defaultMs: number; maxMs: number } {
    return { defaultMs: DEFAULT_TIMEOUT_MS, maxMs: MAX_TIMEOUT_MS };
  }

  private service(): NanocellService {
    const svc = this.ctx.get('nanocell') as NanocellService | undefined;
    if (svc === undefined) {
      throw new PtcRuntimeError(
        'nanocell-ptc-runtime: ctx.nanocell is unavailable',
        'PTC_RUNTIME_UNAVAILABLE'
      );
    }
    return svc;
  }

  resolve(request: PtcRunRequest): PtcRunSpec {
    if (this.disposed) {
      throw new PtcRuntimeError(
        'nanocell-ptc-runtime: resolve after disposal',
        'PTC_RUNTIME_UNAVAILABLE'
      );
    }
    validateBindings(request.bindings);
    const svc = this.service();
    const policy = request.sandboxPolicy ?? svc.resolveExecutionPolicy();
    const { cell } = svc.acquireCell(policy);
    const hostCwd = request.cwd ?? policy.workspaceRoot;
    const cwd = cell.paths.toGuestPath(hostCwd);

    let timeoutMs: number | null;
    if (request.timeoutMs === undefined) {
      timeoutMs = DEFAULT_TIMEOUT_MS;
    } else if (request.timeoutMs === null) {
      timeoutMs = null;
    } else {
      if (!Number.isFinite(request.timeoutMs) || request.timeoutMs <= 0) {
        invalidArgument(`invalid timeoutMs: ${String(request.timeoutMs)}`);
      }
      timeoutMs = Math.min(request.timeoutMs, MAX_TIMEOUT_MS);
    }

    return {
      ...request,
      cwd,
      timeoutMs,
      sandboxPolicy: policy,
    };
  }

  async run(spec: PtcRunSpec): Promise<PtcRunResult> {
    if (this.disposed) {
      throw new PtcRuntimeError(
        'nanocell-ptc-runtime: run after disposal',
        'PTC_RUNTIME_UNAVAILABLE'
      );
    }
    const execPromise = this.runInternal(spec);
    this.inFlight.add(execPromise);
    try {
      return await execPromise;
    } finally {
      this.inFlight.delete(execPromise);
    }
  }

  private async runInternal(spec: PtcRunSpec): Promise<PtcRunResult> {
    const svc = this.service();
    const policy = spec.sandboxPolicy ?? svc.resolveExecutionPolicy();
    const { cell } = svc.acquireCell(policy);

    let denied = false;
    const view = svc.viewForPolicy(cell, policy, (event) => {
      if ((event as { kind?: string }).kind === 'fs.denied') denied = true;
    });

    const controller = new AbortController();
    this.active.add(controller);
    const signal = spec.signal
      ? AbortSignal.any([spec.signal, controller.signal])
      : controller.signal;

    const qjs = new QuickJsRuntime(view.vfs);
    const ptcBus = new PtcToolBus();
    const prevUsage = this.usageByCell.get(cell);
    if (prevUsage) {
      ptcBus.restoreUsage(prevUsage);
    }

    const toolDefsForVirtualFiles: PtcToolDefinition[] = [];
    const sigParts: string[] = [];

    for (const namespace of spec.bindings) {
      const fnNames = Object.keys(namespace.functions);
      sigParts.push(`${namespace.global}:${fnNames.join(',')}`);
      for (const name of fnNames) {
        const fn = namespace.functions[name]!;
        ptcBus.register(
          {
            name,
            namespace: namespace.global,
          },
          async (request: {
            args: {
              __dshEnvelope?: unknown;
              hasArgs?: unknown;
              args?: unknown;
            } & Record<string, unknown>;
          }) => {
            if (request.args && request.args.__dshEnvelope === true) {
              const args = request.args.hasArgs === true ? request.args.args : undefined;
              try {
                const value = await fn(args, signal);
                return PtcReply.json({ ok: true, result: encodeBindingResult(value) });
              } catch (error) {
                return PtcReply.json({ ok: false, message: bindingError(error) });
              }
            }
            try {
              const value = await fn(request.args, signal);
              if (isPtcInspectableLike(value)) {
                return PtcReply.json(value.value);
              }
              return PtcReply.json(value);
            } catch (error) {
              return PtcReply.error(bindingError(error));
            }
          }
        );
        toolDefsForVirtualFiles.push({
          name,
          namespace: namespace.global,
          execute: async () => PtcReply.error('virtual catalog placeholder'),
        });
      }
    }

    const toolSig = sigParts.join(';');
    if (this.syncedToolSigByCell.get(cell) !== toolSig) {
      cell.cell.ptc.replace(toolDefsForVirtualFiles);
      this.syncedToolSigByCell.set(cell, toolSig);
    }

    const sandbox: NonNullable<PtcRunResult['sandbox']> = { mode: policy.mode, denied };
    const startedAt = performance.now();
    const sessionId = svc.sessionKeyOf(policy);
    const commandPreview = previewProgram(spec.program);
    let timingStatus: NanocellExecTimingStatus = 'completed';
    let timingExitCode: number | null = 0;
    let timingSyncMs: number | undefined;
    let timingStdoutBytes = 0;
    let timingStderrBytes = 0;

    try {
      const source = buildProgramSource(spec);
      let result;
      try {
        result = await qjs.exec(source, {
          language: 'ts',
          cwd: spec.cwd,
          env: {
            ...(svc.config.env ?? {}),
            HOME: cell.agentHome,
            ...(svc.config.timezone ? { TZ: svc.config.timezone } : {}),
          },
          timeoutMs: spec.timeoutMs === null ? undefined : spec.timeoutMs,
          signal,
          allowNetwork: svc.config.allowNetwork,
          ...(svc.config.networkPolicy ? { networkPolicy: svc.config.networkPolicy } : {}),
          maxOutputBytes: QUICKJS_MAX_OUTPUT_BYTES,
          filename: 'nanocell-ptc-program.ts',
          ptcBus,
        });
      } catch (error) {
        this.usageByCell.set(cell, ptcBus.getUsageSnapshot());
        if (error instanceof HostTimeoutError) {
          timingStatus = 'timeout';
          timingExitCode = null;
          return {
            output: [],
            sandbox,
            error: { kind: 'timeout', message: error.message },
          };
        }
        if (error instanceof HostAbortedError) {
          timingStatus = 'aborted';
          timingExitCode = null;
          return {
            output: [],
            sandbox,
            error: { kind: 'abort', message: error.message || 'execution canceled' },
          };
        }
        timingStatus = 'error';
        timingExitCode = null;
        throw error;
      }

      this.usageByCell.set(cell, ptcBus.getUsageSnapshot());
      if (!cell.isDisposed) {
        const tSync = performance.now();
        cell.syncWritableMountsIfAuto();
        timingSyncMs = performance.now() - tSync;
      }

      timingExitCode = result.exitCode;
      timingStdoutBytes = Buffer.byteLength(result.stdout, 'utf8');
      timingStderrBytes = Buffer.byteLength(result.stderr, 'utf8');

      const output = normalizePtcOutput(
        isRecord(result.value) ? result.value.output : undefined
      );
      if (result.stdout.length > 0) output.push({ type: 'text', text: result.stdout });
      if (result.stderr.length > 0) output.push({ type: 'text', text: result.stderr });
      const outputTruncated = result.stdoutTruncated || result.stderrTruncated;

      const finish = (
        value: PtcJsonValue | undefined,
        error: PtcRunFailure | undefined
      ): PtcRunResult => ({
        output,
        ...(outputTruncated ? { outputTruncated: true } : {}),
        ...(value !== undefined ? { value } : {}),
        ...(error !== undefined ? { error } : {}),
        sandbox: { mode: policy.mode, denied },
      });

      if (result.exitCode !== 0) {
        timingStatus = 'error';
        return finish(
          undefined,
          {
            kind: 'exception',
            message:
              result.error ??
              (result.stderr.length > 0 ? result.stderr : 'Nanocell PTC program failed to compile'),
          }
        );
      }

      const envelope = isRecord(result.value) ? result.value : undefined;
      if (envelope === undefined) {
        timingStatus = 'error';
        return finish(undefined, {
          kind: 'exception',
          message: 'Nanocell PTC runtime returned an invalid program result',
        });
      }
      if (typeof envelope.error === 'string') {
        timingStatus = 'error';
        return finish(undefined, { kind: 'exception', message: envelope.error });
      }

      const value =
        envelope.hasValue === true && envelope.value !== undefined
          ? (envelope.value as PtcJsonValue)
          : undefined;
      return finish(value, undefined);
    } finally {
      this.active.delete(controller);
      controller.abort();
      svc.recordExecTiming({
        ts: Date.now(),
        kind: 'ptc',
        sessionId,
        mode: policy.mode,
        cwd: spec.cwd ?? cell.workspaceGuestPath,
        commandPreview,
        runtime: 'quickjs',
        totalMs: performance.now() - startedAt,
        ...(timingSyncMs !== undefined ? { syncMs: timingSyncMs } : {}),
        exitCode: timingExitCode,
        status: timingStatus,
        stdoutBytes: timingStdoutBytes,
        stderrBytes: timingStderrBytes,
        sandboxDenied: denied,
      });
    }
  }
}
