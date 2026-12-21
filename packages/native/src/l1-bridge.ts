import { performance } from 'node:perf_hooks';
import { VfsError, type Vfs } from '@nanocell/vfs';
import {
  HostAbortedError,
  HostTimeoutError,
  registerNativePtcParser,
  registerNativePtcRegistryFactory,
  type AuditSink,
  type NativePtcRegistryLike,
  type PtcJsonSchema,
  type PtcToolBus,
  type PtcToolSpec,
  type PtcUsageSnapshot,
  type WasiHost,
} from '@nanocell/wasi-host';
import {
  loadNativeBinding,
  type JsL1VfsRequest,
  type JsL1VfsResponse,
  type JsPtcToolRequest,
  type JsPtcToolResponse,
  type JsPtcToolSpec,
  type NativeAddonBinding,
  type NativeL1AbortHandleBinding,
  type NativePtcRegistryHandle,
  type NativeVfsHandle,
} from './binding.js';
import { NativeVfsAdapter } from './native-vfs.js';

const textDecoder = new TextDecoder();

/**
 * Synchronous JS VFS bridge fallback used when L1 QuickJS / Monty runs against a
 * pure-TypeScript `Vfs` (e.g. `SqliteVfs`, `MemoryVfs`, or JS `PolicyVfs`) rather
 * than a Rust-resident `NativeVfsAdapter`.
 */
export function createJsVfsBridge(vfs: Vfs): (req: JsL1VfsRequest) => JsL1VfsResponse {
  return (req: JsL1VfsRequest): JsL1VfsResponse => {
    try {
      switch (req.op) {
        case 'readFile': {
          const bytes = vfs.readFile(req.path);
          return { data: Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes) };
        }
        case 'readTextFile':
          return { text: vfs.readTextFile(req.path) };
        case 'writeFile':
          vfs.writeFile(req.path, req.data ?? new Uint8Array(0));
          return { ok: true };
        case 'appendFile':
          vfs.appendFile(req.path, req.data ?? new Uint8Array(0));
          return { ok: true };
        case 'writeAt':
          vfs.writeAt(req.path, req.offset ?? 0, req.data ?? new Uint8Array(0));
          return { ok: true };
        case 'exists':
          return { ok: vfs.exists(req.path) };
        case 'stat':
          return { json: JSON.stringify(vfs.stat(req.path)) };
        case 'lstat':
          return { json: JSON.stringify(vfs.lstat(req.path)) };
        case 'readdir':
          return { json: JSON.stringify(vfs.readdir(req.path)) };
        case 'mkdir':
          vfs.mkdir(req.path, { recursive: req.recursive });
          return { ok: true };
        case 'rm':
          vfs.rm(req.path, { recursive: req.recursive, force: req.force });
          return { ok: true };
        case 'unlink':
          vfs.unlink(req.path);
          return { ok: true };
        case 'rmdir':
          vfs.rmdir(req.path);
          return { ok: true };
        case 'rename':
          vfs.rename(req.path, req.path2 ?? '');
          return { ok: true };
        case 'symlink':
          vfs.symlink(req.path, req.path2 ?? '');
          return { ok: true };
        case 'readlink':
          return { text: vfs.readlink(req.path) };
        default:
          return { errorCode: 'EINVAL', errorMessage: `Unsupported VFS op: ${req.op}` };
      }
    } catch (err) {
      if (err instanceof VfsError) {
        return { errorCode: err.code, errorMessage: err.message };
      }
      return {
        errorCode: 'EIO',
        errorMessage: err instanceof Error ? err.message : String(err),
      };
    }
  };
}

/**
 * Convert TypeScript `PtcToolSpec[]` into the N-API `JsPtcToolSpec[]` wire shape
 * consumed by Rust QuickJS, Monty, and stub/catalog renderers.
 */
export function toNativePtcSpecs(specs: readonly PtcToolSpec[]): JsPtcToolSpec[] {
  return specs.map((spec) => ({
    name: spec.name,
    namespace: spec.namespace,
    namespaceDescription: spec.namespaceDescription,
    description: spec.description,
    parametersSchemaJson: spec.parameters ? JSON.stringify(spec.parameters) : undefined,
    outputSchemaJson: spec.outputSchema ? JSON.stringify(spec.outputSchema) : undefined,
    returnsBinary: spec.returnsBinary,
    maxBinaryInputBytes: spec.maxBinaryInputBytes,
    preset: spec.preset,
  }));
}

function fromNativePtcSpecs(specs: readonly JsPtcToolSpec[]): PtcToolSpec[] {
  return specs.map((s) => ({
    name: s.name,
    ...(s.namespace !== undefined ? { namespace: s.namespace } : {}),
    ...(s.namespaceDescription !== undefined
      ? { namespaceDescription: s.namespaceDescription }
      : {}),
    ...(s.description !== undefined ? { description: s.description } : {}),
    parameters: s.parametersSchemaJson
      ? (JSON.parse(s.parametersSchemaJson) as PtcJsonSchema)
      : { type: 'object', properties: {} },
    ...(s.outputSchemaJson
      ? { outputSchema: JSON.parse(s.outputSchemaJson) as PtcJsonSchema }
      : {}),
    ...(s.returnsBinary ? { returnsBinary: true } : {}),
    ...(s.maxBinaryInputBytes !== undefined
      ? { maxBinaryInputBytes: s.maxBinaryInputBytes }
      : {}),
    ...(s.preset ? { preset: true } : {}),
  }));
}

// Wire the Rust `parse_ptc_tools_json` implementation into `@nanocell/wasi-host` on load.
registerNativePtcParser((rawJson, opts) => {
  const parsed = loadNativeBinding().parsePtcToolsJson(
    rawJson,
    opts.defaultNamespace,
    opts.defaultNamespaceDescription,
    opts.preset
  );
  return fromNativePtcSpecs(parsed);
});

// Wire the Rust `NativePtcRegistry` (`Arc<nanocell_core::PtcRegistry>`) into `PtcToolBus` on load.
registerNativePtcRegistryFactory((maxConcurrent, defaultMaxBinaryInputBytes): NativePtcRegistryLike => {
  const native = new (loadNativeBinding().NativePtcRegistry)(
    maxConcurrent,
    defaultMaxBinaryInputBytes
  );
  return {
    nativeHandle: native,
    upsertSpecs: (specs) => native.upsertSpecs(toNativePtcSpecs(specs)),
    replaceSpecs: (specs) => native.replaceSpecs(toNativePtcSpecs(specs)),
    removeTool: (name) => native.removeTool(name),
    removeNamespace: (ns) => native.removeNamespace(ns),
    clear: () => native.clear(),
    hasTool: (name) => native.hasTool(name),
    resolveSpec: (name) => native.resolveSpec(name),
    listDispatchNames: () => native.listDispatchNames(),
    listNamespaces: () => native.listNamespaces(),
    listSpecs: (ns) => fromNativePtcSpecs(native.listSpecs(ns)),
    recordCall: (name) => native.recordCall(name),
    getUsageSnapshot: () => JSON.parse(native.getUsageSnapshotJson()) as PtcUsageSnapshot,
    getUsageJson: () => native.getUsageSnapshotJson(),
    resetUsage: () => native.resetUsage(),
    restoreUsage: (snapshot) => native.restoreUsageJson(JSON.stringify(snapshot)),
    renderAll: (lang, dir) => native.renderAll(lang, dir),
    renderNamespace: (ns, lang, dir) => native.renderNamespace(ns, lang, dir),
    generateStubs: (lang) => native.generateStubs(lang),
    generateFiles: () => native.generateFiles(),
  };
});

/**
 * Create the N-API PTC dispatch bridge connecting Rust L1 runtimes (QuickJS / Monty)
 * back to a TypeScript `PtcToolBus`.
 */
export function createNativePtcHandler(
  ptcBus: PtcToolBus,
  signal?: AbortSignal
): (req: JsPtcToolRequest) => Promise<JsPtcToolResponse | null> {
  return async (req: JsPtcToolRequest): Promise<JsPtcToolResponse | null> => {
    let args: Record<string, unknown> = {};
    if (req.argsJson) {
      try {
        const parsed = JSON.parse(req.argsJson) as unknown;
        if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
          args = parsed as Record<string, unknown>;
        }
      } catch (err) {
        return {
          ok: false,
          error: `Invalid PTC args JSON: ${err instanceof Error ? err.message : String(err)}`,
        };
      }
    }

    const res = await ptcBus.dispatch({
      tool: req.tool,
      namespace: req.namespace,
      name: req.name,
      args,
      binaryInput: req.binaryInput,
      cwd: req.cwd,
      signal,
    });
    if (!res) return null;
    if (!res.ok) {
      return { ok: false, error: res.error };
    }
    if (res.kind === 'binary') {
      return {
        ok: true,
        kind: 'binary',
        binary: Buffer.from(res.binary),
        mediaType: res.mediaType,
      };
    }
    if (res.kind === 'text') {
      return {
        ok: true,
        kind: 'text',
        text: res.text,
      };
    }
    return {
      ok: true,
      kind: 'json',
      dataJson: JSON.stringify(res.data ?? null),
    };
  };
}

/** Resolve the underlying Rust `NativeVfsHandle` if available, else `undefined`. */
export function resolveNativeVfsHandle(
  vfs: Vfs,
  explicitNativeVfs?: NativeVfsAdapter
): NativeVfsHandle | undefined {
  if (explicitNativeVfs) {
    return explicitNativeVfs.native;
  }
  if (vfs instanceof NativeVfsAdapter) {
    return vfs.native;
  }
  return undefined;
}

export interface NativeL1RawResult {
  exitCode: number;
  valueJson?: string;
  error?: string;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  timedOut: boolean;
  aborted: boolean;
  escalationHint?: string;
}

export interface NativeL1ExecResult {
  exitCode: number;
  value: unknown;
  error?: string;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  durationMs: number;
  escalationHint?: string;
}

export interface NativeL1RunContext {
  binding: NativeAddonBinding;
  nativeHandle?: NativeVfsHandle;
  vfsBridge?: (req: JsL1VfsRequest) => JsL1VfsResponse;
  abortHandle?: NativeL1AbortHandleBinding;
  nativePtc?: NativePtcRegistryHandle;
  stdinText: string;
  ptcToolNames?: string[];
  ptcSpecs?: JsPtcToolSpec[];
  ptcUsageJson?: string;
  ptcHandler: (req: JsPtcToolRequest) => Promise<JsPtcToolResponse | null>;
}

export interface ExecuteNativeL1Params {
  component: 'quickjs' | 'monty';
  auditArg: string;
  snapshotLabel: string;
  host: WasiHost;
  nativeVfs?: NativeVfsAdapter;
  onAudit?: AuditSink;
  ptcBus?: PtcToolBus;
  stdin?: Uint8Array | string;
  timeoutMs?: number;
  signal?: AbortSignal;
  atomic?: boolean;
  rollbackOnError?: boolean;
  invoke: (ctx: NativeL1RunContext) => Promise<NativeL1RawResult>;
}

/**
 * Shared execution harness for native Rust L1 runtimes (QuickJS-NG & Monty):
 * handles abort pre-checks, atomic VFS snapshots/rollback, audit events,
 * zero-copy NativeVfs vs JS VFS bridge fallback, PTC dispatch, and timeout/abort errors.
 */
export async function executeNativeL1(
  params: ExecuteNativeL1Params
): Promise<NativeL1ExecResult> {
  const {
    component,
    auditArg,
    snapshotLabel,
    host,
    nativeVfs,
    onAudit,
    stdin,
    timeoutMs,
    signal,
    atomic,
    rollbackOnError,
    invoke,
  } = params;

  const startMs = performance.now();
  if (signal?.aborted) {
    throw new HostAbortedError(signal.reason);
  }

  const atomicSnapshot = atomic ? host.rawVfs.snapshot(snapshotLabel) : null;
  onAudit?.({ ts: Date.now(), kind: 'exec.start', component, args: [auditArg] });

  const binding = loadNativeBinding();
  const abortHandle = signal ? new binding.NativeL1AbortHandle() : undefined;
  const onAbort = () => {
    abortHandle?.abort();
  };
  signal?.addEventListener('abort', onAbort, { once: true });

  const nativeHandle = resolveNativeVfsHandle(host.vfs, nativeVfs);
  const vfsBridge = nativeHandle ? undefined : createJsVfsBridge(host.vfs);
  const stdinText =
    stdin === undefined ? '' : typeof stdin === 'string' ? stdin : textDecoder.decode(stdin);

  const activePtcBus = params.ptcBus ?? host.ptcBus;
  const nativePtc = activePtcBus.nativeRegistry?.nativeHandle as
    | NativePtcRegistryHandle
    | undefined;
  const ptcHandler = createNativePtcHandler(activePtcBus, signal);

  let shouldRollback = false;
  try {
    const raw = await invoke({
      binding,
      nativeHandle,
      vfsBridge,
      abortHandle,
      nativePtc,
      stdinText,
      ptcToolNames: nativePtc ? undefined : activePtcBus.list(),
      ptcSpecs: nativePtc ? undefined : toNativePtcSpecs(activePtcBus.listSpecs()),
      ptcUsageJson: nativePtc ? undefined : activePtcBus.getUsageJson(),
      ptcHandler,
    });

    if (raw.aborted || signal?.aborted) {
      shouldRollback = true;
      onAudit?.({ ts: Date.now(), kind: 'exec.abort', component });
      throw new HostAbortedError(signal?.reason);
    }

    if (raw.timedOut) {
      shouldRollback = true;
      const ms = timeoutMs ?? 0;
      onAudit?.({ ts: Date.now(), kind: 'exec.timeout', component, timeoutMs: ms });
      throw new HostTimeoutError(ms);
    }

    if (raw.exitCode !== 0 && rollbackOnError !== false) {
      shouldRollback = true;
    }

    const value = raw.valueJson !== undefined ? JSON.parse(raw.valueJson) : undefined;
    const durationMs = performance.now() - startMs;
    onAudit?.({
      ts: Date.now(),
      kind: 'exec.end',
      component,
      exitCode: raw.exitCode,
      durationMs,
    });

    return {
      exitCode: raw.exitCode,
      value,
      error: raw.error,
      stdout: raw.stdout,
      stderr: raw.stderr,
      stdoutTruncated: raw.stdoutTruncated,
      stderrTruncated: raw.stderrTruncated,
      durationMs,
      ...(raw.escalationHint !== undefined ? { escalationHint: raw.escalationHint } : {}),
    };
  } catch (err) {
    shouldRollback = true;
    throw err;
  } finally {
    signal?.removeEventListener('abort', onAbort);
    if (atomicSnapshot) {
      if (shouldRollback) {
        host.rawVfs.rollback(atomicSnapshot.id);
      }
      try {
        host.rawVfs.deleteSnapshot(atomicSnapshot.id);
      } catch {
        // ignore
      }
    }
  }
}
