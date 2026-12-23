import type { AuditSink } from '../audit.js';
import {
  createNativePtcRegistry,
  type NativePtcRegistryLike,
  type ResolvedPtcSpecInfo,
} from './native-bridge.js';
import {
  isPlainObject,
  parsePtcToolsInput,
  resolveEffectivePtcNamespace,
  sanitizePtcNamespaceAlias,
} from './parser.js';
import {
  DEFAULT_MAX_CONCURRENT_PTC,
  DEFAULT_MAX_PTC_BINARY_INPUT_BYTES,
  DEFAULT_PTC_NAMESPACE,
  PRESET_PTC_NAMESPACE,
  PTC_RECENCY_DECAY,
  PtcReply,
  isPtcToolResponse,
  type PtcJsonParseOptions,
  type PtcMcpServerDefinition,
  type PtcRenderSearchOptions,
  type PtcSchemaExportOptions,
  type PtcSearchMatch,
  type PtcSearchOptions,
  type PtcToolBusOptions,
  type PtcToolDefinition,
  type PtcToolHandler,
  type PtcToolRequest,
  type PtcToolResponse,
  type PtcToolSchemaEntry,
  type PtcToolSpec,
  type PtcToolUsageEntry,
  type PtcUsageSnapshot,
} from './types.js';

function normalizeToolOutput(raw: unknown): PtcToolResponse {
  if (isPtcToolResponse(raw)) return raw;
  if (raw instanceof Uint8Array) return PtcReply.binary(raw);
  return PtcReply.json(raw === undefined ? null : raw);
}

function normalizeSpec(spec: PtcToolSpec): {
  cleanSpec: PtcToolSpec;
  info: ResolvedPtcSpecInfo;
} {
  const cleanName = spec.name?.trim();
  if (!cleanName) {
    throw new TypeError('PTC tool name must be non-empty');
  }
  const explicitNs = spec.namespace?.trim() || undefined;
  const preset = Boolean(spec.preset);
  const effectiveNamespace =
    explicitNs ?? (preset ? PRESET_PTC_NAMESPACE : DEFAULT_PTC_NAMESPACE);
  const catalogKey = `${effectiveNamespace}.${cleanName}`;
  const dispatchName = explicitNs ? `${explicitNs}.${cleanName}` : cleanName;

  const cleanSpec: PtcToolSpec = {
    name: cleanName,
    ...(explicitNs !== undefined ? { namespace: explicitNs } : {}),
    ...(spec.namespaceDescription !== undefined
      ? { namespaceDescription: spec.namespaceDescription }
      : {}),
    ...(spec.description !== undefined ? { description: spec.description } : {}),
    parameters: spec.parameters ?? { type: 'object', properties: {} },
    ...(spec.outputSchema !== undefined ? { outputSchema: spec.outputSchema } : {}),
    ...(spec.returnsBinary !== undefined ? { returnsBinary: spec.returnsBinary } : {}),
    ...(spec.maxBinaryInputBytes !== undefined
      ? { maxBinaryInputBytes: spec.maxBinaryInputBytes }
      : {}),
    ...(preset ? { preset: true } : {}),
  };

  return {
    cleanSpec,
    info: {
      catalogKey,
      dispatchName,
      effectiveNamespace,
      name: cleanName,
      preset,
      maxBinaryInputBytes: spec.maxBinaryInputBytes,
    },
  };
}

/**
 * Structured, binary-safe 2-tier Programmatic Tool Calling (PTC) bus dedicated to in-process code runtimes
 * (QuickJS TS/JS and Monty Python 3).
 *
 * Delegates spec storage, namespace resolution, usage tracking, and stub/catalog rendering to
 * Rust's `NativePtcRegistry` (`Arc<nanocell_core::PtcRegistry>`) when `@nanocell/native` is loaded,
 * keeping only JS handler callbacks, async concurrency gating, and audit hooks in TypeScript.
 */
export class PtcToolBus {
  /** Underlying Rust-backed `NativePtcRegistry` (shared directly with QuickJS/Monty/VFS, 0 serialization). */
  readonly nativeRegistry: NativePtcRegistryLike | null;

  private readonly handlers = new Map<string, PtcToolHandler<Record<string, unknown>, unknown>>();
  /** Minimal standalone fallback used only when `@nanocell/native` is not loaded (e.g. isolated unit tests). */
  private readonly fallbackSpecs = new Map<string, { spec: PtcToolSpec; info: ResolvedPtcSpecInfo }>();
  private fallbackUsageSeq = 0;
  private readonly fallbackUsage = new Map<string, PtcToolUsageEntry>();

  private fallbackHandler: PtcToolHandler | null = null;
  private readonly listeners = new Set<() => void>();
  private readonly onAudit?: AuditSink;
  private readonly maxConcurrent: number;
  private readonly defaultMaxBinaryInputBytes: number;
  private inFlight = 0;
  private readonly waitQueue: Array<() => void> = [];

  constructor(opts?: PtcToolBusOptions) {
    this.onAudit = opts?.onAudit;
    this.maxConcurrent = Math.max(1, opts?.maxConcurrent ?? DEFAULT_MAX_CONCURRENT_PTC);
    this.defaultMaxBinaryInputBytes =
      opts?.defaultMaxBinaryInputBytes ?? DEFAULT_MAX_PTC_BINARY_INPUT_BYTES;
    this.nativeRegistry = createNativePtcRegistry(
      this.maxConcurrent,
      this.defaultMaxBinaryInputBytes
    );
  }

  /** Subscribe to tool registration / replacement / removal events (used to refresh `~/nanocell/tools`). */
  onChange(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private emitChange(): void {
    for (const listener of this.listeners) {
      listener();
    }
  }

  private insertTools(
    items: ReadonlyArray<{
      spec: PtcToolSpec;
      handler: PtcToolHandler<Record<string, unknown>, unknown>;
    }>
  ): void {
    const cleanSpecs: PtcToolSpec[] = [];
    for (const item of items) {
      const { cleanSpec, info } = normalizeSpec(item.spec);
      cleanSpecs.push(cleanSpec);
      this.handlers.set(info.catalogKey, item.handler);
      if (!this.nativeRegistry) {
        this.fallbackSpecs.set(info.catalogKey, { spec: cleanSpec, info });
      }
    }
    if (this.nativeRegistry && cleanSpecs.length > 0) {
      this.nativeRegistry.upsertSpecs(cleanSpecs);
    }
  }

  private resolveInfo(requested: string): ResolvedPtcSpecInfo | null {
    if (this.nativeRegistry) {
      return this.nativeRegistry.resolveSpec(requested);
    }
    const direct = this.fallbackSpecs.get(requested);
    if (direct) return direct.info;
    for (const entry of this.fallbackSpecs.values()) {
      if (entry.info.dispatchName === requested) return entry.info;
    }
    if (!requested.includes('.')) {
      return (
        this.fallbackSpecs.get(`${PRESET_PTC_NAMESPACE}.${requested}`)?.info ??
        this.fallbackSpecs.get(`${DEFAULT_PTC_NAMESPACE}.${requested}`)?.info ??
        null
      );
    }
    const dotIdx = requested.indexOf('.');
    const nsAlias = requested.slice(0, dotIdx);
    const toolName = requested.slice(dotIdx + 1);
    for (const entry of this.fallbackSpecs.values()) {
      if (
        entry.info.name === toolName &&
        sanitizePtcNamespaceAlias(entry.info.effectiveNamespace) === nsAlias
      ) {
        return entry.info;
      }
    }
    return null;
  }

  register<TArgs = Record<string, unknown>, TResult = unknown>(
    def: PtcToolDefinition<TArgs, TResult>
  ): this;
  register<TArgs = Record<string, unknown>, TResult = unknown>(
    specOrName: PtcToolSpec | string,
    handler: PtcToolHandler<TArgs, TResult>
  ): this;
  register<TArgs = Record<string, unknown>, TResult = unknown>(
    defOrSpecOrName: PtcToolDefinition<TArgs, TResult> | PtcToolSpec | string,
    maybeHandler?: PtcToolHandler<TArgs, TResult>
  ): this {
    let spec: PtcToolSpec;
    let handler: PtcToolHandler<Record<string, unknown>, unknown>;

    if (typeof defOrSpecOrName === 'string') {
      if (!maybeHandler) {
        throw new TypeError(`PtcToolBus.register("${defOrSpecOrName}") requires a handler function`);
      }
      spec = { name: defOrSpecOrName };
      handler = maybeHandler as PtcToolHandler<Record<string, unknown>, unknown>;
    } else if ('execute' in defOrSpecOrName && typeof defOrSpecOrName.execute === 'function') {
      const { execute, ...restSpec } = defOrSpecOrName;
      spec = restSpec;
      handler = (req) => execute(req.args as TArgs, req as PtcToolRequest<TArgs>);
    } else {
      if (!maybeHandler) {
        throw new TypeError(
          `PtcToolBus.register("${defOrSpecOrName.name}") requires a handler function`
        );
      }
      spec = defOrSpecOrName;
      handler = maybeHandler as PtcToolHandler<Record<string, unknown>, unknown>;
    }

    this.insertTools([{ spec, handler }]);
    this.emitChange();
    return this;
  }

  registerPreset<TArgs = Record<string, unknown>, TResult = unknown>(
    defs: PtcToolDefinition<TArgs, TResult> | ReadonlyArray<PtcToolDefinition<any, any>>
  ): this {
    const list = Array.isArray(defs) ? defs : [defs];
    if (list.length === 0) return this;
    this.insertTools(
      list.map((def) => {
        const { execute, ...restSpec } = def;
        return {
          spec: { ...restSpec, preset: restSpec.preset ?? true },
          handler: (req) => execute(req.args, req),
        };
      })
    );
    this.emitChange();
    return this;
  }

  registerJson(
    jsonOrValue: string | unknown,
    handler: PtcToolHandler<Record<string, unknown>, unknown>,
    opts?: PtcJsonParseOptions
  ): this {
    const specs = parsePtcToolsInput(jsonOrValue, opts);
    if (specs.length === 0) return this;
    this.insertTools(specs.map((spec) => ({ spec, handler })));
    this.emitChange();
    return this;
  }

  registerMcp(
    serverOrJson: PtcMcpServerDefinition | string,
    handler?: PtcToolHandler<Record<string, unknown>, unknown>
  ): this {
    if (typeof serverOrJson === 'string') {
      if (!handler) {
        throw new TypeError('PtcToolBus.registerMcp(jsonString, handler) requires a handler');
      }
      return this.registerJson(serverOrJson, handler);
    }

    const ns =
      serverOrJson.namespace?.trim() ||
      serverOrJson.serverName?.trim() ||
      serverOrJson.server?.trim() ||
      serverOrJson.name?.trim();
    if (!ns) {
      throw new TypeError(
        'PtcToolBus.registerMcp requires a non-empty `serverName` or `namespace`'
      );
    }
    const defaultHandler = handler ?? serverOrJson.execute;
    const toInsert: Array<{
      spec: PtcToolSpec;
      handler: PtcToolHandler<Record<string, unknown>, unknown>;
    }> = [];

    for (const rawTool of serverOrJson.tools) {
      const perToolExec =
        isPlainObject(rawTool) && typeof rawTool.execute === 'function'
          ? (rawTool.execute as (
              args: Record<string, unknown>,
              req: PtcToolRequest<Record<string, unknown>>
            ) => unknown)
          : undefined;
      const effectiveHandler: PtcToolHandler | undefined = perToolExec
        ? (req) => perToolExec(req.args, req)
        : defaultHandler;
      if (!effectiveHandler) {
        throw new TypeError(
          `MCP server "${ns}" tool requires either a server handler or per-tool execute()`
        );
      }
      const parsedSpecs = parsePtcToolsInput(rawTool, {
        defaultNamespace: ns,
        defaultNamespaceDescription: serverOrJson.description,
      });
      for (const spec of parsedSpecs) {
        toInsert.push({ spec, handler: effectiveHandler });
      }
    }

    if (toInsert.length > 0) {
      this.insertTools(toInsert);
      this.emitChange();
    }
    return this;
  }

  unregister(nameOrQualified: string): boolean {
    if (this.nativeRegistry) {
      const removedKey = this.nativeRegistry.removeTool(nameOrQualified);
      if (!removedKey) return false;
      this.handlers.delete(removedKey);
      this.emitChange();
      return true;
    }
    const info = this.resolveInfo(nameOrQualified);
    if (!info) return false;
    const existed = this.fallbackSpecs.delete(info.catalogKey);
    this.handlers.delete(info.catalogKey);
    if (existed) this.emitChange();
    return existed;
  }

  unregisterNamespace(namespace: string): number {
    if (this.nativeRegistry) {
      const removedKeys = this.nativeRegistry.removeNamespace(namespace);
      for (const key of removedKeys) {
        this.handlers.delete(key);
      }
      if (removedKeys.length > 0) this.emitChange();
      return removedKeys.length;
    }
    const target = namespace.trim();
    if (!target) return 0;
    let removed = 0;
    for (const [key, entry] of Array.from(this.fallbackSpecs.entries())) {
      if (
        entry.info.effectiveNamespace === target ||
        sanitizePtcNamespaceAlias(entry.info.effectiveNamespace) === target
      ) {
        this.fallbackSpecs.delete(key);
        this.handlers.delete(key);
        removed += 1;
      }
    }
    if (removed > 0) this.emitChange();
    return removed;
  }

  clear(): this {
    const hadAny = this.nativeRegistry
      ? this.nativeRegistry.clear()
      : this.fallbackSpecs.size > 0;
    this.fallbackSpecs.clear();
    this.handlers.clear();
    if (hadAny) this.emitChange();
    return this;
  }

  replaceAll(definitions: ReadonlyArray<PtcToolDefinition<any, any>>): this {
    this.handlers.clear();
    this.fallbackSpecs.clear();
    const cleanSpecs: PtcToolSpec[] = [];
    for (const def of definitions) {
      const { execute, ...restSpec } = def;
      const { cleanSpec, info } = normalizeSpec(restSpec);
      cleanSpecs.push(cleanSpec);
      this.handlers.set(info.catalogKey, (req) => execute(req.args, req));
      if (!this.nativeRegistry) {
        this.fallbackSpecs.set(info.catalogKey, { spec: cleanSpec, info });
      }
    }
    if (this.nativeRegistry) {
      this.nativeRegistry.replaceSpecs(cleanSpecs);
    }
    this.emitChange();
    return this;
  }

  setFallback(handler: PtcToolHandler | null): this {
    this.fallbackHandler = handler;
    return this;
  }

  has(nameOrQualified: string): boolean {
    if (this.nativeRegistry) {
      return this.nativeRegistry.hasTool(nameOrQualified);
    }
    return this.resolveInfo(nameOrQualified) !== null;
  }

  hasHandlerFor(nameOrQualified: string): boolean {
    return this.has(nameOrQualified) || this.fallbackHandler !== null;
  }

  list(): string[] {
    if (this.nativeRegistry) {
      return this.nativeRegistry.listDispatchNames();
    }
    return Array.from(this.fallbackSpecs.values(), (e) => e.info.dispatchName);
  }

  listNamespaces(): string[] {
    if (this.nativeRegistry) {
      return this.nativeRegistry.listNamespaces();
    }
    const seen = new Set<string>();
    const order: string[] = [];
    for (const entry of this.fallbackSpecs.values()) {
      const ns = resolveEffectivePtcNamespace(entry.spec);
      if (!seen.has(ns)) {
        seen.add(ns);
        order.push(ns);
      }
    }
    return order;
  }

  listSpecs(namespace?: string): PtcToolSpec[] {
    if (this.nativeRegistry) {
      return this.nativeRegistry.listSpecs(namespace);
    }
    const filterNs = namespace?.trim();
    const out: PtcToolSpec[] = [];
    for (const entry of this.fallbackSpecs.values()) {
      if (
        !filterNs ||
        entry.info.effectiveNamespace === filterNs ||
        sanitizePtcNamespaceAlias(entry.info.effectiveNamespace) === filterNs
      ) {
        out.push({ ...entry.spec });
      }
    }
    return out;
  }

  recordUsage(nameOrCatalogKey: string): void {
    if (this.nativeRegistry) {
      this.nativeRegistry.recordCall(nameOrCatalogKey);
      return;
    }
    const info = this.resolveInfo(nameOrCatalogKey);
    if (info?.preset) return;
    const key = info ? info.catalogKey : nameOrCatalogKey;
    const prev = this.fallbackUsage.get(key);
    if (this.fallbackUsageSeq > 0 && prev && prev.lastSeq === this.fallbackUsageSeq) {
      this.fallbackUsage.set(key, {
        ...prev,
        totalCalls: prev.totalCalls + 1,
      });
      return;
    }
    this.fallbackUsageSeq += 1;
    const now = this.fallbackUsageSeq;
    const decayed =
      prev && prev.lastSeq > 0
        ? prev.recentEma * Math.pow(PTC_RECENCY_DECAY, Math.min(10_000, now - prev.lastSeq))
        : 0;
    this.fallbackUsage.set(key, {
      totalCalls: (prev?.totalCalls ?? 0) + 1,
      recentEma: decayed + 1,
      lastSeq: now,
    });
  }

  getUsageSnapshot(): PtcUsageSnapshot {
    if (this.nativeRegistry) {
      return this.nativeRegistry.getUsageSnapshot();
    }
    const entries: Record<string, PtcToolUsageEntry> = {};
    for (const [k, v] of this.fallbackUsage.entries()) {
      entries[k] = { ...v };
    }
    return { seq: this.fallbackUsageSeq, entries };
  }

  getUsageJson(): string {
    if (this.nativeRegistry) {
      return this.nativeRegistry.getUsageJson();
    }
    return JSON.stringify(this.getUsageSnapshot());
  }

  resetUsage(): this {
    if (this.nativeRegistry) {
      this.nativeRegistry.resetUsage();
    } else {
      this.fallbackUsageSeq = 0;
      this.fallbackUsage.clear();
    }
    return this;
  }

  restoreUsage(snapshot: PtcUsageSnapshot): this {
    if (this.nativeRegistry) {
      this.nativeRegistry.restoreUsage(snapshot);
    } else {
      this.fallbackUsageSeq = snapshot.seq;
      this.fallbackUsage.clear();
      for (const [k, v] of Object.entries(snapshot.entries)) {
        this.fallbackUsage.set(k, { ...v });
      }
    }
    return this;
  }

  renderAll(
    language: 'ts' | 'py' = 'ts',
    displayToolsDir = '~/nanocell/tools',
    full = false
  ): string {
    if (!this.nativeRegistry) {
      throw new Error('renderAll() requires `@nanocell/native`');
    }
    return this.nativeRegistry.renderAll(language, displayToolsDir, full);
  }

  renderNamespace(
    namespace: string,
    language: 'ts' | 'py' = 'ts',
    displayToolsDir = '~/nanocell/tools'
  ): string {
    if (!this.nativeRegistry) {
      throw new Error('renderNamespace() requires `@nanocell/native`');
    }
    return this.nativeRegistry.renderNamespace(namespace, language, displayToolsDir);
  }

  generateStubs(language: 'ts' | 'py'): string {
    if (!this.nativeRegistry) {
      throw new Error('generateStubs() requires `@nanocell/native`');
    }
    return this.nativeRegistry.generateStubs(language);
  }

  generateFiles(): Record<string, string> {
    if (!this.nativeRegistry) {
      throw new Error('generateFiles() requires `@nanocell/native`');
    }
    return this.nativeRegistry.generateFiles();
  }

  /** Search registered PTC tools via BM25 over `<namespace>__<name>`, descriptions, and params (max 8 results). */
  search(query: string, opts?: PtcSearchOptions): PtcSearchMatch[] {
    if (!this.nativeRegistry) {
      throw new Error('search() requires `@nanocell/native`');
    }
    return this.nativeRegistry.searchTools(query, opts);
  }

  /** Render BM25 search hits in Agent-Native (`'agent'`), QuickJS (`'ts'`), or Monty (`'py'`) format (max 8 results). */
  renderSearch(query: string, opts?: PtcRenderSearchOptions): string {
    if (!this.nativeRegistry) {
      throw new Error('renderSearch() requires `@nanocell/native`');
    }
    return this.nativeRegistry.renderSearch(query, opts);
  }

  /** Export registered PTC tools as standard tool schemas (`{ name, description, input_schema, ... }`). */
  schemas(opts?: PtcSchemaExportOptions): PtcToolSchemaEntry[] {
    if (!this.nativeRegistry) {
      throw new Error('schemas() requires `@nanocell/native`');
    }
    return this.nativeRegistry.exportSchemas(opts);
  }

  /** Return the built-in `search_tool` definition (max 8 results). */
  searchToolSchema(strict = false): PtcToolSchemaEntry {
    if (!this.nativeRegistry) {
      throw new Error('searchToolSchema() requires `@nanocell/native`');
    }
    return this.nativeRegistry.searchToolSchema(strict);
  }

  private async acquirePermit(): Promise<void> {
    if (this.inFlight < this.maxConcurrent) {
      this.inFlight += 1;
      return;
    }
    await new Promise<void>((resolve) => {
      this.waitQueue.push(resolve);
    });
    this.inFlight += 1;
  }

  private releasePermit(): void {
    this.inFlight = Math.max(0, this.inFlight - 1);
    const next = this.waitQueue.shift();
    if (next) next();
  }

  async dispatch(req: PtcToolRequest): Promise<PtcToolResponse | null> {
    const info = this.resolveInfo(req.tool);
    const handler =
      (info ? this.handlers.get(info.catalogKey) : undefined) ?? this.fallbackHandler;
    if (!handler) {
      return null;
    }

    const normalizedReq: PtcToolRequest = info
      ? {
          ...req,
          tool: info.dispatchName,
          namespace: info.effectiveNamespace,
          name: info.name,
        }
      : req;

    if (info && !info.preset) {
      this.recordUsage(info.catalogKey);
    }

    if (normalizedReq.binaryInput && normalizedReq.binaryInput.byteLength > 0) {
      const maxBytes = info?.maxBinaryInputBytes ?? this.defaultMaxBinaryInputBytes;
      if (maxBytes === 0) {
        return PtcReply.error(`PTC tool '${normalizedReq.tool}' does not accept binary input`);
      }
      if (normalizedReq.binaryInput.byteLength > maxBytes) {
        return PtcReply.error(
          `PTC tool '${normalizedReq.tool}' binary input (${normalizedReq.binaryInput.byteLength} bytes) exceeds limit (${maxBytes} bytes)`
        );
      }
    }

    if (normalizedReq.signal?.aborted) {
      return PtcReply.error(`PTC tool '${normalizedReq.tool}' cancelled before dispatch`);
    }

    await this.acquirePermit();
    const start = Date.now();
    try {
      if (normalizedReq.signal?.aborted) {
        return PtcReply.error(`PTC tool '${normalizedReq.tool}' cancelled while queued`);
      }
      const raw = await handler(normalizedReq);
      const res = normalizeToolOutput(raw);
      this.onAudit?.({
        ts: Date.now(),
        kind: 'ptc.call',
        tool: normalizedReq.tool,
        ok: res.ok,
        durationMs: Date.now() - start,
      });
      return res;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      this.onAudit?.({
        ts: Date.now(),
        kind: 'ptc.call',
        tool: normalizedReq.tool,
        ok: false,
        durationMs: Date.now() - start,
      });
      return PtcReply.error(message);
    } finally {
      this.releasePermit();
    }
  }
}
