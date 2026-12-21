import type { AuditSink } from './audit.js';

export const DEFAULT_MAX_PTC_BINARY_INPUT_BYTES = 16 * 1024 * 1024;
export const DEFAULT_MAX_CONCURRENT_PTC = 8;
export const PRESET_PTC_NAMESPACE = 'preset';
export const DEFAULT_PTC_NAMESPACE = 'default';
export const PTC_PROGRESSIVE_THRESHOLD = 50;
export const PTC_ALL_MAX_TOOLS = 50;
export const PTC_ALL_MAX_TOOLS_PER_NAMESPACE = 5;
export const PTC_RECENCY_DECAY = 0.9;

const PTC_REPLY_BRAND = Symbol.for('nanocell.ptc.reply');

export interface PtcJsonSchema {
  type?: 'object' | string | readonly string[];
  description?: string;
  properties?: Record<
    string,
    {
      type?: 'string' | 'number' | 'integer' | 'boolean' | 'array' | 'object' | 'null' | string | readonly string[];
      description?: string;
      enum?: readonly unknown[];
      const?: unknown;
      items?: Record<string, unknown>;
      prefixItems?: readonly Record<string, unknown>[];
      properties?: Record<string, unknown>;
      additionalProperties?: boolean | Record<string, unknown>;
      anyOf?: readonly Record<string, unknown>[];
      oneOf?: readonly Record<string, unknown>[];
      required?: readonly string[];
      [key: string]: unknown;
    }
  >;
  required?: readonly string[];
  additionalProperties?: boolean | Record<string, unknown>;
  anyOf?: readonly Record<string, unknown>[];
  oneOf?: readonly Record<string, unknown>[];
  [key: string]: unknown;
}

export interface PtcToolSpec {
  /** Tool identifier within its namespace (`ptc.<namespace>.<name>` and flat `ptc.<name>` for `preset`/`default`). */
  name: string;
  /**
   * Optional explicit namespace / MCP server name (e.g. `'github'`, `'docs'`).
   * When omitted, pre-registered tools (`preset: true`) fall under `'preset'`, and
   * dynamically registered tools fall under `'default'`.
   */
  namespace?: string;
  /** Optional human / LLM readable description for the tool's namespace / MCP server. */
  namespaceDescription?: string;
  /** Human / LLM readable description rendered into `.d.ts` JSDoc and `.pyi` docstrings. */
  description?: string;
  /** JSON Schema (`type: "object"`) describing tool parameters. */
  parameters?: PtcJsonSchema;
  /** Optional JSON Schema describing structured tool output (e.g. MCP `outputSchema`). */
  outputSchema?: PtcJsonSchema;
  /** Hint that the tool returns binary bytes (`Uint8Array` in JS/TS, `bytes` in Python). */
  returnsBinary?: boolean;
  /** Optional per-tool cap on `binaryInput` bytes (`0` rejects any non-empty binary input). */
  maxBinaryInputBytes?: number;
  /**
   * Marks an initial pre-registered tool (`preset` namespace by default).
   * Pre-registered tools do not participate in call-count tracking and are always expanded first in `ptc.all()`.
   */
  preset?: boolean;
}

export interface PtcToolRequest<TArgs = Record<string, unknown>> {
  /** Dispatch tool identifier (`"<namespace>.<name>"` when explicitly namespaced, else `"<name>"`). */
  tool: string;
  /** Effective 2-tier namespace (`"preset"`, `"default"`, or MCP/custom namespace). */
  namespace?: string;
  /** Unqualified tool name within `namespace`. */
  name?: string;
  args: TArgs;
  binaryInput?: Uint8Array;
  cwd: string;
  signal?: AbortSignal;
}

export type PtcToolResponse =
  | { readonly [PTC_REPLY_BRAND]?: true; ok: true; kind: 'json'; data: unknown }
  | { readonly [PTC_REPLY_BRAND]?: true; ok: true; kind: 'text'; text: string }
  | {
      readonly [PTC_REPLY_BRAND]?: true;
      ok: true;
      kind: 'binary';
      binary: Uint8Array;
      mediaType: string;
    }
  | { readonly [PTC_REPLY_BRAND]?: true; ok: false; error: string };

/**
 * Explicit constructors for binary, text, JSON, or error PTC tool responses.
 * Returning a plain JS value or `Uint8Array` from a handler also works automatically
 * (plain `Uint8Array` -> binary response; any other value -> JSON response; thrown Error -> error response).
 */
export const PtcReply = {
  json(data: unknown): PtcToolResponse {
    return { [PTC_REPLY_BRAND]: true, ok: true, kind: 'json', data };
  },
  text(text: string): PtcToolResponse {
    return { [PTC_REPLY_BRAND]: true, ok: true, kind: 'text', text };
  },
  binary(binary: Uint8Array, mediaType = 'application/octet-stream'): PtcToolResponse {
    return { [PTC_REPLY_BRAND]: true, ok: true, kind: 'binary', binary, mediaType };
  },
  error(error: string): PtcToolResponse {
    return { [PTC_REPLY_BRAND]: true, ok: false, error };
  },
} as const;

export function isPtcToolResponse(value: unknown): value is PtcToolResponse {
  return (
    typeof value === 'object' &&
    value !== null &&
    PTC_REPLY_BRAND in value &&
    (value as Record<symbol, unknown>)[PTC_REPLY_BRAND] === true
  );
}

export type PtcToolHandler<TArgs = Record<string, unknown>, TResult = unknown> = (
  req: PtcToolRequest<TArgs>
) => Promise<PtcToolResponse | TResult> | PtcToolResponse | TResult;

export interface PtcToolDefinition<TArgs = Record<string, unknown>, TResult = unknown>
  extends PtcToolSpec {
  execute: (
    args: TArgs,
    req: PtcToolRequest<TArgs>
  ) => Promise<PtcToolResponse | TResult> | PtcToolResponse | TResult;
}

export interface PtcMcpToolDefinition<TArgs = Record<string, unknown>, TResult = unknown> {
  name: string;
  description?: string;
  inputSchema?: PtcJsonSchema;
  input_schema?: PtcJsonSchema;
  parameters?: PtcJsonSchema;
  outputSchema?: PtcJsonSchema;
  output_schema?: PtcJsonSchema;
  returnsBinary?: boolean;
  maxBinaryInputBytes?: number;
  execute?: (
    args: TArgs,
    req: PtcToolRequest<TArgs>
  ) => Promise<PtcToolResponse | TResult> | PtcToolResponse | TResult;
}

export interface PtcMcpServerDefinition {
  /** MCP server name mapped as a PTC `namespace` (accepts `serverName`, `namespace`, `server`, or `name`). */
  serverName?: string;
  namespace?: string;
  server?: string;
  name?: string;
  /** Optional MCP server description rendered in namespace docstrings. */
  description?: string;
  /** Tools exposed by this MCP server. */
  tools: ReadonlyArray<PtcMcpToolDefinition<any, any> | Record<string, unknown>>;
  /** Optional default dispatcher invoked for tools in this MCP server that omit per-tool `execute`. */
  execute?: PtcToolHandler<Record<string, unknown>, unknown>;
}

export interface PtcJsonParseOptions {
  defaultNamespace?: string;
  defaultNamespaceDescription?: string;
  preset?: boolean;
}

export interface PtcToolUsageEntry {
  totalCalls: number;
  recentEma: number;
  lastSeq: number;
}

export interface PtcUsageSnapshot {
  seq: number;
  entries: Record<string, PtcToolUsageEntry>;
}

export interface PtcToolBusOptions {
  onAudit?: AuditSink;
  maxConcurrent?: number;
  defaultMaxBinaryInputBytes?: number;
}

interface RegisteredPtcTool {
  spec: PtcToolSpec;
  effectiveNamespace: string;
  catalogKey: string;
  dispatchName: string;
  handler: PtcToolHandler<Record<string, unknown>, unknown>;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function pickNonEmptyString(
  obj: Record<string, unknown> | undefined,
  keys: readonly string[]
): string | undefined {
  if (!obj) return undefined;
  for (const k of keys) {
    const val = obj[k];
    if (typeof val === 'string' && val.trim().length > 0) {
      return val.trim();
    }
  }
  return undefined;
}

function normalizeSchemaObject(raw: unknown): PtcJsonSchema {
  if (isPlainObject(raw)) {
    const copy: Record<string, unknown> = { ...raw };
    if (copy.type === undefined && isPlainObject(copy.properties)) {
      copy.type = 'object';
    }
    return copy as PtcJsonSchema;
  }
  return { type: 'object', properties: {} };
}

export function resolveEffectivePtcNamespace(spec: Pick<PtcToolSpec, 'namespace' | 'preset'>): string {
  const explicit = spec.namespace?.trim();
  if (explicit) return explicit;
  return spec.preset ? PRESET_PTC_NAMESPACE : DEFAULT_PTC_NAMESPACE;
}

export function sanitizePtcNamespaceAlias(raw: string): string {
  if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(raw)) {
    return raw;
  }
  let out = raw.replace(/[^A-Za-z0-9_]/g, '_');
  if (!out || /^[0-9]/.test(out)) {
    out = `ns_${out}`;
  }
  return out;
}

/**
 * Parse multi-format JSON strings or JS objects representing LLM tools or MCP server definitions
 * (OpenAI function tools, Anthropic `input_schema` tools, MCP `inputSchema`/`outputSchema` tools
 * & server bundles, `mcpServers` maps, and Nanocell `PtcToolSpec`s).
 */
export function parsePtcToolsInput(
  input: string | unknown,
  opts: PtcJsonParseOptions = {}
): PtcToolSpec[] {
  let value: unknown = input;
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (!trimmed) return [];
    try {
      value = JSON.parse(trimmed) as unknown;
    } catch (err) {
      throw new TypeError(
        `Invalid PTC tools JSON: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }
  const out: PtcToolSpec[] = [];
  collectParsedSpecs(value, opts, out);
  return out;
}

function collectParsedSpecs(
  value: unknown,
  ctx: PtcJsonParseOptions,
  out: PtcToolSpec[]
): void {
  if (value === null || value === undefined) return;
  if (Array.isArray(value)) {
    for (const item of value) {
      collectParsedSpecs(item, ctx, out);
    }
    return;
  }
  if (!isPlainObject(value)) {
    throw new TypeError('Expected JSON object or array for PTC tool definitions');
  }

  // Case 1: `{ mcpServers: { github: { description?, tools: [...] } } }`
  const serversMap = value.mcpServers ?? value.mcp_servers ?? value.servers;
  if (isPlainObject(serversMap)) {
    for (const [serverKey, serverVal] of Object.entries(serversMap)) {
      const childCtx: PtcJsonParseOptions = { ...ctx };
      if (serverKey.trim()) {
        childCtx.defaultNamespace = serverKey.trim();
      }
      if (isPlainObject(serverVal)) {
        const desc = pickNonEmptyString(serverVal, ['description', 'serverDescription']);
        if (desc) childCtx.defaultNamespaceDescription = desc;
      }
      collectParsedSpecs(serverVal, childCtx, out);
    }
    if (value.tools !== undefined) {
      collectParsedSpecs(value.tools, ctx, out);
    }
    return;
  }

  // Case 2: MCP server / namespace bundle `{ tools: [...], serverName | namespace | name?: "...", description?: "..." }`
  if (Array.isArray(value.tools)) {
    const childCtx: PtcJsonParseOptions = { ...ctx };
    const ns = pickNonEmptyString(value, [
      'namespace',
      'serverName',
      'server_name',
      'mcpServer',
      'mcp_server',
      'server',
      'tag',
      'name',
    ]);
    if (ns) childCtx.defaultNamespace = ns;
    const desc = pickNonEmptyString(value, [
      'namespaceDescription',
      'namespace_description',
      'serverDescription',
      'server_description',
      'description',
    ]);
    if (desc) childCtx.defaultNamespaceDescription = desc;
    const presetFlag = value.preset ?? value.isPreset ?? value.is_preset;
    if (typeof presetFlag === 'boolean') {
      childCtx.preset = presetFlag;
    }
    collectParsedSpecs(value.tools, childCtx, out);
    return;
  }

  // Case 3: OpenAI Chat Completions wrapper `{ type: "function", function: { name, description, parameters } }`
  if (isPlainObject(value.function)) {
    out.push(parseSingleToolRecord(value.function, value, ctx));
    return;
  }

  // Case 4: Single tool object
  if (typeof value.name === 'string') {
    out.push(parseSingleToolRecord(value, undefined, ctx));
    return;
  }

  // Case 5: Map of `namespace -> tools[] | { tools: [...] }`
  const entries = Object.entries(value);
  if (
    entries.length > 0 &&
    entries.every(([, v]) => Array.isArray(v) || (isPlainObject(v) && Array.isArray(v.tools)))
  ) {
    for (const [nsKey, nsVal] of entries) {
      const childCtx: PtcJsonParseOptions = { ...ctx };
      if (nsKey.trim()) childCtx.defaultNamespace = nsKey.trim();
      collectParsedSpecs(nsVal, childCtx, out);
    }
    return;
  }

  throw new TypeError(
    'Unrecognized PTC tool JSON object (expected tool `name` or MCP `tools` array)'
  );
}

function parseSingleToolRecord(
  toolObj: Record<string, unknown>,
  outerObj: Record<string, unknown> | undefined,
  ctx: PtcJsonParseOptions
): PtcToolSpec {
  const name =
    pickNonEmptyString(toolObj, ['name']) ?? pickNonEmptyString(outerObj, ['name']);
  if (!name) {
    throw new TypeError('PTC tool definition missing non-empty `name`');
  }

  const nsKeys = [
    'namespace',
    'serverName',
    'server_name',
    'mcpServer',
    'mcp_server',
    'server',
    'tag',
  ] as const;
  const namespace =
    pickNonEmptyString(toolObj, nsKeys) ??
    pickNonEmptyString(outerObj, nsKeys) ??
    ctx.defaultNamespace;

  const nsDescKeys = [
    'namespaceDescription',
    'namespace_description',
    'serverDescription',
    'server_description',
  ] as const;
  const namespaceDescription =
    pickNonEmptyString(toolObj, nsDescKeys) ??
    pickNonEmptyString(outerObj, nsDescKeys) ??
    ctx.defaultNamespaceDescription;

  const description =
    pickNonEmptyString(toolObj, ['description', 'title']) ??
    pickNonEmptyString(outerObj, ['description', 'title']);

  const rawParams =
    toolObj.parametersSchema ??
    toolObj.parameters_schema ??
    toolObj.parameters ??
    toolObj.inputSchema ??
    toolObj.input_schema ??
    outerObj?.parametersSchema ??
    outerObj?.parameters ??
    outerObj?.inputSchema ??
    outerObj?.input_schema;
  const parameters = normalizeSchemaObject(rawParams);

  const rawOutput =
    toolObj.outputSchema ??
    toolObj.output_schema ??
    toolObj.returns ??
    outerObj?.outputSchema ??
    outerObj?.output_schema;
  const outputSchema = isPlainObject(rawOutput) ? (rawOutput as PtcJsonSchema) : undefined;

  const returnsBinaryRaw =
    toolObj.returnsBinary ??
    toolObj.returns_binary ??
    outerObj?.returnsBinary ??
    outerObj?.returns_binary;
  const returnsBinary = typeof returnsBinaryRaw === 'boolean' ? returnsBinaryRaw : undefined;

  const maxBinRaw =
    toolObj.maxBinaryInputBytes ??
    toolObj.max_binary_input_bytes ??
    outerObj?.maxBinaryInputBytes ??
    outerObj?.max_binary_input_bytes;
  const maxBinaryInputBytes =
    typeof maxBinRaw === 'number' && Number.isFinite(maxBinRaw) && maxBinRaw >= 0
      ? Math.floor(maxBinRaw)
      : undefined;

  const presetRaw =
    toolObj.preset ??
    toolObj.isPreset ??
    toolObj.is_preset ??
    outerObj?.preset ??
    outerObj?.isPreset ??
    outerObj?.is_preset;
  const preset = typeof presetRaw === 'boolean' ? presetRaw : Boolean(ctx.preset);

  return {
    name,
    ...(namespace !== undefined ? { namespace } : {}),
    ...(namespaceDescription !== undefined ? { namespaceDescription } : {}),
    ...(description !== undefined ? { description } : {}),
    parameters,
    ...(outputSchema !== undefined ? { outputSchema } : {}),
    ...(returnsBinary !== undefined ? { returnsBinary } : {}),
    ...(maxBinaryInputBytes !== undefined ? { maxBinaryInputBytes } : {}),
    ...(preset ? { preset: true } : {}),
  };
}

function normalizeToolOutput(raw: unknown): PtcToolResponse {
  if (isPtcToolResponse(raw)) {
    return raw;
  }
  if (raw instanceof Uint8Array) {
    return PtcReply.binary(raw);
  }
  return PtcReply.json(raw === undefined ? null : raw);
}

/**
 * Structured, binary-safe 2-tier Programmatic Tool Calling (PTC) bus dedicated to L1 code sandboxes
 * (`@nanocell/runtime-quickjs` and `@nanocell/runtime-monty`).
 *
 * Supports pre-registered (`preset`) tools, MCP server namespaces, and dynamic tools, plus
 * recency + historical frequency tracking for `ptc.all()` progressive disclosure.
 * Strictly decoupled from `HostCommandBus` (which serves L2/L3 Shell CLI commands).
 */
export class PtcToolBus {
  private readonly tools = new Map<string, RegisteredPtcTool>();
  private fallbackHandler: PtcToolHandler | null = null;
  private readonly listeners = new Set<() => void>();
  private readonly onAudit?: AuditSink;
  private readonly maxConcurrent: number;
  private readonly defaultMaxBinaryInputBytes: number;
  private inFlight = 0;
  private readonly waitQueue: Array<() => void> = [];
  private usageSeq = 0;
  private readonly usageEntries = new Map<string, PtcToolUsageEntry>();

  constructor(opts?: PtcToolBusOptions) {
    this.onAudit = opts?.onAudit;
    this.maxConcurrent = Math.max(1, opts?.maxConcurrent ?? DEFAULT_MAX_CONCURRENT_PTC);
    this.defaultMaxBinaryInputBytes =
      opts?.defaultMaxBinaryInputBytes ?? DEFAULT_MAX_PTC_BINARY_INPUT_BYTES;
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

  private insertTool(
    spec: PtcToolSpec,
    handler: PtcToolHandler<Record<string, unknown>, unknown>
  ): void {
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

    this.tools.set(catalogKey, {
      spec: {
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
      },
      effectiveNamespace,
      catalogKey,
      dispatchName,
      handler,
    });
  }

  private resolveEntry(requested: string): RegisteredPtcTool | undefined {
    const direct = this.tools.get(requested);
    if (direct) return direct;

    for (const entry of this.tools.values()) {
      if (entry.dispatchName === requested) {
        return entry;
      }
    }

    if (!requested.includes('.')) {
      return (
        this.tools.get(`${PRESET_PTC_NAMESPACE}.${requested}`) ??
        this.tools.get(`${DEFAULT_PTC_NAMESPACE}.${requested}`)
      );
    }

    const dotIdx = requested.indexOf('.');
    const nsAlias = requested.slice(0, dotIdx);
    const toolName = requested.slice(dotIdx + 1);
    for (const entry of this.tools.values()) {
      if (
        entry.spec.name === toolName &&
        sanitizePtcNamespaceAlias(entry.effectiveNamespace) === nsAlias
      ) {
        return entry;
      }
    }
    return undefined;
  }

  /**
   * Declare or update a PTC tool.
   * Supports:
   * - `register({ name, namespace?, description?, parameters?, execute(args, req) { ... } })`
   * - `register({ name, namespace?, description?, parameters? }, (req) => ...)`
   * - `register('tool_name', (req) => ...)`
   */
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

    this.insertTool(spec, handler);
    this.emitChange();
    return this;
  }

  /**
   * Register one or more initial pre-registered (`preset: true`) tools.
   * Pre-registered tools default to namespace `'preset'`, are excluded from call-count tracking,
   * and are always expanded first in `ptc.all()`.
   */
  registerPreset<TArgs = Record<string, unknown>, TResult = unknown>(
    defs: PtcToolDefinition<TArgs, TResult> | ReadonlyArray<PtcToolDefinition<any, any>>
  ): this {
    const list = Array.isArray(defs) ? defs : [defs];
    for (const def of list) {
      const { execute, ...restSpec } = def;
      this.insertTool(
        { ...restSpec, preset: restSpec.preset ?? true },
        (req) => execute(req.args, req)
      );
    }
    if (list.length > 0) {
      this.emitChange();
    }
    return this;
  }

  /**
   * Parse and register tools or MCP server definitions from JSON (OpenAI, Anthropic, MCP, or Nanocell format).
   */
  registerJson(
    jsonOrValue: string | unknown,
    handler: PtcToolHandler<Record<string, unknown>, unknown>,
    opts?: PtcJsonParseOptions
  ): this {
    const specs = parsePtcToolsInput(jsonOrValue, opts);
    for (const spec of specs) {
      this.insertTool(spec, handler);
    }
    if (specs.length > 0) {
      this.emitChange();
    }
    return this;
  }

  /**
   * Register an MCP server namespace (accepting a typed `PtcMcpServerDefinition` or raw MCP JSON).
   * Individual tools in `server.tools` may define their own `execute(args, req)`, or delegate to
   * `handler` / `server.execute`.
   */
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
    let added = 0;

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
        this.insertTool(spec, effectiveHandler);
        added += 1;
      }
    }

    if (added > 0) {
      this.emitChange();
    }
    return this;
  }

  unregister(nameOrQualified: string): boolean {
    const entry = this.resolveEntry(nameOrQualified);
    if (!entry) return false;
    const existed = this.tools.delete(entry.catalogKey);
    if (existed) {
      this.emitChange();
    }
    return existed;
  }

  /** Remove all registered tools belonging to `namespace`. Returns the number of removed tools. */
  unregisterNamespace(namespace: string): number {
    const target = namespace.trim();
    if (!target) return 0;
    let removed = 0;
    for (const [key, entry] of Array.from(this.tools.entries())) {
      if (
        entry.effectiveNamespace === target ||
        sanitizePtcNamespaceAlias(entry.effectiveNamespace) === target
      ) {
        this.tools.delete(key);
        removed += 1;
      }
    }
    if (removed > 0) {
      this.emitChange();
    }
    return removed;
  }

  clear(): this {
    if (this.tools.size > 0) {
      this.tools.clear();
      this.emitChange();
    }
    return this;
  }

  replaceAll(definitions: ReadonlyArray<PtcToolDefinition<any, any>>): this {
    this.tools.clear();
    for (const def of definitions) {
      const { execute, ...restSpec } = def;
      this.insertTool(restSpec, (req) => execute(req.args, req));
    }
    this.emitChange();
    return this;
  }

  setFallback(handler: PtcToolHandler | null): this {
    this.fallbackHandler = handler;
    return this;
  }

  has(nameOrQualified: string): boolean {
    return this.resolveEntry(nameOrQualified) !== undefined;
  }

  hasHandlerFor(nameOrQualified: string): boolean {
    return this.has(nameOrQualified) || this.fallbackHandler !== null;
  }

  /** List registered tool dispatch identifiers (`"<namespace>.<name>"` or flat `"<name>"`). */
  list(): string[] {
    return Array.from(this.tools.values(), (entry) => entry.dispatchName);
  }

  /** List active effective 2-tier namespaces in registration order. */
  listNamespaces(): string[] {
    const seen = new Set<string>();
    const order: string[] = [];
    for (const entry of this.tools.values()) {
      if (!seen.has(entry.effectiveNamespace)) {
        seen.add(entry.effectiveNamespace);
        order.push(entry.effectiveNamespace);
      }
    }
    return order;
  }

  listSpecs(namespace?: string): PtcToolSpec[] {
    const filterNs = namespace?.trim();
    const out: PtcToolSpec[] = [];
    for (const entry of this.tools.values()) {
      if (
        !filterNs ||
        entry.effectiveNamespace === filterNs ||
        sanitizePtcNamespaceAlias(entry.effectiveNamespace) === filterNs
      ) {
        out.push({ ...entry.spec });
      }
    }
    return out;
  }

  /** Record a non-preset tool call into the progressive-disclosure recency + frequency tracker. */
  recordUsage(nameOrCatalogKey: string): void {
    const entry = this.resolveEntry(nameOrCatalogKey);
    if (entry?.spec.preset) {
      return;
    }
    const key = entry ? entry.catalogKey : nameOrCatalogKey;
    this.usageSeq += 1;
    const now = this.usageSeq;
    const prev = this.usageEntries.get(key);
    const decayed =
      prev && prev.lastSeq > 0
        ? prev.recentEma * Math.pow(PTC_RECENCY_DECAY, Math.min(10_000, now - prev.lastSeq))
        : 0;
    this.usageEntries.set(key, {
      totalCalls: (prev?.totalCalls ?? 0) + 1,
      recentEma: decayed + 1,
      lastSeq: now,
    });
  }

  getUsageSnapshot(): PtcUsageSnapshot {
    const entries: Record<string, PtcToolUsageEntry> = {};
    for (const [k, v] of this.usageEntries.entries()) {
      entries[k] = { ...v };
    }
    return {
      seq: this.usageSeq,
      entries,
    };
  }

  getUsageJson(): string {
    return JSON.stringify(this.getUsageSnapshot());
  }

  resetUsage(): this {
    this.usageSeq = 0;
    this.usageEntries.clear();
    return this;
  }

  /** Restore a previously captured usage snapshot (e.g. across ephemeral per-run buses). */
  restoreUsage(snapshot: PtcUsageSnapshot): this {
    this.usageSeq = snapshot.seq;
    this.usageEntries.clear();
    for (const [k, v] of Object.entries(snapshot.entries)) {
      this.usageEntries.set(k, { ...v });
    }
    return this;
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
    if (next) {
      next();
    }
  }

  async dispatch(req: PtcToolRequest): Promise<PtcToolResponse | null> {
    const entry = this.resolveEntry(req.tool);
    const handler = entry?.handler ?? this.fallbackHandler;
    if (!handler) {
      return null;
    }

    const normalizedReq: PtcToolRequest = entry
      ? {
          ...req,
          tool: entry.dispatchName,
          namespace: entry.effectiveNamespace,
          name: entry.spec.name,
        }
      : req;

    if (entry && !entry.spec.preset) {
      this.recordUsage(entry.catalogKey);
    }

    if (normalizedReq.binaryInput && normalizedReq.binaryInput.byteLength > 0) {
      const maxBytes = entry?.spec.maxBinaryInputBytes ?? this.defaultMaxBinaryInputBytes;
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
