import type { AuditSink } from '../audit.js';

export const DEFAULT_MAX_PTC_BINARY_INPUT_BYTES = 16 * 1024 * 1024;
export const DEFAULT_MAX_CONCURRENT_PTC = 8;
export const PRESET_PTC_NAMESPACE = 'preset';
export const DEFAULT_PTC_NAMESPACE = 'default';
export const PTC_PROGRESSIVE_THRESHOLD = 16;
export const PTC_ALL_MAX_TOOLS = 12;
export const PTC_ALL_MAX_TOOLS_PER_NAMESPACE = 4;
export const PTC_ALL_DIRECTORY_PREVIEW_TOOLS = 6;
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

export interface PtcSearchOptions {
  /** Maximum number of matches returned (default: 8, clamped to 1..=8). */
  limit?: number;
  /** Optional namespace filter (e.g. `"pdf"`, `"github"`). */
  namespace?: string;
  /** Include `preset: true` tools in search results. Default: `true`. */
  includePreset?: boolean;
}

export interface PtcRenderSearchOptions extends PtcSearchOptions {
  /** Output format: `'agent'` (compact Agent-Native text, default), `'ts'` (`.d.ts`), or `'py'` (`.pyi`). */
  format?: 'agent' | 'ts' | 'py';
}

export interface PtcSchemaExportOptions {
  /** Optional namespace filter. */
  namespace?: string;
  /** When `true`, emit strict tool schema objects `{ name, description, input_schema }`. */
  strict?: boolean;
  /** When `true`, prepend the built-in `search_tool` definition. */
  includeSearchTool?: boolean;
}

export interface PtcToolSchemaEntry {
  /** Prefixed identifier (`<namespace>__<name>`, matching `^[a-zA-Z0-9_-]{1,64}$`). */
  name: string;
  /** Description prefixed with `[PTC: ptc.<ns>.<tool>]` so callers expose exact PTC call syntax. */
  description: string;
  /** JSON Schema (`type: "object"`) describing tool arguments (`input_schema`). */
  input_schema: PtcJsonSchema;
  output_schema?: PtcJsonSchema;
  namespace?: string;
  tool_name?: string;
  catalog_key?: string;
  dispatch_name?: string;
  preset?: boolean;
}

export interface PtcSearchMatch {
  /** Prefixed identifier (`<namespace>__<name>`, used by BM25 & flat tool schemas). */
  name: string;
  /** Agent-facing PTC invocation expression (`ptc.<namespace>.<tool>`). */
  ptc_call: string;
  description: string;
  input_schema: PtcJsonSchema;
  output_schema?: PtcJsonSchema;
  namespace: string;
  tool_name: string;
  catalog_key: string;
  dispatch_name: string;
  preset: boolean;
  score: number;
}
