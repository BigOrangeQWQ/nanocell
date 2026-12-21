import {
  DEFAULT_PTC_NAMESPACE,
  PRESET_PTC_NAMESPACE,
  type PtcJsonParseOptions,
  type PtcToolSpec,
} from './types.js';

export type NativePtcParserFn = (
  rawJson: string,
  opts: PtcJsonParseOptions
) => PtcToolSpec[];

let nativePtcParser: NativePtcParserFn | null = null;

/**
 * Register the Rust-backed PTC JSON/MCP parser (called automatically by `@nanocell/native`).
 */
export function registerNativePtcParser(parser: NativePtcParserFn): void {
  nativePtcParser = parser;
}

export function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function resolveEffectivePtcNamespace(
  spec: Pick<PtcToolSpec, 'namespace' | 'preset'>
): string {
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
 * & server bundles, `mcpServers` maps, and Nanocell `PtcToolSpec`s) via the Rust core parser.
 */
export function parsePtcToolsInput(
  input: string | unknown,
  opts: PtcJsonParseOptions = {}
): PtcToolSpec[] {
  if (input === null || input === undefined) {
    return [];
  }

  let rawJson: string;
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (!trimmed) return [];
    rawJson = trimmed;
  } else {
    if (!Array.isArray(input) && !isPlainObject(input)) {
      throw new TypeError('Expected JSON object or array for PTC tool definitions');
    }
    rawJson = JSON.stringify(input);
  }

  if (!nativePtcParser) {
    throw new Error(
      'Native PTC JSON parser is not registered; import `@nanocell/native` or `@nanocell/core` first.'
    );
  }

  try {
    return nativePtcParser(rawJson, opts);
  } catch (err) {
    if (err instanceof TypeError) throw err;
    throw new TypeError(err instanceof Error ? err.message : String(err));
  }
}
