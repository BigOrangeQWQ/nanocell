import type {
  PtcRenderSearchOptions,
  PtcSchemaExportOptions,
  PtcSearchMatch,
  PtcSearchOptions,
  PtcToolSchemaEntry,
  PtcToolSpec,
  PtcUsageSnapshot,
} from './types.js';

export interface ResolvedPtcSpecInfo {
  readonly catalogKey: string;
  readonly dispatchName: string;
  readonly effectiveNamespace: string;
  readonly name: string;
  readonly preset: boolean;
  readonly maxBinaryInputBytes?: number;
}

/**
 * Abstraction over Rust's `NativePtcRegistry` (`Arc<nanocell_core::PtcRegistry>`), registered
 * automatically by `@nanocell/native` so `@nanocell/wasi-host` avoids a circular dependency.
 */
export interface NativePtcRegistryLike {
  /** Underlying Rust N-API `NativePtcRegistry` handle passed directly to `execQuickjs`/`execMonty`/`syncPtcRegistry`. */
  readonly nativeHandle: unknown;
  upsertSpecs(specs: readonly PtcToolSpec[]): void;
  replaceSpecs(specs: readonly PtcToolSpec[]): void;
  removeTool(nameOrQualified: string): string | null;
  removeNamespace(namespace: string): string[];
  clear(): boolean;
  hasTool(nameOrQualified: string): boolean;
  resolveSpec(nameOrQualified: string): ResolvedPtcSpecInfo | null;
  listDispatchNames(): string[];
  listNamespaces(): string[];
  listSpecs(namespace?: string): PtcToolSpec[];
  recordCall(nameOrCatalogKey: string): void;
  getUsageSnapshot(): PtcUsageSnapshot;
  getUsageJson(): string;
  resetUsage(): void;
  restoreUsage(snapshot: PtcUsageSnapshot): void;
  renderAll(language: 'ts' | 'py', displayToolsDir?: string, full?: boolean): string;
  renderNamespace(namespace: string, language: 'ts' | 'py', displayToolsDir?: string): string;
  generateStubs(language: 'ts' | 'py'): string;
  generateFiles(): Record<string, string>;
  searchTools(query: string, opts?: PtcSearchOptions): PtcSearchMatch[];
  renderSearch(query: string, opts?: PtcRenderSearchOptions): string;
  exportSchemas(opts?: PtcSchemaExportOptions): PtcToolSchemaEntry[];
  searchToolSchema(strict?: boolean): PtcToolSchemaEntry;
}

export type NativePtcRegistryFactory = (
  maxConcurrent: number,
  defaultMaxBinaryInputBytes: number
) => NativePtcRegistryLike;

let nativeRegistryFactory: NativePtcRegistryFactory | null = null;

export function registerNativePtcRegistryFactory(factory: NativePtcRegistryFactory): void {
  nativeRegistryFactory = factory;
}

export function createNativePtcRegistry(
  maxConcurrent: number,
  defaultMaxBinaryInputBytes: number
): NativePtcRegistryLike | null {
  return nativeRegistryFactory
    ? nativeRegistryFactory(maxConcurrent, defaultMaxBinaryInputBytes)
    : null;
}
