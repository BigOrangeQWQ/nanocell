/**
 * `@nanocell/lite-core` entry point — pure L1 (QuickJS/Monty) + L2 (WASI 0.3 Brush/RIIR)
 * containerless sandbox with zero L3 fallback dependencies and size-optimized binaries.
 */

import {
  Nanocell,
  createNanocell as createFullNanocell,
  type NanocellOptions,
} from './nanocell/index.js';

export type LiteNanocellOptions = Omit<NanocellOptions, 'l3'>;

/**
 * Create a pure L1 + L2 Nanocell sandbox (`l3: false`, no L3 fallback).
 *
 * Pass `l3` only as `false` / `undefined`; if you need L3 Wasm-Linux or OS sandbox fallback,
 * install `@nanocell/core` instead.
 */
export function createNanocell(options: LiteNanocellOptions = {}): Nanocell {
  const raw = options as NanocellOptions;
  if (raw.l3 !== undefined && raw.l3 !== false) {
    throw new Error(
      'L3 execution is not available in @nanocell/lite-core; install @nanocell/core for L3 fallback.'
    );
  }
  return createFullNanocell({
    ...raw,
    l3: false,
  });
}

export {
  Nanocell,
  type MountDecision,
  type MountDecisionResult,
  type MountRequest,
  type MountRequestHandler,
  type MountRequestOptions,
  type MountRequestOutcome,
  type NanocellAtomicOptions,
  type NanocellExecOptions,
  type NanocellExecResult,
  type NanocellFs,
  type NanocellFsOps,
  type NanocellFsOptions,
  type NanocellJsExecResult,
  type NanocellMountConfig,
  type NanocellOptions,
  type NanocellPolicyView,
  type NanocellPtc,
  type NanocellPyExecResult,
  type PtcRenderAllOptions,
  type NanocellSeedFilesOptions,
  type NanocellStdlibOptions,
  type SeedFileValue,
  type SeedFilesMap,
} from './nanocell/index.js';
export * from './shared-exports.js';
