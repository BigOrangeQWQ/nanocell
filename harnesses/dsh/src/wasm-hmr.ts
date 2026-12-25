/**
 * DSH host HMR support for rebuilt WASI components.
 *
 * DSH's `hmr/change` event fires for watched files that are not loaded JS modules.
 * A `*.wasm` change matters here: dropping the process-wide shared native engine makes
 * the next execution reload the component from disk, while existing cells keep their
 * VFS/state and in-flight commands finish on the previous engine.
 */

declare module '@deepseek-ai/cordis' {
  interface Events {
    /** A watched file without a module/configuration handler changed (URL is a file URL). */
    'hmr/change'(url: string): void;
  }
}

/** Whether a DSH `hmr/change` URL names a rebuilt `.wasm` component. */
export function isWasmHmrChangeUrl(url: string): boolean {
  try {
    return new URL(url).pathname.toLowerCase().endsWith('.wasm');
  } catch {
    return false;
  }
}

/**
 * Reset the shared native engine (and optionally reload isolated per-cell engines used by
 * dynamically loaded ToolPacks such as `@nanocell/toolbox-office` / `@nanocell/toolbox-typst`)
 * when `url` points at a rebuilt WASM component.
 *
 * The dynamic import keeps a live dev HMR upgrade loadable when the cached
 * `@nanocell/core` module predates the `resetSharedNativeEngine` export.
 * @returns `true` when the URL was a WASM change and engines were refreshed.
 */
export async function applyWasmHmrChange(
  url: string,
  reloadCells?: Iterable<{ reloadWasmEngine?(): boolean }>
): Promise<boolean> {
  if (!isWasmHmrChangeUrl(url)) return false;
  const core = await import('@nanocell/core');
  const reset: unknown = core.resetSharedNativeEngine;
  if (typeof reset !== 'function') {
    throw new Error(
      '@nanocell/core does not export resetSharedNativeEngine; restart DSH to enable WASM HMR'
    );
  }
  reset();
  if (reloadCells) {
    for (const cell of reloadCells) {
      try {
        cell.reloadWasmEngine?.();
      } catch {
        // Best-effort isolated cell reload; next acquisition or retry will surface build errors
      }
    }
  }
  return true;
}
