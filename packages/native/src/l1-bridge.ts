import { VfsError, type Vfs } from '@nanocell/vfs';
import type { JsL1VfsRequest, JsL1VfsResponse } from './binding.js';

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
