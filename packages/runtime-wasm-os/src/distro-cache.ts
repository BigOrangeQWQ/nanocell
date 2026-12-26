import * as crypto from 'node:crypto';
import * as fsSync from 'node:fs';
import * as fs from 'node:fs/promises';
import * as http from 'node:http';
import * as https from 'node:https';
import * as os from 'node:os';
import * as path from 'node:path';
import * as tls from 'node:tls';
import { createRequire } from 'node:module';
import { DistroFetchError, RELEASE_REPO, type FetchDistroProgress } from '@nanocell/unkernel';
import { acquireDiskLock } from './disk-lock.js';

const DEFAULT_FETCH_TIMEOUT_MS = 120_000;
const DEFAULT_MAX_RETRIES = 2;
const MAX_REDIRECTS = 8;
const LOCK_WAIT_INTERVAL_MS = 150;
const LOCK_WAIT_MAX_MS = 180_000;

export interface SafeFetchDistroOptions {
  cacheDir?: string;
  releaseUrl?: string;
  onProgress?: (progress: FetchDistroProgress) => void;
  signal?: AbortSignal;
  /** Per-request HTTP timeout in ms. Default: `120000`. */
  timeoutMs?: number;
  /** Retry count for transient download failures. Default: `2`. */
  retries?: number;
}

interface DistroEntry {
  name: string;
  file: string;
  size: number;
  sha256: string;
}

interface DistroIndex {
  distros: DistroEntry[];
}

interface VerifiedRecord {
  size: number;
  mtimeNs: string;
  sha256: string;
}

const inProcessDownloads = new Map<string, Promise<string>>();

function getUnkernelVersion(): string {
  const req = createRequire(import.meta.url);
  const pkg = req('@nanocell/unkernel/package.json') as { version?: string };
  if (typeof pkg.version !== 'string' || !pkg.version) {
    throw new DistroFetchError('Could not determine installed unkernel package version');
  }
  return pkg.version;
}

function isWritableDir(dir: string): boolean {
  for (let d = dir; ; d = path.dirname(d)) {
    try {
      const st = fsSync.lstatSync(d);
      if (!st.isDirectory()) return false;
      fsSync.accessSync(d, fsSync.constants.W_OK | fsSync.constants.X_OK);
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT' || path.dirname(d) === d) {
        return false;
      }
    }
  }
}

/**
 * Resolve a safe, writable cache directory for Wasm-Linux distro images across Windows, macOS,
 * and Linux (honoring `UNKERNEL_CACHE_DIR`, `XDG_CACHE_HOME`, Windows `LOCALAPPDATA`, and using
 * `lstatSync` on `/tmp` fallbacks to defend against symlink attacks).
 */
export function resolveSafeDistroCacheDir(explicitCacheDir?: string): string {
  if (explicitCacheDir) return path.resolve(explicitCacheDir);
  if (process.env.UNKERNEL_CACHE_DIR?.trim()) {
    return path.resolve(process.env.UNKERNEL_CACHE_DIR.trim());
  }

  const candidates: string[] = [];
  if (process.env.XDG_CACHE_HOME && path.isAbsolute(process.env.XDG_CACHE_HOME)) {
    candidates.push(path.join(process.env.XDG_CACHE_HOME, 'unkernel'));
  }
  if (process.platform === 'win32' && process.env.LOCALAPPDATA?.trim()) {
    candidates.push(path.join(process.env.LOCALAPPDATA.trim(), 'unkernel', 'cache'));
  }
  try {
    const h = os.homedir();
    if (h) candidates.push(path.join(h, '.cache', 'unkernel'));
  } catch {
    // ignore
  }

  for (const dir of candidates) {
    if (isWritableDir(dir)) return dir;
  }

  const uid = process.getuid?.();
  const suffix = uid !== undefined ? String(uid) : (process.env.USERNAME || 'user').replace(/[^a-zA-Z0-9_-]/g, '_');
  const tmp = path.join(os.tmpdir(), `unkernel-cache-${suffix}`);
  try {
    if (fsSync.existsSync(tmp)) {
      // Use lstatSync (not statSync) so a symlink planted in /tmp is never trusted.
      const lst = fsSync.lstatSync(tmp);
      if (lst.isSymbolicLink() || !lst.isDirectory()) {
        throw new DistroFetchError(`Refusing non-directory/symlink temp cache path ${tmp}`);
      }
      if (uid !== undefined && lst.uid !== uid) {
        throw new DistroFetchError(`Refusing temp cache path ${tmp} owned by uid ${lst.uid}`);
      }
    }
    if (isWritableDir(tmp)) return tmp;
  } catch (err) {
    if (err instanceof DistroFetchError) throw err;
  }

  throw new DistroFetchError(
    `No writable cache directory for OS Sandbox distro images (tried ${[...candidates, tmp].join(', ')}); set UNKERNEL_CACHE_DIR or pass distroCacheDir`
  );
}

function checkIndex(raw: unknown, where: string): DistroIndex {
  const ix = raw as Partial<DistroIndex> | null;
  if (
    !ix ||
    !Array.isArray(ix.distros) ||
    !ix.distros.every(
      (d) =>
        d &&
        typeof d.name === 'string' &&
        /^[a-z0-9]+$/.test(d.name) &&
        typeof d.file === 'string' &&
        /^[a-z0-9]+\.(erofs|ext4)$/.test(d.file) &&
        typeof d.size === 'number' &&
        Number.isSafeInteger(d.size) &&
        d.size > 0 &&
        typeof d.sha256 === 'string' &&
        /^[0-9a-f]{64}$/.test(d.sha256)
    )
  ) {
    throw new DistroFetchError(`${where} is not a valid distros.json index`);
  }
  return ix as DistroIndex;
}

/** Stream-hash a file without loading the entire multi-MB image into RAM or blocking the event loop. */
async function sha256FileStream(filePath: string): Promise<string> {
  const hash = crypto.createHash('sha256');
  const fh = await fs.open(filePath, 'r');
  try {
    const buf = Buffer.allocUnsafe(256 * 1024);
    let pos = 0;
    while (true) {
      const { bytesRead } = await fh.read(buf, 0, buf.length, pos);
      if (bytesRead <= 0) break;
      hash.update(buf.subarray(0, bytesRead));
      pos += bytesRead;
    }
  } finally {
    await fh.close();
  }
  return hash.digest('hex');
}

async function writeAtomicText(filePath: string, text: string): Promise<void> {
  const tmp = `${filePath}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  const fh = await fs.open(tmp, 'w');
  try {
    await fh.writeFile(text, 'utf8');
    await fh.sync();
  } finally {
    await fh.close();
  }
  try {
    await fs.rename(tmp, filePath);
  } catch (err) {
    await fs.unlink(tmp).catch(() => {});
    throw err;
  }
}

async function recordVerified(filePath: string, st: fsSync.BigIntStats, sha256: string): Promise<void> {
  const rec: VerifiedRecord = {
    size: Number(st.size),
    mtimeNs: String(st.mtimeNs),
    sha256,
  };
  await writeAtomicText(`${filePath}.verified`, JSON.stringify(rec)).catch(() => {});
}

async function isVerifiedCachedFile(filePath: string, entry: DistroEntry): Promise<boolean> {
  try {
    const st = await fs.stat(filePath, { bigint: true });
    if (st.size !== BigInt(entry.size)) return false;
    try {
      const rec = JSON.parse(await fs.readFile(`${filePath}.verified`, 'utf8')) as Partial<VerifiedRecord>;
      if (
        rec.size === entry.size &&
        rec.mtimeNs === String(st.mtimeNs) &&
        rec.sha256 === entry.sha256
      ) {
        return true;
      }
    } catch {
      // Fall through to streaming SHA-256 verification.
    }
    const actual = await sha256FileStream(filePath);
    if (actual !== entry.sha256) return false;
    await recordVerified(filePath, st, entry.sha256);
    return true;
  } catch {
    return false;
  }
}

function shouldBypassProxy(hostname: string): boolean {
  const raw = process.env.NO_PROXY ?? process.env.no_proxy ?? '';
  if (!raw.trim()) return false;
  const host = hostname.toLowerCase();
  for (const token of raw.split(',')) {
    const item = token.trim().toLowerCase();
    if (!item) continue;
    if (item === '*') return true;
    const stripped = item.replace(/^\./, '');
    if (host === stripped || host.endsWith(`.${stripped}`)) return true;
  }
  return false;
}

function getProxyUrl(targetUrl: URL): URL | null {
  if (shouldBypassProxy(targetUrl.hostname)) return null;
  const raw =
    targetUrl.protocol === 'https:'
      ? process.env.HTTPS_PROXY ?? process.env.https_proxy ?? process.env.HTTP_PROXY ?? process.env.http_proxy
      : process.env.HTTP_PROXY ?? process.env.http_proxy;
  if (!raw?.trim()) return null;
  try {
    return new URL(raw.trim());
  } catch {
    return null;
  }
}

function openHttpResponse(
  urlStr: string,
  timeoutMs: number,
  signal?: AbortSignal,
  redirects = 0
): Promise<http.IncomingMessage> {
  if (redirects > MAX_REDIRECTS) {
    return Promise.reject(new DistroFetchError(`Too many redirects fetching ${urlStr}`));
  }
  if (signal?.aborted) {
    return Promise.reject(signal.reason ?? new Error('Aborted'));
  }

  const target = new URL(urlStr);
  const proxy = getProxyUrl(target);

  return new Promise<http.IncomingMessage>((resolve, reject) => {
    let settled = false;
    let activeReq: http.ClientRequest | null = null;
    let tunnelReq: http.ClientRequest | null = null;

    const timer = setTimeout(() => {
      fail(new DistroFetchError(`Timed out after ${timeoutMs}ms fetching ${urlStr}`, { offline: true }));
    }, timeoutMs);
    timer.unref?.();

    const onAbort = () => {
      fail(signal?.reason instanceof Error ? signal.reason : new Error('Aborted'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });

    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
    };
    const fail = (err: unknown) => {
      if (settled) return;
      settled = true;
      cleanup();
      activeReq?.destroy();
      tunnelReq?.destroy();
      reject(err);
    };
    const handleResponse = (res: http.IncomingMessage) => {
      if (settled) {
        res.resume();
        return;
      }
      const status = res.statusCode ?? 0;
      if (status >= 300 && status < 400 && res.headers.location) {
        res.resume();
        settled = true;
        cleanup();
        const nextUrl = new URL(res.headers.location, target).href;
        openHttpResponse(nextUrl, timeoutMs, signal, redirects + 1).then(resolve, reject);
        return;
      }
      settled = true;
      cleanup();
      resolve(res);
    };

    if (proxy && target.protocol === 'https:') {
      const proxyPort = Number(proxy.port || (proxy.protocol === 'https:' ? 443 : 80));
      const targetPort = Number(target.port || 443);
      const auth =
        proxy.username || proxy.password
          ? `Basic ${Buffer.from(`${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`).toString('base64')}`
          : undefined;
      const connectMod = proxy.protocol === 'https:' ? https : http;
      tunnelReq = connectMod.request({
        host: proxy.hostname,
        port: proxyPort,
        method: 'CONNECT',
        path: `${target.hostname}:${targetPort}`,
        headers: {
          Host: `${target.hostname}:${targetPort}`,
          ...(auth ? { 'Proxy-Authorization': auth } : {}),
        },
      });
      tunnelReq.on('connect', (connectRes, socket) => {
        if (connectRes.statusCode !== 200) {
          socket.destroy();
          fail(
            new DistroFetchError(
              `HTTP proxy CONNECT ${target.hostname}:${targetPort} failed: ${connectRes.statusCode}`,
              { offline: true }
            )
          );
          return;
        }
        const tlsSocket = tls.connect({ socket, servername: target.hostname });
        activeReq = https.request(
          {
            host: target.hostname,
            port: targetPort,
            path: `${target.pathname}${target.search}`,
            method: 'GET',
            createConnection: () => tlsSocket,
            headers: { Host: target.host, 'User-Agent': 'nanocell-runtime-wasm-os' },
          },
          handleResponse
        );
        activeReq.on('error', (err) => fail(new DistroFetchError(err.message, { offline: true, cause: err })));
        activeReq.end();
      });
      tunnelReq.on('error', (err) => fail(new DistroFetchError(err.message, { offline: true, cause: err })));
      tunnelReq.end();
      return;
    }

    if (proxy && target.protocol === 'http:') {
      const proxyPort = Number(proxy.port || 80);
      const auth =
        proxy.username || proxy.password
          ? `Basic ${Buffer.from(`${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`).toString('base64')}`
          : undefined;
      activeReq = http.request(
        {
          host: proxy.hostname,
          port: proxyPort,
          method: 'GET',
          path: target.href,
          headers: {
            Host: target.host,
            'User-Agent': 'nanocell-runtime-wasm-os',
            ...(auth ? { 'Proxy-Authorization': auth } : {}),
          },
        },
        handleResponse
      );
      activeReq.on('error', (err) => fail(new DistroFetchError(err.message, { offline: true, cause: err })));
      activeReq.end();
      return;
    }

    const mod = target.protocol === 'https:' ? https : http;
    activeReq = mod.request(
      target,
      {
        method: 'GET',
        headers: { 'User-Agent': 'nanocell-runtime-wasm-os' },
      },
      handleResponse
    );
    activeReq.on('error', (err) => fail(new DistroFetchError(err.message, { offline: true, cause: err })));
    activeReq.end();
  });
}

async function fetchTextWithTimeout(
  urlStr: string,
  timeoutMs: number,
  signal?: AbortSignal
): Promise<string> {
  const res = await openHttpResponse(urlStr, timeoutMs, signal);
  const status = res.statusCode ?? 0;
  if (status < 200 || status >= 300) {
    res.resume();
    throw new DistroFetchError(`GET ${urlStr}: ${status} ${res.statusMessage ?? ''}`.trim());
  }
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of res) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
    total += buf.byteLength;
    if (total > 2 * 1024 * 1024) {
      res.destroy();
      throw new DistroFetchError(`Index response ${urlStr} exceeded 2 MiB limit`);
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

async function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) throw signal.reason ?? new Error('Aborted');
  await new Promise<void>((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(t);
      reject(signal?.reason ?? new Error('Aborted'));
    };
    const t = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    t.unref?.();
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

async function waitForDownloadLock(lockKey: string, signal?: AbortSignal) {
  const deadline = Date.now() + LOCK_WAIT_MAX_MS;
  while (true) {
    try {
      return await acquireDiskLock(lockKey);
    } catch (err) {
      if ((err as Error).name !== 'DiskLockedError') throw err;
      if (Date.now() >= deadline) {
        throw new DistroFetchError(`Timed out waiting for concurrent distro download lock ${lockKey}`);
      }
      await sleep(LOCK_WAIT_INTERVAL_MS, signal);
    }
  }
}

async function downloadFileVerified(
  url: string,
  destPath: string,
  entry: DistroEntry,
  name: string,
  timeoutMs: number,
  progress: (p: FetchDistroProgress) => void,
  signal?: AbortSignal
): Promise<void> {
  const part = `${destPath}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  let fh: fs.FileHandle | null = null;
  try {
    const res = await openHttpResponse(url, timeoutMs, signal);
    const status = res.statusCode ?? 0;
    if (status < 200 || status >= 300) {
      res.resume();
      throw new DistroFetchError(`GET ${url}: ${status} ${res.statusMessage ?? ''}`.trim());
    }

    fh = await fs.open(part, 'w');
    const hash = crypto.createHash('sha256');
    let loaded = 0;

    progress({
      stage: 'download',
      name,
      file: entry.file,
      url,
      path: destPath,
      loaded,
      total: entry.size,
    });

    const onAbort = () => {
      res.destroy(signal?.reason instanceof Error ? signal.reason : new Error('Aborted'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });

    try {
      for await (const rawChunk of res) {
        const chunk = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk as Uint8Array);
        loaded += chunk.byteLength;
        // Enforce upper bound during streaming so a rogue server cannot fill the host disk.
        if (loaded > entry.size) {
          res.destroy();
          throw new DistroFetchError(
            `${url}: response exceeded declared size ${entry.size} bytes`
          );
        }
        hash.update(chunk);
        await fh.writeFile(chunk);
        progress({
          stage: 'download',
          name,
          file: entry.file,
          url,
          path: destPath,
          loaded,
          total: entry.size,
        });
      }
      await fh.sync();
    } finally {
      signal?.removeEventListener('abort', onAbort);
      await fh.close();
      fh = null;
    }

    const sum = hash.digest('hex');
    if (loaded !== entry.size || sum !== entry.sha256) {
      throw new DistroFetchError(
        `${url}: got ${loaded} bytes with SHA-256 ${sum}, expected ${entry.size} bytes and ${entry.sha256}`
      );
    }

    // Handle has already been fully closed before rename, avoiding Windows EBUSY/EPERM.
    try {
      await fs.rename(part, destPath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      // On Windows, if another process opened an already-valid `destPath` concurrently, reuse it.
      if ((code === 'EPERM' || code === 'EBUSY' || code === 'EACCES') && (await isVerifiedCachedFile(destPath, entry))) {
        await fs.unlink(part).catch(() => {});
        return;
      }
      throw err;
    }

    const st = await fs.stat(destPath, { bigint: true });
    await recordVerified(destPath, st, sum);
  } catch (err) {
    await fh?.close().catch(() => {});
    await fs.unlink(part).catch(() => {});
    throw err;
  }
}

/**
 * Hardened distro image fetcher replacing `unkernel`'s `fetchDistro()`.
 *
 * Fixes upstream pitfalls:
 * - No unhandled `WriteStream` errors or `drain` hangs (uses `fs.promises.FileHandle` exclusively)
 * - Guarantees file handle close before `rename()` to prevent Windows `EBUSY`/`EPERM`
 * - Deduplicates concurrent downloads both in-process and across processes via lockfile
 * - Streams SHA-256 verification instead of synchronous `readFileSync`
 * - Enforces `loaded <= entry.size` mid-stream, per-request timeouts, retries, and `HTTP_PROXY`/`HTTPS_PROXY`
 */
export async function fetchDistroSafe(
  name: string,
  opts: SafeFetchDistroOptions = {}
): Promise<string> {
  if (!/^[a-z0-9]+$/.test(name)) {
    throw new DistroFetchError(`Invalid distro name: ${JSON.stringify(name)}`);
  }
  const progress = opts.onProgress ?? (() => {});
  const timeoutMs = opts.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  const maxRetries = Math.max(0, opts.retries ?? DEFAULT_MAX_RETRIES);

  const custom = opts.releaseUrl ?? process.env.UNKERNEL_RELEASE_URL;
  let base = custom;
  let tag: string;
  if (base) {
    tag = `url-${crypto.createHash('sha256').update(base.replace(/\/*$/, '/')).digest('hex').slice(0, 12)}`;
  } else {
    tag = `v${getUnkernelVersion()}`;
    base = `https://github.com/${RELEASE_REPO}/releases/download/${tag}/`;
  }
  base = base.replace(/\/*$/, '/');

  const dir = path.join(resolveSafeDistroCacheDir(opts.cacheDir), tag);
  const key = `${dir}:${name}`;

  const existingPromise = inProcessDownloads.get(key);
  if (existingPromise) {
    return existingPromise;
  }

  const task = (async () => {
    await fs.mkdir(dir, { recursive: true });
    const lock = await waitForDownloadLock(path.join(dir, `${name}.download`), opts.signal);
    try {
      const indexFile = path.join(dir, 'distros.json');
      let index: DistroIndex | undefined;
      if (!custom) {
        try {
          index = checkIndex(JSON.parse(await fs.readFile(indexFile, 'utf8')), indexFile);
        } catch {
          index = undefined;
        }
      }

      if (index?.distros.some((d) => d.name === name)) {
        progress({ stage: 'index', name, url: base, path: indexFile });
      } else {
        progress({ stage: 'index', name, url: base });
        const indexUrl = new URL('distros.json', base).href;
        try {
          const text = await fetchTextWithTimeout(indexUrl, timeoutMs, opts.signal);
          index = checkIndex(JSON.parse(text), indexUrl);
          await writeAtomicText(indexFile, text).catch(() => {});
        } catch (err) {
          if (opts.signal?.aborted) throw err;
          try {
            index = checkIndex(JSON.parse(await fs.readFile(indexFile, 'utf8')), indexFile);
          } catch {
            if (err instanceof DistroFetchError) throw err;
            throw new DistroFetchError(
              `Cannot fetch distro index ${indexUrl}: ${err instanceof Error ? err.message : String(err)}`,
              { offline: true, cause: err }
            );
          }
        }
      }

      const entry = index.distros.find((d) => d.name === name);
      if (!entry) {
        throw new DistroFetchError(
          `No distro "${name}" in ${base}distros.json (available: ${index.distros.map((d) => d.name).join(', ') || 'none'})`
        );
      }

      const file = path.join(dir, entry.file);
      const url = new URL(entry.file, base).href;

      if (fsSync.existsSync(file)) {
        progress({ stage: 'verify', name, file: entry.file, url, path: file });
        if (await isVerifiedCachedFile(file, entry)) {
          progress({ stage: 'done', name, file: entry.file, url, path: file, cached: true });
          return file;
        }
      }

      let lastErr: unknown;
      for (let attempt = 0; attempt <= maxRetries; attempt++) {
        try {
          await downloadFileVerified(url, file, entry, name, timeoutMs, progress, opts.signal);
          progress({ stage: 'done', name, file: entry.file, url, path: file, cached: false });
          return file;
        } catch (err) {
          lastErr = err;
          if (opts.signal?.aborted) throw err;
          if (attempt < maxRetries) {
            await sleep(500 * (attempt + 1), opts.signal);
          }
        }
      }
      throw lastErr;
    } finally {
      await lock.release();
    }
  })();

  inProcessDownloads.set(key, task);
  try {
    return await task;
  } finally {
    inProcessDownloads.delete(key);
  }
}
