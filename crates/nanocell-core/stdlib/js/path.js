// Node-compatible POSIX path module (/usr/lib/nanocell/js/path.js)

export const sep = '/';
export const delimiter = ':';

function assertPath(p) {
  if (typeof p !== 'string') {
    throw new TypeError(`The "path" argument must be of type string. Received ${typeof p}`);
  }
}

function normalizeStringPosix(path, allowAboveRoot) {
  let res = '';
  let lastSegmentLength = 0;
  let lastSlash = -1;
  let dots = 0;
  let code = 0;
  for (let i = 0; i <= path.length; ++i) {
    if (i < path.length) code = path.charCodeAt(i);
    else if (code === 47) break;
    else code = 47;

    if (code === 47) {
      if (lastSlash === i - 1 || dots === 1) {
        // NOOP
      } else if (dots === 2) {
        if (
          res.length < 2 ||
          lastSegmentLength !== 2 ||
          res.charCodeAt(res.length - 1) !== 46 ||
          res.charCodeAt(res.length - 2) !== 46
        ) {
          if (res.length > 2) {
            const lastSlashIndex = res.lastIndexOf('/');
            if (lastSlashIndex === -1) {
              res = '';
              lastSegmentLength = 0;
            } else {
              res = res.slice(0, lastSlashIndex);
              lastSegmentLength = res.length - 1 - res.lastIndexOf('/');
            }
            lastSlash = i;
            dots = 0;
            continue;
          } else if (res.length !== 0) {
            res = '';
            lastSegmentLength = 0;
            lastSlash = i;
            dots = 0;
            continue;
          }
        }
        if (allowAboveRoot) {
          res += res.length > 0 ? '/..' : '..';
          lastSegmentLength = 2;
        }
      } else {
        if (res.length > 0) res += '/' + path.slice(lastSlash + 1, i);
        else res = path.slice(lastSlash + 1, i);
        lastSegmentLength = i - lastSlash - 1;
      }
      lastSlash = i;
      dots = 0;
    } else if (code === 46 && dots !== -1) {
      ++dots;
    } else {
      dots = -1;
    }
  }
  return res;
}

export function isAbsolute(p) {
  assertPath(p);
  return p.length > 0 && p.charCodeAt(0) === 47;
}

export function normalize(p) {
  assertPath(p);
  if (p.length === 0) return '.';
  const isAbs = p.charCodeAt(0) === 47;
  const trailingSeparator = p.charCodeAt(p.length - 1) === 47;
  let res = normalizeStringPosix(p, !isAbs);
  if (res.length === 0) {
    if (isAbs) return '/';
    return trailingSeparator ? './' : '.';
  }
  if (trailingSeparator) res += '/';
  return isAbs ? '/' + res : res;
}

export function join(...args) {
  if (args.length === 0) return '.';
  let joined;
  for (let i = 0; i < args.length; ++i) {
    const arg = args[i];
    assertPath(arg);
    if (arg.length > 0) {
      joined = joined === undefined ? arg : `${joined}/${arg}`;
    }
  }
  if (joined === undefined) return '.';
  return normalize(joined);
}

export function resolve(...args) {
  let resolvedPath = '';
  let resolvedAbsolute = false;
  for (let i = args.length - 1; i >= -1 && !resolvedAbsolute; i--) {
    const p =
      i >= 0
        ? args[i]
        : typeof globalThis.process?.cwd === 'function'
          ? globalThis.process.cwd()
          : globalThis.cwd || '/';
    assertPath(p);
    if (p.length === 0) continue;
    resolvedPath = `${p}/${resolvedPath}`;
    resolvedAbsolute = p.charCodeAt(0) === 47;
  }
  resolvedPath = normalizeStringPosix(resolvedPath, !resolvedAbsolute);
  if (resolvedAbsolute) return `/${resolvedPath}`;
  return resolvedPath.length > 0 ? resolvedPath : '.';
}

export function relative(from, to) {
  assertPath(from);
  assertPath(to);
  if (from === to) return '';
  const f = resolve(from);
  const t = resolve(to);
  if (f === t) return '';
  const fromParts = f.split('/').filter(Boolean);
  const toParts = t.split('/').filter(Boolean);
  let common = 0;
  while (common < fromParts.length && common < toParts.length && fromParts[common] === toParts[common]) {
    common++;
  }
  const ups = Array.from({ length: fromParts.length - common }, () => '..');
  return ups.concat(toParts.slice(common)).join('/');
}

export function dirname(p) {
  assertPath(p);
  if (p.length === 0) return '.';
  const hasRoot = p.charCodeAt(0) === 47;
  let end = -1;
  let matchedSlash = true;
  for (let i = p.length - 1; i >= 1; --i) {
    if (p.charCodeAt(i) === 47) {
      if (!matchedSlash) {
        end = i;
        break;
      }
    } else {
      matchedSlash = false;
    }
  }
  if (end === -1) return hasRoot ? '/' : '.';
  if (hasRoot && end === 1) return '//';
  return p.slice(0, end);
}

export function basename(p, suffix) {
  assertPath(p);
  if (suffix !== undefined && typeof suffix !== 'string') {
    throw new TypeError('The "suffix" argument must be of type string');
  }
  let end = p.length;
  while (end > 0 && p.charCodeAt(end - 1) === 47) end--;
  if (end === 0) return '';
  let start = end;
  while (start > 0 && p.charCodeAt(start - 1) !== 47) start--;
  let base = p.slice(start, end);
  if (suffix && base.endsWith(suffix) && base.length >= suffix.length) {
    base = base.slice(0, base.length - suffix.length);
  }
  return base;
}

export function extname(p) {
  assertPath(p);
  const base = basename(p);
  const dot = base.lastIndexOf('.');
  if (dot <= 0) return '';
  return base.slice(dot);
}

export function parse(p) {
  assertPath(p);
  const root = isAbsolute(p) ? '/' : '';
  const dir = p.length === 0 ? '' : dirname(p);
  const base = basename(p);
  const ext = extname(p);
  const name = ext ? base.slice(0, base.length - ext.length) : base;
  return { root, dir: dir === '.' && !p.startsWith('.') ? '' : dir, base, ext, name };
}

export function format(pathObject) {
  if (!pathObject || typeof pathObject !== 'object') {
    throw new TypeError('The "pathObject" argument must be of type object');
  }
  const dir = pathObject.dir || pathObject.root || '';
  const base = pathObject.base || `${pathObject.name || ''}${pathObject.ext || ''}`;
  if (!dir) return base;
  return dir === pathObject.root ? `${dir}${base}` : `${dir}/${base}`;
}

export function toNamespacedPath(p) {
  return p;
}

export const posix = {
  sep,
  delimiter,
  isAbsolute,
  normalize,
  join,
  resolve,
  relative,
  dirname,
  basename,
  extname,
  parse,
  format,
  toNamespacedPath,
};
posix.posix = posix;

export default posix;
