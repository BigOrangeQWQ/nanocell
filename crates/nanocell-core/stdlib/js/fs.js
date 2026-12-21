// Node-compatible fs module bridged onto PolicyVfs-backed sandbox fs (/usr/lib/nanocell/js/fs.js)
import { Buffer } from './buffer.js';

function rawFs() {
  return globalThis.fs;
}

function normalizePathArg(p) {
  if (p && typeof p === 'object' && p.protocol === 'file:' && typeof p.pathname === 'string') {
    return decodeURIComponent(p.pathname);
  }
  return String(p);
}

function wrapStat(st) {
  return {
    ...st,
    isFile: () => st.type === 'file',
    isDirectory: () => st.type === 'dir',
    isSymbolicLink: () => st.type === 'symlink',
    isBlockDevice: () => false,
    isCharacterDevice: () => false,
    isFIFO: () => false,
    isSocket: () => false,
    atime: new Date(st.atimeMs || 0),
    mtime: new Date(st.mtimeMs || 0),
    ctime: new Date(st.ctimeMs || 0),
    birthtime: new Date(st.ctimeMs || 0),
    birthtimeMs: st.ctimeMs || 0,
  };
}

function wrapDirent(e) {
  return {
    name: e.name,
    isFile: () => e.type === 'file',
    isDirectory: () => e.type === 'dir',
    isSymbolicLink: () => e.type === 'symlink',
    isBlockDevice: () => false,
    isCharacterDevice: () => false,
    isFIFO: () => false,
    isSocket: () => false,
  };
}

export const constants = {
  F_OK: 0,
  R_OK: 4,
  W_OK: 2,
  X_OK: 1,
  COPYFILE_EXCL: 1,
};

export function readFileSync(path, options) {
  const p = normalizePathArg(path);
  const enc = typeof options === 'string' ? options : options && options.encoding;
  const bytes = rawFs().readBytes(p);
  const buf = Buffer.from(bytes);
  return enc ? buf.toString(enc) : buf;
}

export function writeFileSync(path, data, options) {
  const p = normalizePathArg(path);
  const enc = typeof options === 'string' ? options : options && options.encoding;
  if (typeof data === 'string') {
    if (enc && enc.toLowerCase() !== 'utf8' && enc.toLowerCase() !== 'utf-8') {
      rawFs().writeFile(p, Buffer.from(data, enc));
    } else {
      rawFs().writeFile(p, data);
    }
  } else if (ArrayBuffer.isView(data)) {
    rawFs().writeFile(p, new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
  } else if (data instanceof ArrayBuffer) {
    rawFs().writeFile(p, new Uint8Array(data));
  } else {
    rawFs().writeFile(p, String(data));
  }
}

export function appendFileSync(path, data, options) {
  const p = normalizePathArg(path);
  const enc = typeof options === 'string' ? options : options && options.encoding;
  if (typeof data === 'string') {
    if (enc && enc.toLowerCase() !== 'utf8' && enc.toLowerCase() !== 'utf-8') {
      rawFs().appendFile(p, Buffer.from(data, enc));
    } else {
      rawFs().appendFile(p, data);
    }
  } else if (ArrayBuffer.isView(data)) {
    rawFs().appendFile(p, new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
  } else if (data instanceof ArrayBuffer) {
    rawFs().appendFile(p, new Uint8Array(data));
  } else {
    rawFs().appendFile(p, String(data));
  }
}

export function existsSync(path) {
  try {
    return Boolean(rawFs().exists(normalizePathArg(path)));
  } catch {
    return false;
  }
}

export function statSync(path) {
  return wrapStat(rawFs().stat(normalizePathArg(path)));
}

export function lstatSync(path) {
  return wrapStat(rawFs().lstat(normalizePathArg(path)));
}

export function readdirSync(path, options) {
  const p = normalizePathArg(path);
  const withFileTypes = Boolean(options && typeof options === 'object' && options.withFileTypes);
  if (withFileTypes) {
    return rawFs().readdirEntries(p).map(wrapDirent);
  }
  return rawFs().readdir(p);
}

export function mkdirSync(path, options) {
  const p = normalizePathArg(path);
  const recursive = Boolean(options && typeof options === 'object' && options.recursive);
  rawFs().mkdir(p, { recursive });
}

export function rmSync(path, options) {
  const p = normalizePathArg(path);
  const recursive = Boolean(options && typeof options === 'object' && options.recursive);
  const force = Boolean(options && typeof options === 'object' && options.force);
  rawFs().rm(p, { recursive, force });
}

export function unlinkSync(path) {
  rawFs().rm(normalizePathArg(path), { recursive: false, force: false });
}

export function rmdirSync(path, options) {
  const recursive = Boolean(options && typeof options === 'object' && options.recursive);
  rawFs().rm(normalizePathArg(path), { recursive, force: false });
}

export function renameSync(oldPath, newPath) {
  rawFs().rename(normalizePathArg(oldPath), normalizePathArg(newPath));
}

export function symlinkSync(target, path) {
  rawFs().symlink(normalizePathArg(target), normalizePathArg(path));
}

export function readlinkSync(path) {
  return rawFs().readlink(normalizePathArg(path));
}

export function copyFileSync(src, dest) {
  const bytes = rawFs().readBytes(normalizePathArg(src));
  rawFs().writeFile(normalizePathArg(dest), bytes);
}

export function accessSync(path) {
  statSync(path);
}

export const promises = {
  async readFile(path, options) {
    return readFileSync(path, options);
  },
  async writeFile(path, data, options) {
    writeFileSync(path, data, options);
  },
  async appendFile(path, data, options) {
    appendFileSync(path, data, options);
  },
  async stat(path) {
    return statSync(path);
  },
  async lstat(path) {
    return lstatSync(path);
  },
  async readdir(path, options) {
    return readdirSync(path, options);
  },
  async mkdir(path, options) {
    mkdirSync(path, options);
  },
  async rm(path, options) {
    rmSync(path, options);
  },
  async unlink(path) {
    unlinkSync(path);
  },
  async rmdir(path, options) {
    rmdirSync(path, options);
  },
  async rename(oldPath, newPath) {
    renameSync(oldPath, newPath);
  },
  async symlink(target, path) {
    symlinkSync(target, path);
  },
  async readlink(path) {
    return readlinkSync(path);
  },
  async copyFile(src, dest) {
    copyFileSync(src, dest);
  },
  async access(path) {
    accessSync(path);
  },
  constants,
};

export default {
  constants,
  readFileSync,
  writeFileSync,
  appendFileSync,
  existsSync,
  statSync,
  lstatSync,
  readdirSync,
  mkdirSync,
  rmSync,
  unlinkSync,
  rmdirSync,
  renameSync,
  symlinkSync,
  readlinkSync,
  copyFileSync,
  accessSync,
  promises,
};
