// Node-compatible Buffer built on Uint8Array (/usr/lib/nanocell/js/buffer.js)
import { TextEncoder, TextDecoder } from './web.js';

const _encoder = new TextEncoder();
const _decoder = new TextDecoder();

const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_LOOKUP = new Int8Array(128).fill(-1);
for (let i = 0; i < B64_CHARS.length; i++) {
  B64_LOOKUP[B64_CHARS.charCodeAt(i)] = i;
}

function normalizeEncoding(enc) {
  if (enc === undefined || enc === null || enc === '') return 'utf8';
  const lower = String(enc).toLowerCase();
  switch (lower) {
    case 'utf8':
    case 'utf-8':
      return 'utf8';
    case 'hex':
      return 'hex';
    case 'base64':
      return 'base64';
    case 'base64url':
      return 'base64url';
    case 'latin1':
    case 'binary':
      return 'latin1';
    case 'ascii':
      return 'ascii';
    case 'utf16le':
    case 'utf-16le':
    case 'ucs2':
    case 'ucs-2':
      return 'utf16le';
    default:
      throw new TypeError(`Unknown encoding: ${enc}`);
  }
}

function encodeBase64(bytes, urlSafe) {
  let out = '';
  const len = bytes.length;
  for (let i = 0; i < len; i += 3) {
    const a = bytes[i];
    const b = i + 1 < len ? bytes[i + 1] : 0;
    const c = i + 2 < len ? bytes[i + 2] : 0;
    const n = (a << 16) | (b << 8) | c;
    out += B64_CHARS[(n >> 18) & 63];
    out += B64_CHARS[(n >> 12) & 63];
    out += i + 1 < len ? B64_CHARS[(n >> 6) & 63] : '=';
    out += i + 2 < len ? B64_CHARS[n & 63] : '=';
  }
  if (urlSafe) {
    return out.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  return out;
}

function decodeBase64(str) {
  let clean = String(str).replace(/-/g, '+').replace(/_/g, '/').replace(/[^A-Za-z0-9+/=]/g, '');
  while (clean.length % 4 !== 0) clean += '=';
  const out = [];
  for (let i = 0; i < clean.length; i += 4) {
    const c0 = clean.charCodeAt(i);
    const c1 = clean.charCodeAt(i + 1);
    const c2 = clean.charCodeAt(i + 2);
    const c3 = clean.charCodeAt(i + 3);
    const v0 = c0 < 128 ? B64_LOOKUP[c0] : -1;
    const v1 = c1 < 128 ? B64_LOOKUP[c1] : -1;
    const v2 = c2 === 61 ? -1 : c2 < 128 ? B64_LOOKUP[c2] : -1;
    const v3 = c3 === 61 ? -1 : c3 < 128 ? B64_LOOKUP[c3] : -1;
    if (v0 < 0 || v1 < 0) break;
    const n = (v0 << 18) | (v1 << 12) | ((v2 < 0 ? 0 : v2) << 6) | (v3 < 0 ? 0 : v3);
    out.push((n >> 16) & 0xff);
    if (v2 >= 0) out.push((n >> 8) & 0xff);
    if (v3 >= 0) out.push(n & 0xff);
  }
  return new Uint8Array(out);
}

function encodeHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const h = bytes[i].toString(16);
    out += h.length === 1 ? '0' + h : h;
  }
  return out;
}

function decodeHex(str) {
  const s = String(str);
  const len = Math.floor(s.length / 2);
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    const hi = parseInt(s[i * 2], 16);
    const lo = parseInt(s[i * 2 + 1], 16);
    if (Number.isNaN(hi) || Number.isNaN(lo)) {
      return out.subarray(0, i);
    }
    out[i] = (hi << 4) | lo;
  }
  return out;
}

function stringToBytes(str, encoding) {
  const enc = normalizeEncoding(encoding);
  const s = String(str);
  switch (enc) {
    case 'utf8':
      return _encoder.encode(s);
    case 'hex':
      return decodeHex(s);
    case 'base64':
    case 'base64url':
      return decodeBase64(s);
    case 'latin1':
    case 'ascii': {
      const out = new Uint8Array(s.length);
      for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
      return out;
    }
    case 'utf16le': {
      const out = new Uint8Array(s.length * 2);
      for (let i = 0; i < s.length; i++) {
        const code = s.charCodeAt(i);
        out[i * 2] = code & 0xff;
        out[i * 2 + 1] = (code >> 8) & 0xff;
      }
      return out;
    }
  }
}

function bytesToString(bytes, encoding) {
  const enc = normalizeEncoding(encoding);
  switch (enc) {
    case 'utf8':
      return _decoder.decode(bytes);
    case 'hex':
      return encodeHex(bytes);
    case 'base64':
      return encodeBase64(bytes, false);
    case 'base64url':
      return encodeBase64(bytes, true);
    case 'latin1': {
      let out = '';
      for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
      return out;
    }
    case 'ascii': {
      let out = '';
      for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i] & 0x7f);
      return out;
    }
    case 'utf16le': {
      let out = '';
      for (let i = 0; i + 1 < bytes.length; i += 2) {
        out += String.fromCharCode(bytes[i] | (bytes[i + 1] << 8));
      }
      return out;
    }
  }
}

function wrapBuffer(u8) {
  Object.setPrototypeOf(u8, Buffer.prototype);
  return u8;
}

export class Buffer extends Uint8Array {
  static isBuffer(obj) {
    return obj instanceof Buffer;
  }

  static isEncoding(encoding) {
    if (typeof encoding !== 'string') return false;
    try {
      normalizeEncoding(encoding);
      return true;
    } catch {
      return false;
    }
  }

  static byteLength(input, encoding = 'utf8') {
    if (typeof input === 'string') {
      return stringToBytes(input, encoding).length;
    }
    if (input instanceof ArrayBuffer) return input.byteLength;
    if (ArrayBuffer.isView(input)) return input.byteLength;
    throw new TypeError('The "string" argument must be of type string or an instance of Buffer or ArrayBuffer');
  }

  static from(value, encodingOrOffset, length) {
    if (typeof value === 'string') {
      return wrapBuffer(stringToBytes(value, encodingOrOffset));
    }
    if (value instanceof ArrayBuffer) {
      const offset = Number(encodingOrOffset) || 0;
      const len = length !== undefined ? Number(length) : value.byteLength - offset;
      return wrapBuffer(new Uint8Array(value, offset, len));
    }
    if (ArrayBuffer.isView(value)) {
      const bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
      const copy = new Uint8Array(bytes.length);
      copy.set(bytes);
      return wrapBuffer(copy);
    }
    if (Array.isArray(value)) {
      return wrapBuffer(Uint8Array.from(value, (v) => Number(v) & 0xff));
    }
    if (value && typeof value === 'object') {
      if (value.type === 'Buffer' && Array.isArray(value.data)) {
        return wrapBuffer(Uint8Array.from(value.data, (v) => Number(v) & 0xff));
      }
      if (typeof value.valueOf === 'function') {
        const prim = value.valueOf();
        if (prim !== value) return Buffer.from(prim, encodingOrOffset, length);
      }
      if (typeof value.length === 'number') {
        return wrapBuffer(Uint8Array.from(value, (v) => Number(v) & 0xff));
      }
    }
    throw new TypeError('First argument must be a string, Buffer, ArrayBuffer, Array, or array-like object');
  }

  static alloc(size, fill, encoding) {
    const n = Number(size);
    if (!Number.isFinite(n) || n < 0) throw new RangeError('Invalid buffer size');
    const buf = wrapBuffer(new Uint8Array(Math.floor(n)));
    if (fill !== undefined && buf.length > 0) {
      if (typeof fill === 'number') {
        buf.fill(fill & 0xff);
      } else {
        const fillBytes =
          typeof fill === 'string'
            ? stringToBytes(fill, encoding)
            : ArrayBuffer.isView(fill)
              ? new Uint8Array(fill.buffer, fill.byteOffset, fill.byteLength)
              : null;
        if (fillBytes && fillBytes.length > 0) {
          for (let i = 0; i < buf.length; i++) {
            buf[i] = fillBytes[i % fillBytes.length];
          }
        }
      }
    }
    return buf;
  }

  static allocUnsafe(size) {
    return Buffer.alloc(size);
  }

  static allocUnsafeSlow(size) {
    return Buffer.alloc(size);
  }

  static concat(list, totalLength) {
    if (!Array.isArray(list)) {
      throw new TypeError('The "list" argument must be an instance of Array');
    }
    if (list.length === 0) return Buffer.alloc(0);
    let len = 0;
    for (const item of list) {
      if (!(item instanceof Uint8Array)) {
        throw new TypeError('The "list" elements must be instances of Buffer or Uint8Array');
      }
      len += item.length;
    }
    const targetLen = totalLength !== undefined ? Math.max(0, Math.floor(Number(totalLength))) : len;
    const out = Buffer.alloc(targetLen);
    let offset = 0;
    for (const item of list) {
      if (offset >= targetLen) break;
      const copyLen = Math.min(item.length, targetLen - offset);
      out.set(item.subarray(0, copyLen), offset);
      offset += copyLen;
    }
    return out;
  }

  static compare(a, b) {
    if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) {
      throw new TypeError('Arguments must be Buffer or Uint8Array instances');
    }
    const minLen = Math.min(a.length, b.length);
    for (let i = 0; i < minLen; i++) {
      if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
  }

  toString(encoding = 'utf8', start = 0, end = this.length) {
    const s = Math.max(0, Number(start) || 0);
    const e = end === undefined ? this.length : Math.min(this.length, Number(end));
    if (s >= e) return '';
    return bytesToString(this.subarray(s, e), encoding);
  }

  toJSON() {
    return { type: 'Buffer', data: Array.from(this) };
  }

  equals(other) {
    return Buffer.compare(this, other) === 0;
  }

  compare(target, targetStart = 0, targetEnd = target.length, sourceStart = 0, sourceEnd = this.length) {
    return Buffer.compare(this.subarray(sourceStart, sourceEnd), target.subarray(targetStart, targetEnd));
  }

  copy(target, targetStart = 0, sourceStart = 0, sourceEnd = this.length) {
    const tStart = Math.max(0, Number(targetStart) || 0);
    const sStart = Math.max(0, Number(sourceStart) || 0);
    const sEnd = Math.min(this.length, sourceEnd === undefined ? this.length : Number(sourceEnd));
    if (sStart >= sEnd || tStart >= target.length) return 0;
    const len = Math.min(sEnd - sStart, target.length - tStart);
    target.set(this.subarray(sStart, sStart + len), tStart);
    return len;
  }

  write(string, offset = 0, length, encoding = 'utf8') {
    if (typeof offset === 'string') {
      encoding = offset;
      offset = 0;
      length = this.length;
    } else if (typeof length === 'string') {
      encoding = length;
      length = this.length - offset;
    }
    const off = Math.max(0, Number(offset) || 0);
    const maxLen = Math.min(this.length - off, length === undefined ? this.length - off : Number(length));
    if (maxLen <= 0) return 0;
    const bytes = stringToBytes(string, encoding);
    const written = Math.min(bytes.length, maxLen);
    this.set(bytes.subarray(0, written), off);
    return written;
  }

  subarray(start, end) {
    return wrapBuffer(Uint8Array.prototype.subarray.call(this, start, end));
  }

  slice(start, end) {
    return this.subarray(start, end);
  }

  indexOf(value, byteOffset = 0, encoding = 'utf8') {
    if (typeof byteOffset === 'string') {
      encoding = byteOffset;
      byteOffset = 0;
    }
    const needle =
      typeof value === 'number'
        ? new Uint8Array([value & 0xff])
        : typeof value === 'string'
          ? stringToBytes(value, encoding)
          : value instanceof Uint8Array
            ? value
            : Buffer.from(value);
    if (needle.length === 0) return Math.min(Math.max(0, byteOffset), this.length);
    const start = Math.max(0, byteOffset < 0 ? this.length + byteOffset : byteOffset);
    outer: for (let i = start; i <= this.length - needle.length; i++) {
      for (let j = 0; j < needle.length; j++) {
        if (this[i + j] !== needle[j]) continue outer;
      }
      return i;
    }
    return -1;
  }

  includes(value, byteOffset, encoding) {
    return this.indexOf(value, byteOffset, encoding) !== -1;
  }

  readUInt8(offset = 0) {
    return this[offset];
  }
  readInt8(offset = 0) {
    const v = this[offset];
    return v & 0x80 ? v - 0x100 : v;
  }
  readUInt16BE(offset = 0) {
    return (this[offset] << 8) | this[offset + 1];
  }
  readUInt16LE(offset = 0) {
    return this[offset] | (this[offset + 1] << 8);
  }
  readUInt32BE(offset = 0) {
    return ((this[offset] << 24) | (this[offset + 1] << 16) | (this[offset + 2] << 8) | this[offset + 3]) >>> 0;
  }
  readUInt32LE(offset = 0) {
    return (this[offset] | (this[offset + 1] << 8) | (this[offset + 2] << 16) | (this[offset + 3] << 24)) >>> 0;
  }
  readInt32BE(offset = 0) {
    return (this[offset] << 24) | (this[offset + 1] << 16) | (this[offset + 2] << 8) | this[offset + 3];
  }
  readInt32LE(offset = 0) {
    return this[offset] | (this[offset + 1] << 8) | (this[offset + 2] << 16) | (this[offset + 3] << 24);
  }
  writeUInt8(value, offset = 0) {
    this[offset] = value & 0xff;
    return offset + 1;
  }
  writeInt8(value, offset = 0) {
    this[offset] = value & 0xff;
    return offset + 1;
  }
  writeUInt16BE(value, offset = 0) {
    this[offset] = (value >>> 8) & 0xff;
    this[offset + 1] = value & 0xff;
    return offset + 2;
  }
  writeUInt16LE(value, offset = 0) {
    this[offset] = value & 0xff;
    this[offset + 1] = (value >>> 8) & 0xff;
    return offset + 2;
  }
  writeUInt32BE(value, offset = 0) {
    this[offset] = (value >>> 24) & 0xff;
    this[offset + 1] = (value >>> 16) & 0xff;
    this[offset + 2] = (value >>> 8) & 0xff;
    this[offset + 3] = value & 0xff;
    return offset + 4;
  }
  writeUInt32LE(value, offset = 0) {
    this[offset] = value & 0xff;
    this[offset + 1] = (value >>> 8) & 0xff;
    this[offset + 2] = (value >>> 16) & 0xff;
    this[offset + 3] = (value >>> 24) & 0xff;
    return offset + 4;
  }
  writeInt32BE(value, offset = 0) {
    return this.writeUInt32BE(value >>> 0, offset);
  }
  writeInt32LE(value, offset = 0) {
    return this.writeUInt32LE(value >>> 0, offset);
  }
}

export const kMaxLength = 0x7fffffff;
export const INSPECT_MAX_BYTES = 50;

export default { Buffer, kMaxLength, INSPECT_MAX_BYTES };
