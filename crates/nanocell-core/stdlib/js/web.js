// Web & Fetch API primitives for Nanocell Core Sandbox QuickJS (/usr/lib/nanocell/js/web.js)
const __nativeHttp = globalThis.__nanocell_http_request;

export class TextEncoder {
  constructor() {
    this.encoding = 'utf-8';
  }
  encode(input = '') {
    const str = String(input);
    const out = [];
    for (let i = 0; i < str.length; i++) {
      let code = str.charCodeAt(i);
      if (code < 0x80) {
        out.push(code);
      } else if (code < 0x800) {
        out.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
      } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
        const next = str.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          code = 0x10000 + (((code - 0xd800) << 10) | (next - 0xdc00));
          i++;
          out.push(
            0xf0 | (code >> 18),
            0x80 | ((code >> 12) & 0x3f),
            0x80 | ((code >> 6) & 0x3f),
            0x80 | (code & 0x3f)
          );
        } else {
          out.push(0xef, 0xbf, 0xbd);
        }
      } else {
        out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
      }
    }
    return new Uint8Array(out);
  }
  encodeInto(source, destination) {
    const encoded = this.encode(source);
    const len = Math.min(encoded.length, destination.length);
    destination.set(encoded.subarray(0, len));
    return { read: String(source).length, written: len };
  }
}

export class TextDecoder {
  constructor(label = 'utf-8', options = {}) {
    this.encoding = String(label || 'utf-8').toLowerCase();
    this.fatal = Boolean(options.fatal);
    this.ignoreBOM = Boolean(options.ignoreBOM);
  }
  decode(input) {
    if (input === undefined || input === null) return '';
    let bytes;
    if (input instanceof Uint8Array) {
      bytes = input;
    } else if (input instanceof ArrayBuffer) {
      bytes = new Uint8Array(input);
    } else if (ArrayBuffer.isView(input)) {
      bytes = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    } else {
      throw new TypeError('TextDecoder.decode expects an ArrayBuffer or ArrayBufferView');
    }
    let i = 0;
    if (!this.ignoreBOM && bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
      i = 3;
    }
    let out = '';
    const len = bytes.length;
    while (i < len) {
      const b0 = bytes[i++];
      if (b0 < 0x80) {
        out += String.fromCharCode(b0);
      } else if ((b0 & 0xe0) === 0xc0 && i < len) {
        const b1 = bytes[i++];
        const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
        out += String.fromCharCode(cp);
      } else if ((b0 & 0xf0) === 0xe0 && i + 1 < len) {
        const b1 = bytes[i++];
        const b2 = bytes[i++];
        const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
        out += String.fromCharCode(cp);
      } else if ((b0 & 0xf8) === 0xf0 && i + 2 < len) {
        const b1 = bytes[i++];
        const b2 = bytes[i++];
        const b3 = bytes[i++];
        let cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
        cp -= 0x10000;
        out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
      } else if (this.fatal) {
        throw new TypeError('Invalid UTF-8 byte sequence');
      } else {
        out += '\ufffd';
      }
    }
    return out;
  }
}

const _encoder = new TextEncoder();
const _decoder = new TextDecoder();

export class DOMException extends Error {
  constructor(message = '', name = 'Error') {
    super(message);
    this.name = String(name);
  }
}

const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function btoa(str) {
  const s = String(str);
  let out = '';
  for (let i = 0; i < s.length; i += 3) {
    const a = s.charCodeAt(i);
    const b = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
    const c = i + 2 < s.length ? s.charCodeAt(i + 2) : 0;
    if (a > 0xff || b > 0xff || c > 0xff) {
      throw new DOMException(
        'The string to be encoded contains characters outside of the Latin1 range.',
        'InvalidCharacterError'
      );
    }
    const n = (a << 16) | (b << 8) | c;
    out += B64_CHARS[(n >> 18) & 63];
    out += B64_CHARS[(n >> 12) & 63];
    out += i + 1 < s.length ? B64_CHARS[(n >> 6) & 63] : '=';
    out += i + 2 < s.length ? B64_CHARS[n & 63] : '=';
  }
  return out;
}

export function atob(b64) {
  const s = String(b64).replace(/[\t\n\f\r ]+/g, '');
  if (s.length % 4 === 1) {
    throw new DOMException('Invalid base64 string', 'InvalidCharacterError');
  }
  let out = '';
  for (let i = 0; i < s.length; i += 4) {
    const c0 = B64_CHARS.indexOf(s[i]);
    const c1 = B64_CHARS.indexOf(s[i + 1]);
    const c2 = s[i + 2] === '=' || i + 2 >= s.length ? -1 : B64_CHARS.indexOf(s[i + 2]);
    const c3 = s[i + 3] === '=' || i + 3 >= s.length ? -1 : B64_CHARS.indexOf(s[i + 3]);
    if (
      c0 < 0 ||
      c1 < 0 ||
      (s[i + 2] !== '=' && i + 2 < s.length && c2 < 0) ||
      (s[i + 3] !== '=' && i + 3 < s.length && c3 < 0)
    ) {
      throw new DOMException('Invalid base64 character', 'InvalidCharacterError');
    }
    const n = (c0 << 18) | (c1 << 12) | ((c2 < 0 ? 0 : c2) << 6) | (c3 < 0 ? 0 : c3);
    out += String.fromCharCode((n >> 16) & 0xff);
    if (c2 >= 0) out += String.fromCharCode((n >> 8) & 0xff);
    if (c3 >= 0) out += String.fromCharCode(n & 0xff);
  }
  return out;
}

export class AbortSignal {
  constructor() {
    this.aborted = false;
    this.reason = undefined;
    this.onabort = null;
    this._listeners = [];
    this._timeoutMs = undefined;
  }
  addEventListener(type, fn) {
    if (type === 'abort' && typeof fn === 'function') {
      this._listeners.push(fn);
    }
  }
  removeEventListener(type, fn) {
    if (type === 'abort') {
      this._listeners = this._listeners.filter((l) => l !== fn);
    }
  }
  throwIfAborted() {
    if (this.aborted) {
      throw this.reason;
    }
  }
  _triggerAbort(reason) {
    if (this.aborted) return;
    this.aborted = true;
    this.reason = reason !== undefined ? reason : new DOMException('The operation was aborted.', 'AbortError');
    const evt = { type: 'abort', target: this };
    if (typeof this.onabort === 'function') {
      try {
        this.onabort(evt);
      } catch {}
    }
    for (const fn of this._listeners.slice()) {
      try {
        fn(evt);
      } catch {}
    }
  }
  static abort(reason) {
    const sig = new AbortSignal();
    sig._triggerAbort(reason);
    return sig;
  }
  static timeout(ms) {
    const sig = new AbortSignal();
    const delay = Math.max(0, Number(ms) || 0);
    sig._timeoutMs = delay;
    if (typeof globalThis.setTimeout === 'function') {
      const t = globalThis.setTimeout(() => {
        sig._triggerAbort(new DOMException('The operation timed out.', 'TimeoutError'));
      }, delay);
      if (t && typeof t.unref === 'function') {
        t.unref();
      }
    }
    return sig;
  }
}

export class AbortController {
  constructor() {
    this.signal = new AbortSignal();
  }
  abort(reason) {
    this.signal._triggerAbort(reason);
  }
}

function encodeFormComponent(str) {
  return encodeURIComponent(String(str))
    .replace(/%20/g, '+')
    .replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
}

function decodeFormComponent(str) {
  const s = String(str).replace(/\+/g, ' ');
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

export class URLSearchParams {
  constructor(init = '', _onChange = null) {
    this._entries = [];
    this._onChange = _onChange;
    if (init instanceof URLSearchParams) {
      for (const [k, v] of init._entries) this._entries.push([k, v]);
    } else if (typeof init === 'string') {
      const q = init.startsWith('?') ? init.slice(1) : init;
      if (q.length > 0) {
        for (const part of q.split('&')) {
          if (!part) continue;
          const eq = part.indexOf('=');
          if (eq === -1) {
            this._entries.push([decodeFormComponent(part), '']);
          } else {
            this._entries.push([
              decodeFormComponent(part.slice(0, eq)),
              decodeFormComponent(part.slice(eq + 1)),
            ]);
          }
        }
      }
    } else if (Array.isArray(init)) {
      for (const pair of init) {
        if (!Array.isArray(pair) || pair.length !== 2) {
          throw new TypeError('URLSearchParams sequence entries must be [name, value] pairs');
        }
        this._entries.push([String(pair[0]), String(pair[1])]);
      }
    } else if (init && typeof init === 'object') {
      for (const key of Object.keys(init)) {
        const val = init[key];
        if (val === undefined) continue;
        if (Array.isArray(val)) {
          for (const item of val) this._entries.push([String(key), String(item)]);
        } else {
          this._entries.push([String(key), String(val)]);
        }
      }
    }
  }
  _notify() {
    if (typeof this._onChange === 'function') this._onChange();
  }
  get size() {
    return this._entries.length;
  }
  append(name, value) {
    this._entries.push([String(name), String(value)]);
    this._notify();
  }
  delete(name, value) {
    const k = String(name);
    const hasVal = value !== undefined;
    const v = hasVal ? String(value) : '';
    this._entries = this._entries.filter(([ek, ev]) => ek !== k || (hasVal && ev !== v));
    this._notify();
  }
  get(name) {
    const k = String(name);
    for (const [ek, ev] of this._entries) {
      if (ek === k) return ev;
    }
    return null;
  }
  getAll(name) {
    const k = String(name);
    const res = [];
    for (const [ek, ev] of this._entries) {
      if (ek === k) res.push(ev);
    }
    return res;
  }
  has(name, value) {
    const k = String(name);
    const hasVal = value !== undefined;
    const v = hasVal ? String(value) : '';
    return this._entries.some(([ek, ev]) => ek === k && (!hasVal || ev === v));
  }
  set(name, value) {
    const k = String(name);
    const v = String(value);
    let found = false;
    const next = [];
    for (const [ek, ev] of this._entries) {
      if (ek === k) {
        if (!found) {
          next.push([k, v]);
          found = true;
        }
      } else {
        next.push([ek, ev]);
      }
    }
    if (!found) next.push([k, v]);
    this._entries = next;
    this._notify();
  }
  sort() {
    this._entries.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    this._notify();
  }
  entries() {
    return this._entries.map((e) => [e[0], e[1]])[Symbol.iterator]();
  }
  keys() {
    return this._entries.map((e) => e[0])[Symbol.iterator]();
  }
  values() {
    return this._entries.map((e) => e[1])[Symbol.iterator]();
  }
  forEach(cb, thisArg) {
    for (const [k, v] of this._entries) cb.call(thisArg, v, k, this);
  }
  [Symbol.iterator]() {
    return this.entries();
  }
  toString() {
    return this._entries.map(([k, v]) => `${encodeFormComponent(k)}=${encodeFormComponent(v)}`).join('&');
  }
}

function normalizeDotSegments(path) {
  const out = [];
  const parts = path.split('/');
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i];
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      out.pop();
    } else {
      out.push(seg);
    }
  }
  const trailing = path.endsWith('/') || path.endsWith('/.') || path.endsWith('/..');
  let res = '/' + out.join('/');
  if (trailing && res !== '/') res += '/';
  return res;
}

function parseAbsoluteUrl(raw) {
  const m = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/.exec(raw);
  if (!m) return null;
  const protocol = m[1].toLowerCase() + ':';
  let authority = m[2];
  let username = '';
  let password = '';
  const atIdx = authority.lastIndexOf('@');
  if (atIdx !== -1) {
    const userinfo = authority.slice(0, atIdx);
    authority = authority.slice(atIdx + 1);
    const colonIdx = userinfo.indexOf(':');
    if (colonIdx !== -1) {
      username = userinfo.slice(0, colonIdx);
      password = userinfo.slice(colonIdx + 1);
    } else {
      username = userinfo;
    }
  }
  let hostname = '';
  let port = '';
  if (authority.startsWith('[')) {
    const endBracket = authority.indexOf(']');
    if (endBracket === -1) return null;
    hostname = authority.slice(0, endBracket + 1).toLowerCase();
    if (authority[endBracket + 1] === ':') {
      port = authority.slice(endBracket + 2);
    }
  } else {
    const colonIdx = authority.lastIndexOf(':');
    if (colonIdx !== -1) {
      hostname = authority.slice(0, colonIdx).toLowerCase();
      port = authority.slice(colonIdx + 1);
    } else {
      hostname = authority.toLowerCase();
    }
  }
  if (!hostname && protocol !== 'file:') return null;
  if ((protocol === 'http:' && port === '80') || (protocol === 'https:' && port === '443')) {
    port = '';
  }
  const pathname = normalizeDotSegments(m[3] || '/');
  const search = m[4] && m[4] !== '?' ? m[4] : '';
  const hash = m[5] && m[5] !== '#' ? m[5] : '';
  return { protocol, username, password, hostname, port, pathname, search, hash };
}

export class URL {
  constructor(input, base) {
    const raw = String(input).trim();
    let parsed = parseAbsoluteUrl(raw);
    if (!parsed && base !== undefined) {
      const b = base instanceof URL ? base : new URL(String(base));
      if (raw.startsWith('//')) {
        parsed = parseAbsoluteUrl(b.protocol + raw);
      } else if (raw.startsWith('/')) {
        parsed = parseAbsoluteUrl(b.origin + raw);
      } else if (raw.startsWith('?')) {
        parsed = parseAbsoluteUrl(b.origin + b.pathname + raw);
      } else if (raw.startsWith('#')) {
        parsed = parseAbsoluteUrl(b.origin + b.pathname + b.search + raw);
      } else {
        const dir = b.pathname.slice(0, b.pathname.lastIndexOf('/') + 1);
        parsed = parseAbsoluteUrl(b.origin + dir + raw);
      }
    }
    if (!parsed) {
      throw new TypeError(`Invalid URL: ${raw}`);
    }
    this.protocol = parsed.protocol;
    this.username = parsed.username;
    this.password = parsed.password;
    this.hostname = parsed.hostname;
    this.port = parsed.port;
    this.pathname = parsed.pathname;
    this._search = parsed.search;
    this.hash = parsed.hash;
    this.searchParams = new URLSearchParams(this._search, () => {
      const qs = this.searchParams.toString();
      this._search = qs ? '?' + qs : '';
    });
  }
  get host() {
    return this.port ? `${this.hostname}:${this.port}` : this.hostname;
  }
  set host(v) {
    const s = String(v);
    const idx = s.lastIndexOf(':');
    if (idx !== -1 && !s.endsWith(']')) {
      this.hostname = s.slice(0, idx);
      this.port = s.slice(idx + 1);
    } else {
      this.hostname = s;
      this.port = '';
    }
  }
  get origin() {
    return this.protocol === 'file:' ? 'null' : `${this.protocol}//${this.host}`;
  }
  get search() {
    return this._search;
  }
  set search(v) {
    const s = String(v || '');
    this._search = s ? (s.startsWith('?') ? s : '?' + s) : '';
    const next = new URLSearchParams(this._search);
    this.searchParams._entries = next._entries;
  }
  get href() {
    const auth = this.username ? (this.password ? `${this.username}:${this.password}@` : `${this.username}@`) : '';
    return `${this.protocol}//${auth}${this.host}${this.pathname}${this._search}${this.hash}`;
  }
  toString() {
    return this.href;
  }
  toJSON() {
    return this.href;
  }
  static canParse(input, base) {
    try {
      new URL(input, base);
      return true;
    } catch {
      return false;
    }
  }
}

export class Headers {
  constructor(init) {
    this._map = new Map();
    this._setCookies = [];
    if (init instanceof Headers) {
      for (const [k, v] of init._map.entries()) this._map.set(k, v);
      this._setCookies = init._setCookies.slice();
    } else if (Array.isArray(init)) {
      for (const pair of init) {
        if (Array.isArray(pair) && pair.length >= 2) {
          this.append(pair[0], pair[1]);
        }
      }
    } else if (init && typeof init === 'object') {
      for (const key of Object.keys(init)) {
        const val = init[key];
        if (val === undefined || val === null) continue;
        if (Array.isArray(val)) {
          for (const item of val) this.append(key, item);
        } else {
          this.append(key, val);
        }
      }
    }
  }
  append(name, value) {
    const k = String(name).trim().toLowerCase();
    const v = String(value).trim();
    if (k === 'set-cookie') {
      this._setCookies.push(v);
    }
    if (this._map.has(k)) {
      this._map.set(k, this._map.get(k) + ', ' + v);
    } else {
      this._map.set(k, v);
    }
  }
  delete(name) {
    const k = String(name).trim().toLowerCase();
    this._map.delete(k);
    if (k === 'set-cookie') this._setCookies = [];
  }
  get(name) {
    const k = String(name).trim().toLowerCase();
    return this._map.has(k) ? this._map.get(k) : null;
  }
  getSetCookie() {
    return this._setCookies.slice();
  }
  has(name) {
    return this._map.has(String(name).trim().toLowerCase());
  }
  set(name, value) {
    const k = String(name).trim().toLowerCase();
    const v = String(value).trim();
    this._map.set(k, v);
    if (k === 'set-cookie') this._setCookies = [v];
  }
  entries() {
    return this._map.entries();
  }
  keys() {
    return this._map.keys();
  }
  values() {
    return this._map.values();
  }
  forEach(cb, thisArg) {
    for (const [k, v] of this._map.entries()) cb.call(thisArg, v, k, this);
  }
  [Symbol.iterator]() {
    return this._map.entries();
  }
  _toPairs() {
    const pairs = [];
    for (const [k, v] of this._map.entries()) {
      if (k === 'set-cookie' && this._setCookies.length > 0) {
        for (const c of this._setCookies) pairs.push([k, c]);
      } else {
        pairs.push([k, v]);
      }
    }
    return pairs;
  }
  _toPlainObject() {
    const obj = {};
    for (const [k, v] of this._map.entries()) obj[k] = v;
    return obj;
  }
}

export function bodyToBytes(body, headers) {
  if (body === undefined || body === null) return new Uint8Array(0);
  if (body instanceof Uint8Array) return body;
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  if (ArrayBuffer.isView(body)) {
    return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
  }
  if (body instanceof URLSearchParams) {
    if (headers && !headers.has('content-type')) {
      headers.set('content-type', 'application/x-www-form-urlencoded;charset=UTF-8');
    }
    return _encoder.encode(body.toString());
  }
  if (typeof body === 'string') {
    if (headers && !headers.has('content-type')) {
      headers.set('content-type', 'text/plain;charset=UTF-8');
    }
    return _encoder.encode(body);
  }
  return _encoder.encode(String(body));
}

export class Request {
  constructor(input, init = {}) {
    if (input instanceof Request) {
      this.url = input.url;
      this.method = (init.method || input.method || 'GET').toUpperCase();
      this.headers = new Headers(init.headers !== undefined ? init.headers : input.headers);
      this.redirect = init.redirect || input.redirect || 'follow';
      this.signal = init.signal !== undefined ? init.signal : input.signal;
      this._bodyBytes =
        init.body !== undefined ? bodyToBytes(init.body, this.headers) : input._bodyBytes.slice();
    } else {
      this.url = input instanceof URL ? input.href : String(input);
      this.method = (init.method || 'GET').toUpperCase();
      this.headers = new Headers(init.headers);
      this.redirect = init.redirect || 'follow';
      this.signal = init.signal || null;
      this._bodyBytes = bodyToBytes(init.body, this.headers);
    }
    this.bodyUsed = false;
  }
  clone() {
    return new Request(this);
  }
  async arrayBuffer() {
    this.bodyUsed = true;
    return this._bodyBytes.slice().buffer;
  }
  async bytes() {
    this.bodyUsed = true;
    return this._bodyBytes.slice();
  }
  async text() {
    this.bodyUsed = true;
    return _decoder.decode(this._bodyBytes);
  }
  async json() {
    return JSON.parse(await this.text());
  }
}

export class Response {
  constructor(body = null, init = {}) {
    this.status = init.status !== undefined ? Number(init.status) : 200;
    this.statusText = init.statusText !== undefined ? String(init.statusText) : '';
    this.ok = this.status >= 200 && this.status < 300;
    this.headers = new Headers(init.headers);
    this.url = init.url ? String(init.url) : '';
    this.redirected = Boolean(init.redirected);
    this.type = 'basic';
    this.bodyUsed = false;
    this._bodyBytes = bodyToBytes(body, null);
  }
  clone() {
    if (this.bodyUsed) throw new TypeError('Response body is already used');
    return new Response(this._bodyBytes.slice(), {
      status: this.status,
      statusText: this.statusText,
      headers: this.headers,
      url: this.url,
      redirected: this.redirected,
    });
  }
  async arrayBuffer() {
    if (this.bodyUsed) throw new TypeError('Response body is already used');
    this.bodyUsed = true;
    return this._bodyBytes.slice().buffer;
  }
  async bytes() {
    if (this.bodyUsed) throw new TypeError('Response body is already used');
    this.bodyUsed = true;
    return this._bodyBytes.slice();
  }
  async text() {
    if (this.bodyUsed) throw new TypeError('Response body is already used');
    this.bodyUsed = true;
    return _decoder.decode(this._bodyBytes);
  }
  async json() {
    return JSON.parse(await this.text());
  }
  static json(data, init = {}) {
    const headers = new Headers(init.headers);
    if (!headers.has('content-type')) headers.set('content-type', 'application/json');
    return new Response(JSON.stringify(data), { ...init, headers });
  }
  static redirect(url, status = 302) {
    return new Response(null, { status, headers: { location: String(url) } });
  }
}

export async function fetch(input, init = {}) {
  if (typeof __nativeHttp !== 'function') {
    throw new TypeError('fetch is not available in this runtime');
  }
  const req = input instanceof Request && Object.keys(init).length === 0 ? input : new Request(input, init);
  if (req.signal && req.signal.aborted) {
    throw req.signal.reason || new DOMException('The operation was aborted.', 'AbortError');
  }

  const redirectMode = req.redirect || 'follow';
  let timeoutMs = init.timeout !== undefined ? Number(init.timeout) : undefined;
  if (req.signal && typeof req.signal._timeoutMs === 'number') {
    timeoutMs = timeoutMs !== undefined ? Math.min(timeoutMs, req.signal._timeoutMs) : req.signal._timeoutMs;
  }

  const reqMeta = {
    method: req.method,
    url: req.url,
    headers: req.headers._toPairs(),
    timeoutMs: timeoutMs !== undefined && timeoutMs > 0 ? Math.floor(timeoutMs) : undefined,
    followRedirects: redirectMode === 'follow',
    maxRedirects: init._maxRedirects !== undefined ? Number(init._maxRedirects) : 20,
    decompress: init._decompress !== undefined ? Boolean(init._decompress) : true,
  };

  let raw;
  try {
    raw = await __nativeHttp(JSON.stringify(reqMeta), req._bodyBytes);
  } catch (err) {
    if (err && err.kind === 'aborted') {
      throw new DOMException(err.message || 'The operation was aborted.', 'AbortError');
    }
    const te = new TypeError(err && err.message ? err.message : String(err));
    if (err && err.kind) te.code = err.kind;
    throw te;
  }

  if (req.signal && req.signal.aborted) {
    throw req.signal.reason || new DOMException('The operation was aborted.', 'AbortError');
  }

  const headers = new Headers(raw.headers || []);
  if (redirectMode === 'error' && raw.status >= 300 && raw.status < 400 && headers.has('location')) {
    throw new TypeError(`Failed to fetch '${req.url}': redirect mode is set to 'error'`);
  }

  return new Response(raw.body || new Uint8Array(0), {
    status: raw.status,
    statusText: raw.statusText || '',
    headers,
    url: raw.url || req.url,
    redirected: Boolean(raw.redirected),
  });
}

export const crypto = {
  getRandomValues(typedArray) {
    if (!ArrayBuffer.isView(typedArray) || typedArray instanceof DataView) {
      throw new TypeError('getRandomValues expects an integer TypedArray');
    }
    const byteLen = typedArray.byteLength;
    if (byteLen > 65536) {
      throw new DOMException('Quota exceeded (max 65536 bytes)', 'QuotaExceededError');
    }
    const nativeRand = globalThis.__nanocell_random_bytes;
    const src =
      typeof nativeRand === 'function'
        ? nativeRand(byteLen)
        : Uint8Array.from({ length: byteLen }, () => Math.floor(Math.random() * 256));
    new Uint8Array(typedArray.buffer, typedArray.byteOffset, byteLen).set(src);
    return typedArray;
  },
  randomUUID() {
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex = '';
    for (let i = 0; i < 16; i++) {
      const h = b[i].toString(16);
      hex += h.length === 1 ? '0' + h : h;
    }
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  },
};

export default {
  TextEncoder,
  TextDecoder,
  btoa,
  atob,
  DOMException,
  AbortSignal,
  AbortController,
  URLSearchParams,
  URL,
  Headers,
  Request,
  Response,
  fetch,
  crypto,
};
