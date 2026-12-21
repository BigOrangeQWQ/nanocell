(function () {
  'use strict';

  const __nativeHttp = globalThis.__nanocell_http_request;
  if (typeof __nativeHttp !== 'function') return;
  try {
    Object.defineProperty(globalThis, '__nanocell_http_request', {
      value: __nativeHttp,
      writable: false,
      enumerable: false,
      configurable: false,
    });
  } catch (_) {}

  // ==================== UTF-8 TextEncoder / TextDecoder ====================
  class TextEncoder {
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
  }

  class TextDecoder {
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

  // ==================== Base64 btoa / atob ====================
  const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function btoaImpl(str) {
    const s = String(str);
    let out = '';
    for (let i = 0; i < s.length; i += 3) {
      const a = s.charCodeAt(i);
      const b = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      const c = i + 2 < s.length ? s.charCodeAt(i + 2) : 0;
      if (a > 0xff || b > 0xff || c > 0xff) {
        throw new DOMException('The string to be encoded contains characters outside of the Latin1 range.', 'InvalidCharacterError');
      }
      const n = (a << 16) | (b << 8) | c;
      out += B64_CHARS[(n >> 18) & 63];
      out += B64_CHARS[(n >> 12) & 63];
      out += i + 1 < s.length ? B64_CHARS[(n >> 6) & 63] : '=';
      out += i + 2 < s.length ? B64_CHARS[n & 63] : '=';
    }
    return out;
  }

  function atobImpl(b64) {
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
      if (c0 < 0 || c1 < 0 || (s[i + 2] !== '=' && i + 2 < s.length && c2 < 0) || (s[i + 3] !== '=' && i + 3 < s.length && c3 < 0)) {
        throw new DOMException('Invalid base64 character', 'InvalidCharacterError');
      }
      const n = (c0 << 18) | (c1 << 12) | ((c2 < 0 ? 0 : c2) << 6) | (c3 < 0 ? 0 : c3);
      out += String.fromCharCode((n >> 16) & 0xff);
      if (c2 >= 0) out += String.fromCharCode((n >> 8) & 0xff);
      if (c3 >= 0) out += String.fromCharCode(n & 0xff);
    }
    return out;
  }

  // ==================== DOMException / AbortController ====================
  class DOMException extends Error {
    constructor(message = '', name = 'Error') {
      super(message);
      this.name = String(name);
    }
  }

  class AbortSignal {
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
        try { this.onabort(evt); } catch (_) {}
      }
      for (const fn of this._listeners.slice()) {
        try { fn(evt); } catch (_) {}
      }
    }
    static abort(reason) {
      const sig = new AbortSignal();
      sig._triggerAbort(reason);
      return sig;
    }
    static timeout(ms) {
      const sig = new AbortSignal();
      sig._timeoutMs = Math.max(0, Number(ms) || 0);
      return sig;
    }
  }

  class AbortController {
    constructor() {
      this.signal = new AbortSignal();
    }
    abort(reason) {
      this.signal._triggerAbort(reason);
    }
  }

  // ==================== URLSearchParams & URL ====================
  function encodeFormComponent(str) {
    return encodeURIComponent(String(str)).replace(/%20/g, '+').replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
  }
  function decodeFormComponent(str) {
    const s = String(str).replace(/\+/g, ' ');
    try {
      return decodeURIComponent(s);
    } catch (_) {
      return s;
    }
  }

  class URLSearchParams {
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
              this._entries.push([decodeFormComponent(part.slice(0, eq)), decodeFormComponent(part.slice(eq + 1))]);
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
    if (!hostname) return null;
    if ((protocol === 'http:' && port === '80') || (protocol === 'https:' && port === '443')) {
      port = '';
    }
    const pathname = normalizeDotSegments(m[3] || '/');
    const search = m[4] && m[4] !== '?' ? m[4] : '';
    const hash = m[5] && m[5] !== '#' ? m[5] : '';
    return { protocol, username, password, hostname, port, pathname, search, hash };
  }

  class URL {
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
      return `${this.protocol}//${this.host}`;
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
      } catch (_) {
        return false;
      }
    }
  }

  // ==================== Headers ====================
  class Headers {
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

  function bodyToBytes(body, headers) {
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

  // ==================== Request & Response ====================
  class Request {
    constructor(input, init = {}) {
      if (input instanceof Request) {
        this.url = input.url;
        this.method = (init.method || input.method || 'GET').toUpperCase();
        this.headers = new Headers(init.headers !== undefined ? init.headers : input.headers);
        this.redirect = init.redirect || input.redirect || 'follow';
        this.signal = init.signal !== undefined ? init.signal : input.signal;
        this._bodyBytes = init.body !== undefined ? bodyToBytes(init.body, this.headers) : input._bodyBytes.slice();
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

  class Response {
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

  // ==================== fetch() ====================
  async function fetchImpl(input, init = {}) {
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

  // ==================== axios ====================
  class AxiosError extends Error {
    constructor(message, code, config, request, response) {
      super(message);
      this.name = 'AxiosError';
      this.isAxiosError = true;
      this.code = code || undefined;
      this.config = config;
      this.request = request;
      this.response = response;
      this.status = response ? response.status : undefined;
    }
    toJSON() {
      return {
        message: this.message,
        name: this.name,
        code: this.code,
        status: this.status,
      };
    }
  }
  AxiosError.ERR_BAD_REQUEST = 'ERR_BAD_REQUEST';
  AxiosError.ERR_BAD_RESPONSE = 'ERR_BAD_RESPONSE';
  AxiosError.ERR_NETWORK = 'ERR_NETWORK';
  AxiosError.ERR_CANCELED = 'ERR_CANCELED';
  AxiosError.ECONNABORTED = 'ECONNABORTED';
  AxiosError.ERR_FR_TOO_MANY_REDIRECTS = 'ERR_FR_TOO_MANY_REDIRECTS';

  class InterceptorManager {
    constructor() {
      this._handlers = [];
    }
    use(fulfilled, rejected) {
      this._handlers.push({ fulfilled, rejected });
      return this._handlers.length - 1;
    }
    eject(id) {
      if (this._handlers[id]) this._handlers[id] = null;
    }
    clear() {
      this._handlers = [];
    }
    forEach(fn) {
      for (const h of this._handlers) {
        if (h !== null) fn(h);
      }
    }
  }

  function combineAxiosUrl(baseURL, url) {
    const raw = url ? String(url) : '';
    if (/^https?:\/\//i.test(raw)) return raw;
    if (!baseURL) return raw;
    const base = String(baseURL).replace(/\/+$/, '');
    if (!raw) return base;
    return `${base}/${raw.replace(/^\/+/, '')}`;
  }

  function appendAxiosParams(urlStr, params, paramsSerializer) {
    if (!params) return urlStr;
    let qs = '';
    if (typeof paramsSerializer === 'function') {
      qs = String(paramsSerializer(params) || '');
    } else if (paramsSerializer && typeof paramsSerializer.serialize === 'function') {
      qs = String(paramsSerializer.serialize(params) || '');
    } else if (params instanceof URLSearchParams) {
      qs = params.toString();
    } else if (typeof params === 'object') {
      qs = new URLSearchParams(params).toString();
    }
    if (!qs) return urlStr;
    const hashIdx = urlStr.indexOf('#');
    const clean = hashIdx === -1 ? urlStr : urlStr.slice(0, hashIdx);
    const hash = hashIdx === -1 ? '' : urlStr.slice(hashIdx);
    const sep = clean.includes('?') ? '&' : '?';
    return `${clean}${sep}${qs}${hash}`;
  }

  function mergeAxiosHeaders(defaultsHeaders, method, reqHeaders) {
    const out = new Headers();
    const apply = (src) => {
      if (!src) return;
      if (src instanceof Headers) {
        src.forEach((v, k) => out.set(k, v));
      } else if (typeof src === 'object') {
        for (const k of Object.keys(src)) {
          if (k === 'common' || k === 'get' || k === 'post' || k === 'put' || k === 'patch' || k === 'delete' || k === 'head' || k === 'options') {
            if (typeof src[k] === 'object' && src[k] !== null && !Array.isArray(src[k])) continue;
          }
          const v = src[k];
          if (v === undefined || v === null) out.delete(k);
          else out.set(k, v);
        }
      }
    };
    if (defaultsHeaders) {
      apply(defaultsHeaders.common);
      apply(defaultsHeaders[method.toLowerCase()]);
      apply(defaultsHeaders);
    }
    apply(reqHeaders);
    return out;
  }

  function createAxiosInstance(instanceDefaults = {}) {
    const defaults = {
      baseURL: instanceDefaults.baseURL || '',
      timeout: instanceDefaults.timeout || 0,
      maxRedirects: instanceDefaults.maxRedirects !== undefined ? instanceDefaults.maxRedirects : 20,
      responseType: instanceDefaults.responseType || 'json',
      validateStatus:
        typeof instanceDefaults.validateStatus === 'function'
          ? instanceDefaults.validateStatus
          : (status) => status >= 200 && status < 300,
      headers: {
        common: { Accept: 'application/json, text/plain, */*', ...(instanceDefaults.headers && instanceDefaults.headers.common ? instanceDefaults.headers.common : {}) },
        get: { ...(instanceDefaults.headers && instanceDefaults.headers.get ? instanceDefaults.headers.get : {}) },
        post: { ...(instanceDefaults.headers && instanceDefaults.headers.post ? instanceDefaults.headers.post : {}) },
        put: { ...(instanceDefaults.headers && instanceDefaults.headers.put ? instanceDefaults.headers.put : {}) },
        patch: { ...(instanceDefaults.headers && instanceDefaults.headers.patch ? instanceDefaults.headers.patch : {}) },
        delete: { ...(instanceDefaults.headers && instanceDefaults.headers.delete ? instanceDefaults.headers.delete : {}) },
        head: { ...(instanceDefaults.headers && instanceDefaults.headers.head ? instanceDefaults.headers.head : {}) },
        options: { ...(instanceDefaults.headers && instanceDefaults.headers.options ? instanceDefaults.headers.options : {}) },
      },
      params: instanceDefaults.params,
      auth: instanceDefaults.auth,
    };
    if (instanceDefaults.headers && !(instanceDefaults.headers instanceof Headers)) {
      for (const k of Object.keys(instanceDefaults.headers)) {
        if (!['common', 'get', 'post', 'put', 'patch', 'delete', 'head', 'options'].includes(k)) {
          defaults.headers.common[k] = instanceDefaults.headers[k];
        }
      }
    }

    const interceptors = {
      request: new InterceptorManager(),
      response: new InterceptorManager(),
    };

    async function dispatchRequest(config) {
      if (config.signal && config.signal.aborted) {
        throw new AxiosError('canceled', AxiosError.ERR_CANCELED, config, null, null);
      }

      const method = String(config.method || 'get').toUpperCase();
      const base = config.baseURL !== undefined ? config.baseURL : defaults.baseURL;
      const mergedParams =
        defaults.params && config.params && typeof defaults.params === 'object' && typeof config.params === 'object'
          ? { ...defaults.params, ...config.params }
          : config.params !== undefined
            ? config.params
            : defaults.params;
      const fullUrl = appendAxiosParams(combineAxiosUrl(base, config.url || ''), mergedParams, config.paramsSerializer);

      const headers = mergeAxiosHeaders(defaults.headers, method, config.headers);
      const auth = config.auth !== undefined ? config.auth : defaults.auth;
      if (auth && (auth.username !== undefined || auth.password !== undefined) && !headers.has('authorization')) {
        headers.set('authorization', 'Basic ' + btoaImpl(`${auth.username || ''}:${auth.password || ''}`));
      }

      let bodyBytes = new Uint8Array(0);
      if (config.data !== undefined && config.data !== null) {
        if (typeof config.data === 'string' || config.data instanceof Uint8Array || config.data instanceof ArrayBuffer || ArrayBuffer.isView(config.data) || config.data instanceof URLSearchParams) {
          bodyBytes = bodyToBytes(config.data, headers);
        } else if (typeof config.data === 'object') {
          if (!headers.has('content-type')) headers.set('content-type', 'application/json');
          bodyBytes = _encoder.encode(JSON.stringify(config.data));
        } else {
          bodyBytes = _encoder.encode(String(config.data));
        }
      }

      const maxRedirects = config.maxRedirects !== undefined ? Number(config.maxRedirects) : defaults.maxRedirects;
      let timeoutMs = config.timeout !== undefined ? Number(config.timeout) : defaults.timeout;
      if (config.signal && typeof config.signal._timeoutMs === 'number') {
        timeoutMs = timeoutMs > 0 ? Math.min(timeoutMs, config.signal._timeoutMs) : config.signal._timeoutMs;
      }

      const reqMeta = {
        method,
        url: fullUrl,
        headers: headers._toPairs(),
        timeoutMs: timeoutMs > 0 ? Math.floor(timeoutMs) : undefined,
        followRedirects: maxRedirects !== 0,
        maxRedirects: maxRedirects > 0 ? maxRedirects : 0,
        decompress: config.decompress !== undefined ? Boolean(config.decompress) : true,
      };

      let raw;
      try {
        raw = await __nativeHttp(JSON.stringify(reqMeta), bodyBytes);
      } catch (err) {
        const kind = err && err.kind ? err.kind : 'connection';
        const code =
          kind === 'timeout'
            ? AxiosError.ECONNABORTED
            : kind === 'aborted'
              ? AxiosError.ERR_CANCELED
              : kind === 'too_many_redirects'
                ? AxiosError.ERR_FR_TOO_MANY_REDIRECTS
                : AxiosError.ERR_NETWORK;
        throw new AxiosError(err && err.message ? err.message : String(err), code, config, reqMeta, null);
      }

      if (config.signal && config.signal.aborted) {
        throw new AxiosError('canceled', AxiosError.ERR_CANCELED, config, reqMeta, null);
      }

      const respHeaders = new Headers(raw.headers || []);
      const respBytes = raw.body || new Uint8Array(0);
      const responseType = (config.responseType || defaults.responseType || 'json').toLowerCase();
      let data;
      if (responseType === 'arraybuffer') {
        data = respBytes.slice().buffer;
      } else if (responseType === 'text') {
        data = _decoder.decode(respBytes);
      } else {
        const text = _decoder.decode(respBytes);
        if (text.length === 0) {
          data = '';
        } else {
          try {
            data = JSON.parse(text);
          } catch (_) {
            data = text;
          }
        }
      }

      const response = {
        data,
        status: raw.status,
        statusText: raw.statusText || '',
        headers: respHeaders._toPlainObject(),
        config,
        request: { responseURL: raw.url || fullUrl },
      };

      const validateStatus =
        config.validateStatus !== undefined ? config.validateStatus : defaults.validateStatus;
      if (typeof validateStatus === 'function' && !validateStatus(response.status)) {
        const code = response.status >= 500 ? AxiosError.ERR_BAD_RESPONSE : AxiosError.ERR_BAD_REQUEST;
        throw new AxiosError(`Request failed with status code ${response.status}`, code, config, reqMeta, response);
      }

      return response;
    }

    function request(configOrUrl, maybeConfig) {
      let config;
      if (typeof configOrUrl === 'string') {
        config = { ...(maybeConfig || {}), url: configOrUrl };
      } else {
        config = { ...(configOrUrl || {}) };
      }
      if (!config.method) config.method = 'get';

      let chain = [dispatchRequest, undefined];
      interceptors.request.forEach((h) => {
        chain.unshift(h.fulfilled, h.rejected);
      });
      interceptors.response.forEach((h) => {
        chain.push(h.fulfilled, h.rejected);
      });

      let promise = Promise.resolve(config);
      while (chain.length > 0) {
        promise = promise.then(chain.shift(), chain.shift());
      }
      return promise;
    }

    const instance = function axios(configOrUrl, maybeConfig) {
      return request(configOrUrl, maybeConfig);
    };

    instance.request = request;
    instance.defaults = defaults;
    instance.interceptors = interceptors;
    instance.getUri = (config = {}) => {
      const base = config.baseURL !== undefined ? config.baseURL : defaults.baseURL;
      return appendAxiosParams(combineAxiosUrl(base, config.url || ''), config.params, config.paramsSerializer);
    };

    for (const m of ['get', 'delete', 'head', 'options']) {
      instance[m] = (url, config = {}) => request({ ...config, method: m, url });
    }
    for (const m of ['post', 'put', 'patch']) {
      instance[m] = (url, data, config = {}) => request({ ...config, method: m, url, data });
    }
    instance.create = (extraConfig = {}) =>
      createAxiosInstance({
        ...defaults,
        ...extraConfig,
        headers: {
          common: { ...defaults.headers.common, ...(extraConfig.headers && extraConfig.headers.common ? extraConfig.headers.common : {}) },
          ...(extraConfig.headers || {}),
        },
      });

    instance.AxiosError = AxiosError;
    instance.isAxiosError = (err) => Boolean(err && err.isAxiosError === true);
    instance.isCancel = (err) => Boolean(err && err.isAxiosError === true && err.code === AxiosError.ERR_CANCELED);
    instance.all = (promises) => Promise.all(promises);
    instance.spread = (cb) => (arr) => cb.apply(null, arr);
    instance.HttpStatusCode = {
      Ok: 200,
      Created: 201,
      Accepted: 202,
      NoContent: 204,
      MovedPermanently: 301,
      Found: 302,
      NotModified: 304,
      BadRequest: 400,
      Unauthorized: 401,
      Forbidden: 403,
      NotFound: 404,
      Conflict: 409,
      TooManyRequests: 429,
      InternalServerError: 500,
      BadGateway: 502,
      ServiceUnavailable: 503,
    };
    instance.default = instance;
    return instance;
  }

  const axios = createAxiosInstance();

  globalThis.TextEncoder = TextEncoder;
  globalThis.TextDecoder = TextDecoder;
  globalThis.btoa = btoaImpl;
  globalThis.atob = atobImpl;
  globalThis.DOMException = DOMException;
  globalThis.AbortSignal = AbortSignal;
  globalThis.AbortController = AbortController;
  globalThis.URLSearchParams = URLSearchParams;
  globalThis.URL = URL;
  globalThis.Headers = Headers;
  globalThis.Request = Request;
  globalThis.Response = Response;
  globalThis.fetch = fetchImpl;
  globalThis.AxiosError = AxiosError;
  globalThis.axios = axios;
})();
