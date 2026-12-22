// Nanocell Core Sandbox QuickJS VFS stdlib bootstrap (/usr/lib/nanocell/js/bootstrap.js)
import {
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
} from './web.js';
import { Buffer } from './buffer.js';

globalThis.TextEncoder = TextEncoder;
globalThis.TextDecoder = TextDecoder;
globalThis.btoa = btoa;
globalThis.atob = atob;
globalThis.DOMException = DOMException;
globalThis.AbortSignal = AbortSignal;
globalThis.AbortController = AbortController;
globalThis.URLSearchParams = URLSearchParams;
globalThis.URL = URL;
globalThis.Headers = Headers;
globalThis.Request = Request;
globalThis.Response = Response;
globalThis.fetch = fetch;
globalThis.crypto = crypto;
globalThis.Buffer = Buffer;

if (typeof globalThis.queueMicrotask !== 'function') {
  globalThis.queueMicrotask = function queueMicrotask(fn) {
    if (typeof fn !== 'function') {
      throw new TypeError('The "callback" argument must be of type Function');
    }
    Promise.resolve().then(fn);
  };
}

// Lazy-load axios on first global access so scripts that do not use axios pay zero parse cost.
let _cachedAxios;
function loadAxios() {
  if (!_cachedAxios) {
    _cachedAxios = globalThis.require('axios');
  }
  return _cachedAxios;
}

Object.defineProperty(globalThis, 'axios', {
  configurable: true,
  enumerable: true,
  get() {
    return loadAxios();
  },
  set(v) {
    Object.defineProperty(globalThis, 'axios', {
      value: v,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  },
});

Object.defineProperty(globalThis, 'AxiosError', {
  configurable: true,
  enumerable: true,
  get() {
    return loadAxios().AxiosError;
  },
  set(v) {
    Object.defineProperty(globalThis, 'AxiosError', {
      value: v,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  },
});
