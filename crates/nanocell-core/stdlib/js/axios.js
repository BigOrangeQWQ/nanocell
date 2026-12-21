// Built-in axios HTTP client over Nanocell NetworkPolicy (/usr/lib/nanocell/js/axios.js)
import { TextEncoder, TextDecoder, btoa, Headers, URLSearchParams, bodyToBytes } from './web.js';

const __nativeHttp = globalThis.__nanocell_http_request;
const _encoder = new TextEncoder();
const _decoder = new TextDecoder();

export class AxiosError extends Error {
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
        if (['common', 'get', 'post', 'put', 'patch', 'delete', 'head', 'options'].includes(k)) {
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

export const HttpStatusCode = {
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

export function isAxiosError(err) {
  return Boolean(err && err.isAxiosError === true);
}

export function isCancel(err) {
  return Boolean(err && err.isAxiosError === true && err.code === AxiosError.ERR_CANCELED);
}

export function all(promises) {
  return Promise.all(promises);
}

export function spread(cb) {
  return (arr) => cb.apply(null, arr);
}

export function create(instanceDefaults = {}) {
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
      common: {
        Accept: 'application/json, text/plain, */*',
        ...(instanceDefaults.headers && instanceDefaults.headers.common ? instanceDefaults.headers.common : {}),
      },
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
      headers.set('authorization', 'Basic ' + btoa(`${auth.username || ''}:${auth.password || ''}`));
    }

    let bodyBytes = new Uint8Array(0);
    if (config.data !== undefined && config.data !== null) {
      if (
        typeof config.data === 'string' ||
        config.data instanceof Uint8Array ||
        config.data instanceof ArrayBuffer ||
        ArrayBuffer.isView(config.data) ||
        config.data instanceof URLSearchParams
      ) {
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
        } catch {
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

    const validateStatus = config.validateStatus !== undefined ? config.validateStatus : defaults.validateStatus;
    if (typeof validateStatus === 'function' && !validateStatus(response.status)) {
      const code = response.status >= 500 ? AxiosError.ERR_BAD_RESPONSE : AxiosError.ERR_BAD_REQUEST;
      throw new AxiosError(`Request failed with status code ${response.status}`, code, config, reqMeta, response);
    }

    return response;
  }

  function request(configOrUrl, maybeConfig) {
    let config;
    if (typeof configOrUrl === 'string') {
      config = { ...maybeConfig, url: configOrUrl };
    } else {
      config = { ...configOrUrl };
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
    create({
      ...defaults,
      ...extraConfig,
      headers: {
        common: {
          ...defaults.headers.common,
          ...(extraConfig.headers && extraConfig.headers.common ? extraConfig.headers.common : {}),
        },
        ...extraConfig.headers,
      },
    });

  instance.AxiosError = AxiosError;
  instance.isAxiosError = isAxiosError;
  instance.isCancel = isCancel;
  instance.all = all;
  instance.spread = spread;
  instance.HttpStatusCode = HttpStatusCode;
  instance.default = instance;
  return instance;
}

const axios = create();
export default axios;
