// Node-compatible util module (/usr/lib/nanocell/js/util.js)
import { TextEncoder, TextDecoder } from './web.js';
import { deepStrictEqual } from './assert.js';

export { TextEncoder, TextDecoder };

export function isDeepStrictEqual(a, b) {
  try {
    deepStrictEqual(a, b);
    return true;
  } catch {
    return false;
  }
}

export function inspect(value) {
  if (typeof value === 'string') return JSON.stringify(value);
  if (value === null || value === undefined || typeof value !== 'object') return String(value);
  if (value instanceof Error) return value.stack || `${value.name}: ${value.message}`;
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return Object.prototype.toString.call(value);
  }
}

export function format(first, ...rest) {
  if (typeof first !== 'string') {
    return [first, ...rest].map((v) => (typeof v === 'string' ? v : inspect(v))).join(' ');
  }
  let idx = 0;
  let out = first.replace(/%[sdifjoO%]/g, (spec) => {
    if (spec === '%%') return '%';
    if (idx >= rest.length) return spec;
    const val = rest[idx++];
    switch (spec) {
      case '%s':
        return String(val);
      case '%d':
        return String(Number(val));
      case '%i':
        return String(parseInt(val, 10));
      case '%f':
        return String(parseFloat(val));
      case '%j':
        try {
          return JSON.stringify(val);
        } catch {
          return '[Circular]';
        }
      case '%o':
      case '%O':
        return inspect(val);
      default:
        return spec;
    }
  });
  while (idx < rest.length) {
    const v = rest[idx++];
    out += ' ' + (typeof v === 'string' ? v : inspect(v));
  }
  return out;
}

export function promisify(fn) {
  if (typeof fn !== 'function') {
    throw new TypeError('The "original" argument must be of type Function');
  }
  return function (...args) {
    return new Promise((resolve, reject) => {
      fn.call(this, ...args, (err, ...values) => {
        if (err) reject(err);
        else resolve(values.length <= 1 ? values[0] : values);
      });
    });
  };
}

export function inherits(ctor, superCtor) {
  ctor.super_ = superCtor;
  Object.setPrototypeOf(ctor.prototype, superCtor.prototype);
}

export function deprecate(fn) {
  return fn;
}

export const types = {
  isDate: (v) => v instanceof Date,
  isRegExp: (v) => v instanceof RegExp,
  isPromise: (v) => v instanceof Promise,
  isMap: (v) => v instanceof Map,
  isSet: (v) => v instanceof Set,
  isUint8Array: (v) => v instanceof Uint8Array,
  isArrayBuffer: (v) => v instanceof ArrayBuffer,
  isTypedArray: (v) => ArrayBuffer.isView(v) && !(v instanceof DataView),
  isNativeError: (v) => v instanceof Error,
};

export default {
  TextEncoder,
  TextDecoder,
  isDeepStrictEqual,
  inspect,
  format,
  promisify,
  inherits,
  deprecate,
  types,
};
