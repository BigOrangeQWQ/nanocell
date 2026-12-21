// Node-compatible querystring module (/usr/lib/nanocell/js/querystring.js)

export function escape(str) {
  return encodeURIComponent(String(str)).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
}

export function unescape(str) {
  const s = String(str).replace(/\+/g, ' ');
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

export function parse(str, sep = '&', eq = '=', options = {}) {
  const obj = Object.create(null);
  if (typeof str !== 'string' || str.length === 0) return obj;
  const maxKeys = typeof options.maxKeys === 'number' ? options.maxKeys : 1000;
  const decodeFn = typeof options.decodeURIComponent === 'function' ? options.decodeURIComponent : unescape;
  const parts = str.split(sep || '&');
  const limit = maxKeys > 0 ? Math.min(parts.length, maxKeys) : parts.length;
  const eqStr = eq || '=';

  for (let i = 0; i < limit; i++) {
    const part = parts[i];
    if (part.length === 0) continue;
    const idx = part.indexOf(eqStr);
    let rawKey;
    let rawVal;
    if (idx >= 0) {
      rawKey = part.slice(0, idx);
      rawVal = part.slice(idx + eqStr.length);
    } else {
      rawKey = part;
      rawVal = '';
    }
    const k = decodeFn(rawKey);
    const v = decodeFn(rawVal);
    if (!(k in obj)) {
      obj[k] = v;
    } else if (Array.isArray(obj[k])) {
      obj[k].push(v);
    } else {
      obj[k] = [obj[k], v];
    }
  }
  return obj;
}

export function stringify(obj, sep = '&', eq = '=', options = {}) {
  if (!obj || typeof obj !== 'object') return '';
  const sepStr = sep || '&';
  const eqStr = eq || '=';
  const encodeFn = typeof options.encodeURIComponent === 'function' ? options.encodeURIComponent : escape;
  const out = [];
  for (const key of Object.keys(obj)) {
    const val = obj[key];
    const ks = encodeFn(key) + eqStr;
    if (Array.isArray(val)) {
      for (const item of val) {
        if (item === null || item === undefined) {
          out.push(ks);
        } else if (typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean') {
          out.push(ks + encodeFn(String(item)));
        } else {
          out.push(ks);
        }
      }
    } else if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
      out.push(ks + encodeFn(String(val)));
    } else {
      out.push(ks);
    }
  }
  return out.join(sepStr);
}

export const decode = parse;
export const encode = stringify;

export default {
  escape,
  unescape,
  parse,
  stringify,
  decode,
  encode,
};
