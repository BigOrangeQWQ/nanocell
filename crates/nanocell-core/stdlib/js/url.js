// Node-compatible url module (/usr/lib/nanocell/js/url.js)
import { URL, URLSearchParams } from './web.js';
import { resolve } from './path.js';

export { URL, URLSearchParams };

export function fileURLToPath(url) {
  const u = url instanceof URL ? url : new URL(String(url));
  if (u.protocol !== 'file:') {
    throw new TypeError('The URL must be of scheme file');
  }
  return decodeURIComponent(u.pathname);
}

export function pathToFileURL(filepath) {
  const abs = resolve(String(filepath));
  const encoded = abs
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
  return new URL(`file://${encoded}`);
}

export function format(urlObject) {
  if (urlObject instanceof URL) return urlObject.href;
  return String(urlObject);
}

export function parse(urlStr) {
  const u = new URL(String(urlStr));
  return {
    protocol: u.protocol,
    slashes: true,
    auth: u.username ? (u.password ? `${u.username}:${u.password}` : u.username) : null,
    host: u.host,
    port: u.port || null,
    hostname: u.hostname,
    hash: u.hash || null,
    search: u.search || null,
    query: u.search ? u.search.slice(1) : null,
    pathname: u.pathname,
    path: `${u.pathname}${u.search}`,
    href: u.href,
  };
}

export default {
  URL,
  URLSearchParams,
  fileURLToPath,
  pathToFileURL,
  format,
  parse,
};
