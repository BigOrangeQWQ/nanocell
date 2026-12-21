// Official yaml@2.7.1 + js-yaml compatibility facade (/usr/lib/nanocell/js/yaml.js)
import * as yamlPkg from './vendor/yaml.js';

export * from './vendor/yaml.js';

export function load(src, opts) {
  return yamlPkg.parse(src, opts);
}

export function loadAll(src, iterator, opts) {
  const docs = yamlPkg.parseAllDocuments(src, opts).map((d) => d.toJS());
  if (typeof iterator === 'function') {
    for (const doc of docs) iterator(doc);
    return undefined;
  }
  return docs;
}

export const safeLoad = load;

export function dump(val, opts) {
  return yamlPkg.stringify(val, opts);
}

export const safeDump = dump;

export default {
  ...yamlPkg,
  load,
  loadAll,
  safeLoad,
  dump,
  safeDump,
};
