// dotenv-compatible .env parser & VFS loader (/usr/lib/nanocell/js/dotenv.js)
import { readFileSync } from './fs.js';
import { resolve } from './path.js';

export function parse(src) {
  const text = typeof src === 'string' ? src : src ? src.toString('utf8') : '';
  const result = {};
  const len = text.length;
  let i = 0;

  while (i < len) {
    // Skip leading whitespace and blank/comment lines
    while (i < len && (text[i] === ' ' || text[i] === '\t' || text[i] === '\r' || text[i] === '\n')) i++;
    if (i >= len) break;
    if (text[i] === '#') {
      while (i < len && text[i] !== '\n') i++;
      continue;
    }

    // Optional `export ` prefix
    if (text.startsWith('export', i) && (text[i + 6] === ' ' || text[i + 6] === '\t')) {
      i += 6;
      while (i < len && (text[i] === ' ' || text[i] === '\t')) i++;
    }

    // Key
    const keyStart = i;
    while (i < len && text[i] !== '=' && text[i] !== '\n' && text[i] !== '\r') i++;
    if (i >= len || text[i] !== '=') {
      while (i < len && text[i] !== '\n') i++;
      continue;
    }
    const key = text.slice(keyStart, i).trim();
    i++; // skip '='

    while (i < len && (text[i] === ' ' || text[i] === '\t')) i++;

    let val = '';
    if (i < len && (text[i] === '"' || text[i] === "'" || text[i] === '`')) {
      const quote = text[i++];
      let raw = '';
      while (i < len) {
        const ch = text[i++];
        if (quote === '"' && ch === '\\' && i < len) {
          const next = text[i++];
          if (next === 'n') raw += '\n';
          else if (next === 'r') raw += '\r';
          else if (next === 't') raw += '\t';
          else if (next === '"') raw += '"';
          else if (next === '\\') raw += '\\';
          else raw += '\\' + next;
        } else if (ch === quote) {
          break;
        } else {
          raw += ch;
        }
      }
      val = raw;
      while (i < len && text[i] !== '\n') i++;
    } else {
      const valStart = i;
      while (i < len && text[i] !== '\n' && text[i] !== '\r') {
        if (text[i] === '#' && (i === valStart || text[i - 1] === ' ' || text[i - 1] === '\t')) {
          break;
        }
        i++;
      }
      val = text.slice(valStart, i).trim();
      while (i < len && text[i] !== '\n') i++;
    }

    if (key.length > 0) {
      result[key] = val;
    }
  }
  return result;
}

export function populate(processEnv, parsed, options = {}) {
  const override = Boolean(options && options.override);
  for (const key of Object.keys(parsed)) {
    if (override || !Object.prototype.hasOwnProperty.call(processEnv, key)) {
      processEnv[key] = parsed[key];
    }
  }
}

export function config(options = {}) {
  const envPath = options && options.path ? String(options.path) : resolve('.env');
  const encoding = (options && options.encoding) || 'utf8';
  try {
    const content = readFileSync(envPath, encoding);
    const parsed = parse(content);
    const targetEnv = (options && options.processEnv) || globalThis.process.env;
    populate(targetEnv, parsed, options);
    return { parsed };
  } catch (error) {
    return { error };
  }
}

export default {
  parse,
  populate,
  config,
};
