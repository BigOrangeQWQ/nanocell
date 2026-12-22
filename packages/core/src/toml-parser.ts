/**
 * Zero-dependency, standards-focused TOML parser for `nanocell.toml` / `config.toml`
 * and `nanocell-toolbox.toml` manifests.
 *
 * Supports comments, tables (`[a.b]`), array-of-tables (`[[components]]`), inline tables
 * (`{ a = 1, b = "x" }`), single- and multi-line arrays, basic/literal strings, numbers,
 * and booleans.
 */

export type TomlValue =
  | string
  | number
  | boolean
  | TomlValue[]
  | { [key: string]: TomlValue };

export type TomlTable = { [key: string]: TomlValue };

function isIdentChar(ch: string): boolean {
  return /[A-Za-z0-9_-]/.test(ch);
}

function stripLineComment(line: string): string {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
    } else if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      }
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function splitTopLevel(input: string, sep: string): string[] {
  const parts: string[] = [];
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  let bracketDepth = 0;
  let braceDepth = 0;
  let start = 0;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
    } else if (inSingle) {
      if (ch === "'") inSingle = false;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '[') {
      bracketDepth++;
    } else if (ch === ']') {
      bracketDepth--;
    } else if (ch === '{') {
      braceDepth++;
    } else if (ch === '}') {
      braceDepth--;
    } else if (ch === sep && bracketDepth === 0 && braceDepth === 0) {
      parts.push(input.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(input.slice(start));
  return parts;
}

function findTopLevelEquals(line: string): number {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
    } else if (inSingle) {
      if (ch === "'") inSingle = false;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '=') {
      return i;
    }
  }
  return -1;
}

function parseBasicString(raw: string): string {
  // Valid JSON string escapes cover TOML basic string escapes cleanly
  try {
    return JSON.parse(raw) as string;
  } catch {
    throw new Error(`Invalid TOML basic string: ${raw}`);
  }
}

function parseKeyPath(raw: string): string[] {
  const segments = splitTopLevel(raw.trim(), '.');
  if (segments.length === 0) {
    throw new Error('Empty TOML key');
  }
  return segments.map((seg) => {
    const t = seg.trim();
    if (!t) throw new Error(`Empty TOML key segment in '${raw}'`);
    if (t.startsWith('"') && t.endsWith('"') && t.length >= 2) {
      return parseBasicString(t);
    }
    if (t.startsWith("'") && t.endsWith("'") && t.length >= 2) {
      return t.slice(1, -1);
    }
    for (const ch of t) {
      if (!isIdentChar(ch)) {
        throw new Error(`Invalid bare TOML key '${t}'`);
      }
    }
    return t;
  });
}

function parseValue(raw: string): TomlValue {
  const s = raw.trim();
  if (!s) throw new Error('Missing TOML value');
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    return parseBasicString(s);
  }
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    return s.slice(1, -1);
  }
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    const elems = splitTopLevel(inner, ',');
    const out: TomlValue[] = [];
    for (const el of elems) {
      const t = el.trim();
      if (!t) continue; // trailing comma allowed in TOML arrays
      out.push(parseValue(t));
    }
    return out;
  }
  if (s.startsWith('{') && s.endsWith('}')) {
    const inner = s.slice(1, -1).trim();
    const obj: TomlTable = {};
    if (!inner) return obj;
    for (const pair of splitTopLevel(inner, ',')) {
      const t = pair.trim();
      if (!t) continue;
      const eq = findTopLevelEquals(t);
      if (eq < 0) throw new Error(`Expected '=' inside inline table entry: '${t}'`);
      const kPath = parseKeyPath(t.slice(0, eq));
      const v = parseValue(t.slice(eq + 1));
      assignPath(obj, kPath, v);
    }
    return obj;
  }
  // Numbers (strip underscores)
  const numCandidate = s.replace(/_/g, '');
  if (/^[+-]?(?:0x[0-9a-fA-F]+|0o[0-7]+|0b[01]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)$/.test(numCandidate)) {
    const n = Number(numCandidate);
    if (!Number.isNaN(n)) return n;
  }
  throw new Error(`Unsupported or invalid TOML value: '${s}'`);
}

function assignPath(root: TomlTable, keys: string[], value: TomlValue): void {
  let cur = root;
  for (let i = 0; i < keys.length - 1; i++) {
    const k = keys[i]!;
    const existing = cur[k];
    if (existing === undefined) {
      const next: TomlTable = {};
      cur[k] = next;
      cur = next;
    } else if (Array.isArray(existing)) {
      const last = existing[existing.length - 1];
      if (!last || typeof last !== 'object' || Array.isArray(last)) {
        throw new Error(`Cannot traverse non-table array element at '${k}'`);
      }
      cur = last as TomlTable;
    } else if (typeof existing === 'object' && existing !== null) {
      cur = existing as TomlTable;
    } else {
      throw new Error(`Key '${k}' conflicts with existing primitive value`);
    }
  }
  const leaf = keys[keys.length - 1]!;
  cur[leaf] = value;
}

function ensureTable(root: TomlTable, keys: string[]): TomlTable {
  let cur = root;
  for (const k of keys) {
    const existing = cur[k];
    if (existing === undefined) {
      const next: TomlTable = {};
      cur[k] = next;
      cur = next;
    } else if (Array.isArray(existing)) {
      const last = existing[existing.length - 1];
      if (!last || typeof last !== 'object' || Array.isArray(last)) {
        throw new Error(`Expected table inside array '${k}'`);
      }
      cur = last as TomlTable;
    } else if (typeof existing === 'object' && existing !== null) {
      cur = existing as TomlTable;
    } else {
      throw new Error(`Table '${k}' conflicts with existing value`);
    }
  }
  return cur;
}

function pushArrayTable(root: TomlTable, keys: string[]): TomlTable {
  const parent = keys.length > 1 ? ensureTable(root, keys.slice(0, -1)) : root;
  const leaf = keys[keys.length - 1]!;
  const existing = parent[leaf];
  const fresh: TomlTable = {};
  if (existing === undefined) {
    parent[leaf] = [fresh];
  } else if (Array.isArray(existing)) {
    existing.push(fresh);
  } else {
    throw new Error(`Array-of-tables '[[${keys.join('.')}]]' conflicts with non-array value`);
  }
  return fresh;
}

function delimiterBalance(text: string): number {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
    } else if (inSingle) {
      if (ch === "'") inSingle = false;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '[' || ch === '{') {
      depth++;
    } else if (ch === ']' || ch === '}') {
      depth--;
    }
  }
  return depth;
}

/** Parse a TOML document string into a plain JS object. */
export function parseToml(source: string): TomlTable {
  const root: TomlTable = {};
  let current: TomlTable = root;
  const rawLines = source.replace(/^\uFEFF/, '').split(/\r?\n/);

  let i = 0;
  while (i < rawLines.length) {
    let line = stripLineComment(rawLines[i]!).trim();
    const startLineNo = i + 1;
    i++;
    if (!line) continue;

    // Array of tables: `[[a.b]]`
    if (line.startsWith('[[') && line.endsWith(']]')) {
      const keyPath = parseKeyPath(line.slice(2, -2));
      current = pushArrayTable(root, keyPath);
      continue;
    }

    // Standard table: `[a.b]`
    if (line.startsWith('[') && line.endsWith(']')) {
      const keyPath = parseKeyPath(line.slice(1, -1));
      current = ensureTable(root, keyPath);
      continue;
    }

    const eq = findTopLevelEquals(line);
    if (eq < 0) {
      throw new Error(`TOML syntax error at line ${startLineNo}: expected 'key = value'`);
    }

    const keyPart = line.slice(0, eq);
    let valPart = line.slice(eq + 1).trim();

    // Join continuation lines for multi-line arrays / inline tables
    while (delimiterBalance(valPart) > 0 && i < rawLines.length) {
      const next = stripLineComment(rawLines[i]!).trim();
      i++;
      if (next) {
        valPart = `${valPart} ${next}`;
      }
    }

    const keys = parseKeyPath(keyPart);
    const val = parseValue(valPart);
    assignPath(current, keys, val);
  }

  return root;
}
