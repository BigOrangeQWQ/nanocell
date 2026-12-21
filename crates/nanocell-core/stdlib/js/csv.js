// RFC 4180 CSV parser & serializer (/usr/lib/nanocell/js/csv.js)

function castValue(raw) {
  if (raw === '') return '';
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/.test(raw)) {
    const n = Number(raw);
    if (Number.isFinite(n)) return n;
  }
  return raw;
}

export function parse(input, options = {}) {
  const text = typeof input === 'string' ? input : input ? input.toString('utf8') : '';
  const delimiter = options.delimiter !== undefined ? String(options.delimiter) : ',';
  const quote = options.quote !== undefined ? String(options.quote) : '"';
  const trim = Boolean(options.trim);
  const skipEmptyLines = options.skip_empty_lines !== undefined ? Boolean(options.skip_empty_lines) : Boolean(options.skipEmptyLines);
  const columnsOpt = options.columns;
  const cast = options.cast;
  const fromLine = typeof options.from_line === 'number' ? Math.max(1, options.from_line) : 1;
  const toLine = typeof options.to_line === 'number' ? options.to_line : Infinity;

  let src = text;
  if (src.charCodeAt(0) === 0xfeff) src = src.slice(1); // strip UTF-8 BOM

  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;
  let i = 0;
  const len = src.length;

  while (i < len) {
    const ch = src[i];
    if (inQuotes) {
      if (ch === quote) {
        if (i + 1 < len && src[i + 1] === quote) {
          field += quote;
          i += 2;
        } else {
          inQuotes = false;
          i++;
        }
      } else {
        field += ch;
        i++;
      }
    } else if (ch === quote && field.length === 0) {
      inQuotes = true;
      i++;
    } else if (src.startsWith(delimiter, i)) {
      row.push(trim ? field.trim() : field);
      field = '';
      i += delimiter.length;
    } else if (ch === '\r' || ch === '\n') {
      row.push(trim ? field.trim() : field);
      field = '';
      if (ch === '\r' && i + 1 < len && src[i + 1] === '\n') i += 2;
      else i++;
      if (!skipEmptyLines || row.some((c) => c !== '')) {
        rows.push(row);
      }
      row = [];
    } else {
      field += ch;
      i++;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(trim ? field.trim() : field);
    if (!skipEmptyLines || row.some((c) => c !== '')) {
      rows.push(row);
    }
  }

  const sliced = rows.slice(fromLine - 1, toLine);
  if (sliced.length === 0) return [];

  const applyCast = (v, ctx) => {
    if (typeof cast === 'function') return cast(v, ctx);
    if (cast === true) return castValue(v);
    return v;
  };

  if (columnsOpt) {
    let headers;
    let dataRows;
    if (columnsOpt === true) {
      headers = sliced[0];
      dataRows = sliced.slice(1);
    } else if (Array.isArray(columnsOpt)) {
      headers = columnsOpt;
      dataRows = sliced;
    } else if (typeof columnsOpt === 'function') {
      headers = columnsOpt(sliced[0]);
      dataRows = sliced.slice(1);
    } else {
      headers = sliced[0];
      dataRows = sliced.slice(1);
    }
    return dataRows.map((r, lineIdx) => {
      const obj = {};
      for (let c = 0; c < headers.length; c++) {
        const key = headers[c];
        if (key === undefined || key === false || key === null) continue;
        const val = c < r.length ? r[c] : '';
        obj[key] = applyCast(val, { column: key, index: c, lines: lineIdx + 2 });
      }
      return obj;
    });
  }

  if (cast) {
    return sliced.map((r, lineIdx) => r.map((v, c) => applyCast(v, { column: c, index: c, lines: lineIdx + 1 })));
  }
  return sliced;
}

export function stringify(records, options = {}) {
  if (!Array.isArray(records)) {
    throw new TypeError('csv.stringify expects an array of rows or objects');
  }
  const delimiter = options.delimiter !== undefined ? String(options.delimiter) : ',';
  const quote = options.quote !== undefined ? String(options.quote) : '"';
  const recordDelimiter = options.record_delimiter !== undefined ? String(options.record_delimiter) : '\n';
  const alwaysQuote = Boolean(options.quoted);

  const escapeCell = (val) => {
    const s = val === null || val === undefined ? '' : String(val);
    const needsQuote =
      alwaysQuote || s.includes(delimiter) || s.includes(quote) || s.includes('\n') || s.includes('\r');
    if (!needsQuote) return s;
    return quote + s.split(quote).join(quote + quote) + quote;
  };

  if (records.length === 0) {
    if (options.header && Array.isArray(options.columns)) {
      return options.columns.map(escapeCell).join(delimiter) + recordDelimiter;
    }
    return '';
  }

  const lines = [];
  const first = records[0];
  if (Array.isArray(first)) {
    if (options.header && Array.isArray(options.columns)) {
      lines.push(options.columns.map(escapeCell).join(delimiter));
    }
    for (const r of records) {
      lines.push(r.map(escapeCell).join(delimiter));
    }
  } else if (first && typeof first === 'object') {
    const cols = Array.isArray(options.columns) ? options.columns : Object.keys(first);
    if (options.header !== false) {
      lines.push(cols.map(escapeCell).join(delimiter));
    }
    for (const obj of records) {
      lines.push(cols.map((k) => escapeCell(obj ? obj[k] : '')).join(delimiter));
    }
  }
  return lines.join(recordDelimiter) + (lines.length > 0 ? recordDelimiter : '');
}

export default {
  parse,
  stringify,
};
