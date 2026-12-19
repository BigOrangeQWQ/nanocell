#!/usr/bin/env node
/**
 * Verify that `crates/nanocell-ffi/include/nanocell_ffi.h` stays in exact
 * 1:1 sync with the exported `extern "C"` symbols and parameter arities in
 * `crates/nanocell-ffi/src/lib.rs`.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

const rustPath = path.join(repoRoot, 'crates/nanocell-ffi/src/lib.rs');
const headerPath = path.join(repoRoot, 'crates/nanocell-ffi/include/nanocell_ffi.h');

const rustSrc = fs.readFileSync(rustPath, 'utf8');
const headerSrc = fs.readFileSync(headerPath, 'utf8');

function stripComments(src) {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/[^\n]*/g, '');
}

function countParams(paramListText) {
  const trimmed = paramListText.trim();
  if (!trimmed || trimmed === 'void') {
    return 0;
  }
  let depth = 0;
  let count = 0;
  let hasToken = false;
  for (const ch of trimmed) {
    if (ch === '(' || ch === '<' || ch === '[') {
      depth++;
      hasToken = true;
    } else if (ch === ')' || ch === '>' || ch === ']') {
      depth--;
    } else if (ch === ',' && depth === 0) {
      if (hasToken) {
        count++;
        hasToken = false;
      }
    } else if (!/\s/.test(ch)) {
      hasToken = true;
    }
  }
  if (hasToken) {
    count++;
  }
  return count;
}

function extractRustExports(src) {
  const clean = stripComments(src);
  const exports = new Map();
  const re =
    /#\[(?:unsafe\()?no_mangle\)?\]\s*pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+([a-zA-Z0-9_]+)\s*\(([^)]*)\)/g;
  for (const match of clean.matchAll(re)) {
    const name = match[1];
    const params = countParams(match[2]);
    if (exports.has(name)) {
      throw new Error(`Duplicate Rust FFI export detected: ${name}`);
    }
    exports.set(name, params);
  }
  return exports;
}

function extractHeaderDeclarations(src) {
  const clean = stripComments(src)
    .replace(/^\s*#.*$/gm, '')
    .replace(/extern\s+"C"\s*\{/g, '')
    .replace(/\}/g, '')
    .replace(/typedef[\s\S]*?;/g, '');
  const decls = new Map();
  for (const rawStmt of clean.split(';')) {
    const stmt = rawStmt.trim();
    if (!stmt) {
      continue;
    }
    const match = stmt.match(/\b(nanocell_[a-zA-Z0-9_]+)\s*\(([^)]*)\)\s*$/);
    if (!match) {
      continue;
    }
    const name = match[1];
    const params = countParams(match[2]);
    if (decls.has(name)) {
      throw new Error(`Duplicate C header declaration detected: ${name}`);
    }
    decls.set(name, params);
  }
  return decls;
}

const errors = [];

if (!headerSrc.includes('#ifndef NANOCELL_FFI_H') || !headerSrc.includes('#define NANOCELL_FFI_H')) {
  errors.push('Header is missing NANOCELL_FFI_H include guard.');
}
if (!headerSrc.includes('#ifdef __cplusplus') || !headerSrc.includes('extern "C"')) {
  errors.push('Header is missing C++ extern "C" guard.');
}

const abiVersionMatch = rustSrc.match(/pub const NANOCELL_FFI_ABI_VERSION:\s*u32\s*=\s*(\d+)\s*;/);
if (!abiVersionMatch) {
  errors.push('Missing NANOCELL_FFI_ABI_VERSION constant in crates/nanocell-ffi/src/lib.rs.');
}

const rustExports = extractRustExports(rustSrc);
const headerDecls = extractHeaderDeclarations(headerSrc);

if (rustExports.size === 0) {
  errors.push('No #[no_mangle] extern "C" exports found in crates/nanocell-ffi/src/lib.rs.');
}

for (const [name, rustArity] of rustExports) {
  if (!headerDecls.has(name)) {
    errors.push(`Exported Rust symbol '${name}' is missing from nanocell_ffi.h.`);
  } else if (headerDecls.get(name) !== rustArity) {
    errors.push(
      `Arity mismatch for '${name}': Rust has ${rustArity} params, nanocell_ffi.h has ${headerDecls.get(name)}.`
    );
  }
}

for (const name of headerDecls.keys()) {
  if (!rustExports.has(name)) {
    errors.push(`Header declares '${name}', which is not exported by crates/nanocell-ffi/src/lib.rs.`);
  }
}

if (errors.length > 0) {
  console.error('[verify-ffi-header] FAILED:');
  for (const err of errors) {
    console.error(`  - ${err}`);
  }
  process.exit(1);
}

console.log(
  `[verify-ffi-header] OK: ${rustExports.size} C-ABI exports match nanocell_ffi.h (ABI v${abiVersionMatch[1]}).`
);
