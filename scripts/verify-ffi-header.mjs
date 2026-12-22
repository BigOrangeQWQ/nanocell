#!/usr/bin/env node
/**
 * Verify that `crates/nanocell-ffi/include/nanocell_ffi.h` stays in exact
 * 1:1 sync with the exported `extern "C"` symbols, parameter arities, and
 * ABI version constant across `crates/nanocell-ffi/src/*.rs`.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { repoRoot } from './_lib.mjs';

const rustSrcDir = path.join(repoRoot, 'crates/nanocell-ffi/src');
const rustLibPath = path.join(rustSrcDir, 'lib.rs');
const headerPath = path.join(repoRoot, 'crates/nanocell-ffi/include/nanocell_ffi.h');

const rustLibSrc = fs.readFileSync(rustLibPath, 'utf8');
const headerSrc = fs.readFileSync(headerPath, 'utf8');

function collectRustSourceFiles(dir) {
  const files = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectRustSourceFiles(full));
    } else if (entry.isFile() && entry.name.endsWith('.rs') && entry.name !== 'tests.rs') {
      files.push(full);
    }
  }
  files.sort();
  return files;
}

function stripComments(src) {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/[^\n]*/g, '');
}

/** Extract balanced parenthesized text starting at `openIdx` (which must be `'('`). */
function readBalancedParens(src, openIdx) {
  let depth = 0;
  for (let i = openIdx; i < src.length; i++) {
    const ch = src[i];
    if (ch === '(') {
      depth++;
    } else if (ch === ')') {
      depth--;
      if (depth === 0) {
        return { inner: src.slice(openIdx + 1, i), endIdx: i };
      }
    }
  }
  return null;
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

function stripInlineTestModules(src) {
  let out = '';
  let i = 0;
  const re = /#\[cfg\(test\)\]\s*mod\s+[a-zA-Z0-9_]+\s*\{/g;
  for (const match of src.matchAll(re)) {
    if (match.index < i) {
      continue;
    }
    out += src.slice(i, match.index);
    let depth = 0;
    let j = match.index + match[0].length - 1;
    while (j < src.length) {
      if (src[j] === '{') depth++;
      else if (src[j] === '}') {
        depth--;
        if (depth === 0) {
          j++;
          break;
        }
      }
      j++;
    }
    i = j;
  }
  out += src.slice(i);
  return out;
}

function extractRustExportsFromDir(dir) {
  const exports = new Map();
  // Allow arbitrary intervening Rust attributes between `#[unsafe(no_mangle)]` and `pub extern "C" fn`.
  const re =
    /#\[(?:unsafe\()?no_mangle\)?\](?:\s*#\[[^\]]*\])*\s*pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+([a-zA-Z0-9_]+)\s*\(/g;
  for (const filePath of collectRustSourceFiles(dir)) {
    const raw = fs.readFileSync(filePath, 'utf8');
    const clean = stripInlineTestModules(stripComments(raw));
    for (const match of clean.matchAll(re)) {
      const name = match[1];
      const openIdx = match.index + match[0].length - 1;
      const balanced = readBalancedParens(clean, openIdx);
      if (!balanced) {
        throw new Error(`Unbalanced parameter list in Rust FFI export '${name}' (${filePath})`);
      }
      const params = countParams(balanced.inner);
      if (exports.has(name)) {
        throw new Error(`Duplicate Rust FFI export detected: ${name}`);
      }
      exports.set(name, params);
    }
  }
  return exports;
}

function stripTypedefs(src) {
  let out = '';
  let i = 0;
  while (i < src.length) {
    if (src.slice(i).startsWith('typedef') && (i === 0 || !/[a-zA-Z0-9_]/.test(src[i - 1])) && /\s/.test(src[i + 7] ?? '')) {
      let braceDepth = 0;
      while (i < src.length) {
        if (src[i] === '{') braceDepth++;
        else if (src[i] === '}') braceDepth--;
        else if (src[i] === ';' && braceDepth === 0) {
          i++;
          break;
        }
        i++;
      }
    } else {
      out += src[i++];
    }
  }
  return out;
}

function extractHeaderDeclarations(src) {
  const noComments = stripComments(src).replace(/^\s*#.*$/gm, '');
  const noTypedefs = stripTypedefs(noComments)
    .replace(/extern\s+"C"\s*\{/g, '')
    .replace(/\}/g, '');
  const decls = new Map();
  for (const rawStmt of noTypedefs.split(';')) {
    const stmt = rawStmt.trim();
    if (!stmt) {
      continue;
    }
    const match = stmt.match(/\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\(/);
    if (!match) {
      continue;
    }
    // Locate the declared function identifier immediately before the parameter list.
    const fnMatch = stmt.match(/\b(nanocell_[a-zA-Z0-9_]+)\s*\(/);
    if (!fnMatch) {
      continue;
    }
    const name = fnMatch[1];
    const openIdx = fnMatch.index + fnMatch[0].length - 1;
    const balanced = readBalancedParens(stmt, openIdx);
    if (!balanced || stmt.slice(balanced.endIdx + 1).trim() !== '') {
      continue;
    }
    const params = countParams(balanced.inner);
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

// Guard against GCC/Clang `-Werror=comment` triggered by `/*` (e.g. `/dev/*`) inside block comments.
{
  let inBlock = false;
  let inLine = false;
  let line = 1;
  for (let i = 0; i < headerSrc.length; i++) {
    const ch = headerSrc[i];
    const next = headerSrc[i + 1];
    if (ch === '\n') {
      line++;
      inLine = false;
    } else if (inLine) {
      continue;
    } else if (inBlock) {
      if (ch === '*' && next === '/') {
        inBlock = false;
        i++;
      } else if (ch === '/' && next === '*') {
        errors.push(`Header line ${line} contains nested '/*' inside a block comment (breaks GCC/Clang -Werror=comment).`);
        i++;
      }
    } else if (ch === '/' && next === '/') {
      inLine = true;
      i++;
    } else if (ch === '/' && next === '*') {
      inBlock = true;
      i++;
    }
  }
}

const abiVersionMatch = rustLibSrc.match(/pub const NANOCELL_FFI_ABI_VERSION:\s*u32\s*=\s*(\d+)\s*;/);
if (!abiVersionMatch) {
  errors.push('Missing NANOCELL_FFI_ABI_VERSION constant in crates/nanocell-ffi/src/lib.rs.');
}
const headerAbiMatch = headerSrc.match(/#define\s+NANOCELL_FFI_ABI_VERSION\s+(\d+)u?/);
if (!headerAbiMatch) {
  errors.push('Missing #define NANOCELL_FFI_ABI_VERSION in crates/nanocell-ffi/include/nanocell_ffi.h.');
} else if (abiVersionMatch && headerAbiMatch[1] !== abiVersionMatch[1]) {
  errors.push(
    `ABI version mismatch: Rust has ${abiVersionMatch[1]}, nanocell_ffi.h has ${headerAbiMatch[1]}.`
  );
}

const rustExports = extractRustExportsFromDir(rustSrcDir);
const headerDecls = extractHeaderDeclarations(headerSrc);

if (rustExports.size === 0) {
  errors.push('No #[no_mangle] extern "C" exports found in crates/nanocell-ffi/src.');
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
    errors.push(`Header declares '${name}', which is not exported by crates/nanocell-ffi/src.`);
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
