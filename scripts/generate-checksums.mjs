#!/usr/bin/env node
/**
 * Generate a GNU `sha256sum`-compatible checksum file across release artifacts.
 *
 * Usage:
 *   node scripts/generate-checksums.mjs --out dist/SHA256SUMS.txt file1 file2 ...
 *   node scripts/generate-checksums.mjs --out dist/SHA256SUMS.txt --dir dist/release-assets
 */

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';

function sha256File(filePath) {
  const hash = crypto.createHash('sha256');
  hash.update(fs.readFileSync(filePath));
  return hash.digest('hex');
}

const argv = process.argv.slice(2);
let outPath = null;
const dirs = [];
const files = [];

for (let i = 0; i < argv.length; i++) {
  const arg = argv[i];
  if (arg === '--out' && i + 1 < argv.length) {
    outPath = path.resolve(argv[++i]);
  } else if (arg === '--dir' && i + 1 < argv.length) {
    dirs.push(path.resolve(argv[++i]));
  } else if (arg === '--help' || arg === '-h') {
    console.log('Usage: node scripts/generate-checksums.mjs --out <SHA256SUMS.txt> [--dir <dir>] [files...]');
    process.exit(0);
  } else {
    files.push(path.resolve(arg));
  }
}

if (!outPath) {
  throw new Error('--out <path> is required.');
}

for (const dir of dirs) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isFile()) {
      const full = path.join(dir, entry.name);
      if (full !== outPath) {
        files.push(full);
      }
    }
  }
}

const uniqueFiles = [...new Set(files)].filter((f) => f !== outPath);
if (uniqueFiles.length === 0) {
  throw new Error('No input files provided for checksum generation.');
}

const rows = uniqueFiles.map((filePath) => {
  if (!fs.existsSync(filePath)) {
    throw new Error(`Checksum input file not found: ${filePath}`);
  }
  return {
    name: path.basename(filePath),
    digest: sha256File(filePath),
  };
});

rows.sort((a, b) => a.name.localeCompare(b.name));

fs.mkdirSync(path.dirname(outPath), { recursive: true });
const content = rows.map((r) => `${r.digest}  ${r.name}`).join('\n') + '\n';
fs.writeFileSync(outPath, content, 'utf8');
console.log(`[generate-checksums] wrote ${rows.length} entries to ${outPath}`);
