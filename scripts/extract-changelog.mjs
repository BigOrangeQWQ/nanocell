#!/usr/bin/env node
/**
 * Extract release notes for a specific version from CHANGELOG.md.
 *
 * Looks for an exact `## [<version>]` section first (e.g. `## [0.4.0] - 2026-12-21`).
 * When `--allow-unreleased` is set and the version heading does not exist yet,
 * falls back to `## [Unreleased]`.
 *
 * Usage:
 *   node scripts/extract-changelog.mjs --version 0.4.0 --out dist/release-notes.md
 *   node scripts/extract-changelog.mjs --version v0.4.0 --allow-unreleased --verify-only
 *   node scripts/extract-changelog.mjs --allow-unreleased --verify-only
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { repoRoot } from './_lib.mjs';

const argv = process.argv.slice(2);
let changelogPath = path.join(repoRoot, 'CHANGELOG.md');
let versionArg = '';
let outPath = '';
let allowUnreleased = false;
let verifyOnly = false;
let githubOutput = '';

for (let i = 0; i < argv.length; i++) {
  const arg = argv[i];
  if (arg === '--version' && i + 1 < argv.length) {
    versionArg = argv[++i];
  } else if (arg === '--changelog' && i + 1 < argv.length) {
    changelogPath = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--out' && i + 1 < argv.length) {
    outPath = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--allow-unreleased') {
    allowUnreleased = true;
  } else if (arg === '--verify-only') {
    verifyOnly = true;
  } else if (arg === '--github-output' && i + 1 < argv.length) {
    githubOutput = argv[++i];
  } else if (arg === '-h' || arg === '--help') {
    console.log(
      'Usage: node scripts/extract-changelog.mjs [--version <semver>] [--changelog <path>] [--out <path>] [--allow-unreleased] [--verify-only] [--github-output <path>]'
    );
    process.exit(0);
  } else {
    console.error(`Unknown argument: ${arg}`);
    process.exit(2);
  }
}

if (!versionArg) {
  const rootPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
  versionArg = rootPkg.version;
}
const version = versionArg.replace(/^v/, '');

if (!fs.existsSync(changelogPath)) {
  console.error(`[extract-changelog] Missing changelog file: ${changelogPath}`);
  process.exit(1);
}

const raw = fs.readFileSync(changelogPath, 'utf8').replace(/\r\n/g, '\n');

/**
 * Parse top-level Keep-a-Changelog `## [...]` sections into `{ title, body }`.
 */
function parseSections(markdown) {
  const lines = markdown.split('\n');
  const sections = [];
  let current = null;

  for (const line of lines) {
    const match = /^##\s+\[([^\]]+)\](.*)$/.exec(line);
    if (match) {
      if (current) {
        current.body = current.lines.join('\n').trim();
        sections.push(current);
      }
      current = {
        key: match[1].trim(),
        heading: line.trim(),
        lines: [],
        body: '',
      };
    } else if (current) {
      current.lines.push(line);
    }
  }
  if (current) {
    current.body = current.lines.join('\n').trim();
    sections.push(current);
  }
  return sections;
}

const sections = parseSections(raw);
const exactSection = sections.find((s) => s.key === version);
const unreleasedSection = sections.find((s) => s.key.toLowerCase() === 'unreleased');

let selected = null;
let source = '';

if (exactSection && exactSection.body.length > 0) {
  selected = exactSection;
  source = 'version';
} else if (allowUnreleased && unreleasedSection && unreleasedSection.body.length > 0) {
  selected = unreleasedSection;
  source = 'unreleased';
} else {
  const available = sections.map((s) => `[${s.key}]`).join(', ') || '(none)';
  console.error(
    `[extract-changelog] No non-empty release notes found for version '${version}'` +
      (allowUnreleased ? " (or '[Unreleased]')" : '') +
      ` in ${path.relative(repoRoot, changelogPath)}. Available sections: ${available}`
  );
  process.exit(1);
}

const hasBreaking = /BREAKINGCHANGE:/i.test(selected.body);
const notes = selected.body + '\n';

if (githubOutput) {
  fs.appendFileSync(
    githubOutput,
    `source=${source}\nhas_breaking=${hasBreaking ? 'true' : 'false'}\n`,
    'utf8'
  );
}

if (verifyOnly) {
  console.log(
    `[extract-changelog] OK: version=${version} source=${source} has_breaking=${hasBreaking} (${notes.length} bytes)`
  );
  process.exit(0);
}

if (outPath) {
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, notes, 'utf8');
  console.log(
    `[extract-changelog] Wrote ${path.relative(repoRoot, outPath)} (version=${version}, source=${source}, has_breaking=${hasBreaking})`
  );
} else {
  process.stdout.write(notes);
}
