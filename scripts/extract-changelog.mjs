#!/usr/bin/env node
/**
 * Extract bilingual release notes for a specific version from CHANGELOG.md and CHANGELOG_CN.md.
 *
 * Looks for an exact `## [<version>]` section first (e.g. `## [0.4.0] - 2026-12-21`).
 * When `--allow-unreleased` is set and the version heading does not exist yet
 * (e.g. prereleases like `0.3.0-rc.1`), falls back to `## [Unreleased]`.
 *
 * When `CHANGELOG_CN.md` exists (unless `--no-cn` is passed), both files are validated
 * and merged into bilingual release notes (`English` + `简体中文`).
 *
 * Usage:
 *   node scripts/extract-changelog.mjs --version 0.3.0-rc.1 --allow-unreleased --out dist/release-notes.md
 *   node scripts/extract-changelog.mjs --version v0.4.0 --allow-unreleased --verify-only
 *   node scripts/extract-changelog.mjs --allow-unreleased --verify-only
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { repoRoot } from './_lib.mjs';

const argv = process.argv.slice(2);
let changelogPath = path.join(repoRoot, 'CHANGELOG.md');
let customEnPath = false;
let changelogCnPath = path.join(repoRoot, 'CHANGELOG_CN.md');
let customCnPath = false;
let disableCn = false;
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
    customEnPath = true;
  } else if (arg === '--changelog-cn' && i + 1 < argv.length) {
    changelogCnPath = path.resolve(repoRoot, argv[++i]);
    customCnPath = true;
  } else if (arg === '--no-cn') {
    disableCn = true;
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
      'Usage: node scripts/extract-changelog.mjs [--version <semver>] [--changelog <path>] [--changelog-cn <path>] [--no-cn] [--out <path>] [--allow-unreleased] [--verify-only] [--github-output <path>]'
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

/**
 * Parse top-level Keep-a-Changelog `## [...]` sections into `{ key, heading, body }`.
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

function extractFromFile(filePath, targetVersion, allowFallback) {
  if (!fs.existsSync(filePath)) {
    console.error(`[extract-changelog] Missing changelog file: ${filePath}`);
    process.exit(1);
  }
  const raw = fs.readFileSync(filePath, 'utf8').replace(/\r\n/g, '\n');
  const sections = parseSections(raw);
  const exactSection = sections.find((s) => s.key === targetVersion);
  const unreleasedSection = sections.find((s) => s.key.toLowerCase() === 'unreleased');

  if (exactSection && exactSection.body.length > 0) {
    return { body: exactSection.body, source: 'version' };
  }
  if (allowFallback && unreleasedSection && unreleasedSection.body.length > 0) {
    return { body: unreleasedSection.body, source: 'unreleased' };
  }

  const available = sections.map((s) => `[${s.key}]`).join(', ') || '(none)';
  console.error(
    `[extract-changelog] No non-empty release notes found for version '${targetVersion}'` +
      (allowFallback ? " (or '[Unreleased]')" : '') +
      ` in ${path.relative(repoRoot, filePath)}. Available sections: ${available}`
  );
  process.exit(1);
}

const en = extractFromFile(changelogPath, version, allowUnreleased);

const useCn = !disableCn && (customCnPath || (!customEnPath && fs.existsSync(changelogCnPath)));
const cn = useCn ? extractFromFile(changelogCnPath, version, allowUnreleased) : null;

const hasBreaking =
  /BREAKINGCHANGE:/i.test(en.body) || (cn ? /BREAKINGCHANGE:/i.test(cn.body) : false);

const notes = cn
  ? `[English](#english) | [简体中文](#简体中文)\n\n## English\n\n${en.body}\n\n---\n\n## 简体中文\n\n${cn.body}\n`
  : `${en.body}\n`;

if (githubOutput) {
  const lines = [
    `source=${en.source}`,
    `has_breaking=${hasBreaking ? 'true' : 'false'}`,
    `has_cn=${cn ? 'true' : 'false'}`,
  ];
  if (cn) {
    lines.push(`source_cn=${cn.source}`);
  }
  fs.appendFileSync(githubOutput, `${lines.join('\n')}\n`, 'utf8');
}

if (verifyOnly) {
  console.log(
    `[extract-changelog] OK: version=${version} source=${en.source}` +
      (cn ? ` source_cn=${cn.source}` : ' cn=disabled') +
      ` has_breaking=${hasBreaking} (${notes.length} bytes)`
  );
  process.exit(0);
}

if (outPath) {
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, notes, 'utf8');
  console.log(
    `[extract-changelog] Wrote ${path.relative(repoRoot, outPath)} (version=${version}, source=${en.source}` +
      (cn ? `, source_cn=${cn.source}` : '') +
      `, has_breaking=${hasBreaking})`
  );
} else {
  process.stdout.write(notes);
}
