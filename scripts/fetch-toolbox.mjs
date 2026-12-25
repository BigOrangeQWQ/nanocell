#!/usr/bin/env node
/**
 * Fetch prebuilt WASI 0.3 `.wasm` toolbox bundles from a GitHub Release
 * (default: highest `toolbox-v<x>.<y>.<z>` matching root `package.json`'s `x.y`
 * minor track, with automatic fallback to the highest available `toolbox-v*`
 * release if the new `x.y` track has not been published yet) or restore them
 * from a local archive directory (`--from-dir`).
 *
 * Versioning policy:
 *   - `x.y` stays synced with Nanocell's major.minor track (`0.3.x`, `0.4.x`, ...).
 *   - `z` increments independently for WASI toolbox rebuilds (`toolbox-v0.3.0`,
 *     `toolbox-v0.3.1`, `toolbox-v0.3.2`, ...) without requiring a Nanocell bump.
 *
 * Suites:
 *   - `base`   -> `dist/toolbox-wasm/base/`   (16 WASI 0.3 CLI components + brush.wasm)
 *   - `office` -> `dist/toolbox-wasm/office/` (11 office/pdf/media components)
 *   - `typst`  -> `dist/toolbox-wasm/typst/`  (1 typst component)
 *   - `all`    -> all three suites (default)
 *
 * Usage:
 *   node scripts/fetch-toolbox.mjs
 *   node scripts/fetch-toolbox.mjs --suite base
 *   node scripts/fetch-toolbox.mjs --track 0.3
 *   node scripts/fetch-toolbox.mjs --tag toolbox-v0.3.0 --force
 *   node scripts/fetch-toolbox.mjs --from-dir dist/toolbox-snapshot --suite all
 *   node scripts/fetch-toolbox.mjs --allow-missing
 */

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { extractArchive, repoRoot, sha256File } from './_lib.mjs';

function resolveDefaultTrack() {
  const rootPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
  const m = /^(\d+)\.(\d+)/.exec(String(rootPkg.version || '0.0.0'));
  return m ? `${m[1]}.${m[2]}` : '0.0';
}

const DEFAULT_REPO = process.env.NANOCELL_TOOLBOX_REPO || 'nanocell-labs/wasi-toolbox';
const LEGACY_FALLBACK_REPO = 'nanocell-labs/nanocell';
const DEFAULT_TRACK = resolveDefaultTrack();
const STAMP_FILE = '.toolbox-sha256';

const SUITES = {
  base: {
    assetPrefix: 'nanocell-toolbox-',
    assetPattern: /^nanocell-toolbox-(?!office-|typst-).+\.tar\.gz$/,
    destDir: path.join(repoRoot, 'dist/toolbox-wasm/base'),
    manifestPath: null,
    expectedCount: 13,
  },
  office: {
    assetPrefix: 'nanocell-toolbox-office-',
    assetPattern: /^nanocell-toolbox-office-.+\.tar\.gz$/,
    destDir: path.join(repoRoot, 'dist/toolbox-wasm/office'),
    manifestPath: null,
    expectedCount: 10,
  },
  typst: {
    assetPrefix: 'nanocell-toolbox-typst-',
    assetPattern: /^nanocell-toolbox-typst-.+\.tar\.gz$/,
    destDir: path.join(repoRoot, 'dist/toolbox-wasm/typst'),
    manifestPath: null,
    expectedCount: 1,
  },
};

function parseToolboxTagSemver(tagName) {
  const m = /^toolbox-v(\d+)\.(\d+)\.(\d+)$/.exec(tagName);
  if (!m) return null;
  return {
    tag: tagName,
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    track: `${m[1]}.${m[2]}`,
  };
}

function compareParsedSemverDesc(a, b) {
  if (a.major !== b.major) return b.major - a.major;
  if (a.minor !== b.minor) return b.minor - a.minor;
  return b.patch - a.patch;
}

function parseArgs(argv) {
  let repo = DEFAULT_REPO;
  let tag = process.env.NANOCELL_TOOLBOX_TAG?.trim() || null;
  let track = DEFAULT_TRACK;
  let fallbackPrevious = null;
  let suite = 'all';
  let fromDir = null;
  let force = false;
  let allowMissing = false;
  let verifyChecksums = true;
  let syncManifests = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--repo' && i + 1 < argv.length) {
      repo = argv[++i];
    } else if (arg === '--tag' && i + 1 < argv.length) {
      tag = argv[++i];
    } else if (arg === '--track' && i + 1 < argv.length) {
      track = argv[++i].replace(/^toolbox-v?/, '').replace(/^v/, '');
    } else if (arg === '--fallback-previous') {
      fallbackPrevious = true;
    } else if (arg === '--no-fallback') {
      fallbackPrevious = false;
    } else if (arg === '--suite' && i + 1 < argv.length) {
      suite = argv[++i];
    } else if (arg === '--from-dir' && i + 1 < argv.length) {
      fromDir = path.resolve(repoRoot, argv[++i]);
    } else if (arg === '--force') {
      force = true;
    } else if (arg === '--allow-missing') {
      allowMissing = true;
    } else if (arg === '--no-verify-checksums') {
      verifyChecksums = false;
    } else if (arg === '--sync-manifests') {
      syncManifests = true;
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        [
          'Usage: node scripts/fetch-toolbox.mjs [options]',
          '',
          'Options:',
          '  --suite <base|office|typst|all>  Toolbox suites to fetch (default: all)',
          '  --repo <owner/name>              GitHub repository (default: nanocell-labs/nanocell)',
          `  --track <x.y>                    Minor track to resolve latest toolbox-v<x>.<y>.<z> (default: ${DEFAULT_TRACK})`,
          '  --tag <release-tag>              Explicit GitHub Release tag (e.g. toolbox-v0.3.2); skips track resolution',
          '  --fallback-previous              Fall back to highest toolbox-v* release if track has no release yet',
          '  --no-fallback                    Disable automatic fallback when target track has no release yet',
          '  --from-dir <dir>                 Restore from local archive directory instead of downloading',
          '  --force                          Re-extract even if local stamp matches checksum',
          '  --allow-missing                  Exit 0 if no matching remote release/asset exists yet',
          '  --no-verify-checksums            Skip SHA256SUMS.txt verification',
          '  --sync-manifests                 Stamp sha256 digests into nanocell-toolbox.toml manifests',
        ].join('\n')
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  const suiteList =
    suite === 'all'
      ? ['base', 'office', 'typst']
      : suite
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);

  for (const s of suiteList) {
    if (!SUITES[s]) {
      throw new Error(`Unknown suite '${s}'. Expected one of: base, office, typst, all`);
    }
  }

  const allowFallback = fallbackPrevious !== null ? fallbackPrevious : !tag;

  return {
    repo,
    tag,
    track,
    allowFallback,
    suiteList,
    fromDir,
    force,
    allowMissing,
    verifyChecksums,
    syncManifests,
  };
}

function buildAuthHeaders() {
  const token = process.env.GH_TOKEN || process.env.GITHUB_TOKEN || '';
  const headers = { 'User-Agent': 'nanocell-fetch-toolbox' };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

async function resolveTagForTrack(repo, track, allowFallback, { ignoreNotFound = false } = {}) {
  const res = await fetch(`https://api.github.com/repos/${repo}/releases?per_page=100`, {
    headers: {
      ...buildAuthHeaders(),
      Accept: 'application/vnd.github+json',
    },
  });
  if (res.status === 404 && ignoreNotFound) {
    return null;
  }
  if (!res.ok) {
    throw new Error(
      `HTTP ${res.status} querying releases for ${repo} to resolve track 'toolbox-v${track}.*'`
    );
  }
  const releases = await res.json();
  if (!Array.isArray(releases)) {
    return null;
  }

  const parsed = releases
    .filter((r) => !r.draft && typeof r?.tag_name === 'string')
    .map((r) => parseToolboxTagSemver(r.tag_name))
    .filter(Boolean)
    .sort(compareParsedSemverDesc);

  const inTrack = parsed.find((item) => item.track === track);
  if (inTrack) {
    console.log(`[fetch-toolbox] resolved track v${track}.x -> ${inTrack.tag}`);
    return inTrack.tag;
  }

  if (allowFallback && parsed.length > 0) {
    const latest = parsed[0];
    console.log(
      `[fetch-toolbox] No 'toolbox-v${track}.*' release found yet; falling back to latest available '${latest.tag}'.`
    );
    return latest.tag;
  }

  return null;
}

async function downloadFile(url, destPath, { allowMissing = false } = {}) {
  const res = await fetch(url, {
    headers: buildAuthHeaders(),
    redirect: 'follow',
  });
  if (res.status === 404 && allowMissing) {
    return false;
  }
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} downloading ${url}`);
  }
  const buf = Buffer.from(await res.arrayBuffer());
  fs.mkdirSync(path.dirname(destPath), { recursive: true });
  fs.writeFileSync(destPath, buf);
  return true;
}

function parseChecksums(text) {
  const map = new Map();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(line);
    if (match) {
      map.set(match[2].trim(), match[1].toLowerCase());
    }
  }
  return map;
}

function findFileRecursive(dir, filename) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      const found = findFileRecursive(full, filename);
      if (found) return found;
    } else if (entry.name === filename) {
      return full;
    }
  }
  return null;
}

function findLocalAsset(dirPath, assetPattern) {
  if (!fs.existsSync(dirPath)) return null;
  const matches = fs
    .readdirSync(dirPath)
    .filter((f) => assetPattern.test(f))
    .sort();
  if (matches.length === 0) return null;
  return path.join(dirPath, matches[matches.length - 1]);
}

function installFromArchive(archivePath, destDir, stampSha) {
  const tmpExtract = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-toolbox-extract-'));
  try {
    const extractedRoot = extractArchive(archivePath, tmpExtract);
    const wasmSrcDir = fs.existsSync(path.join(extractedRoot, 'wasm'))
      ? path.join(extractedRoot, 'wasm')
      : extractedRoot;

    const wasmFiles = fs
      .readdirSync(wasmSrcDir)
      .filter((f) => f.endsWith('.wasm'))
      .sort();
    if (wasmFiles.length === 0) {
      throw new Error(`Archive ${archivePath} did not contain any .wasm files`);
    }

    fs.mkdirSync(destDir, { recursive: true });
    for (const file of wasmFiles) {
      fs.copyFileSync(path.join(wasmSrcDir, file), path.join(destDir, file));
    }
    for (const manifestFile of ['nanocell-toolbox.toml', 'toolbox-manifest.json']) {
      const manifestSrc = path.join(extractedRoot, manifestFile);
      if (fs.existsSync(manifestSrc)) {
        fs.copyFileSync(manifestSrc, path.join(destDir, manifestFile));
      }
    }
    if (stampSha) {
      fs.writeFileSync(path.join(destDir, STAMP_FILE), `${stampSha}\n`, 'utf8');
    }
    return wasmFiles.length;
  } finally {
    fs.rmSync(tmpExtract, { recursive: true, force: true });
  }
}

function isUpToDate(destDir, expectedSha, expectedCount) {
  const stampPath = path.join(destDir, STAMP_FILE);
  if (!expectedSha || !fs.existsSync(stampPath)) return false;
  const currentSha = fs.readFileSync(stampPath, 'utf8').trim().toLowerCase();
  if (currentSha !== expectedSha.toLowerCase()) return false;
  const wasmCount = fs
    .readdirSync(destDir)
    .filter((f) => f.endsWith('.wasm')).length;
  return wasmCount >= expectedCount;
}

function stampManifestChecksums(manifestPath) {
  if (!manifestPath || !fs.existsSync(manifestPath)) return;
  const pkgDir = path.dirname(manifestPath);
  const raw = fs.readFileSync(manifestPath, 'utf8').replace(/\r\n/g, '\n');
  const blocks = raw.split(/(?=\[\[components\]\])/);
  let stamped = 0;

  const updatedBlocks = blocks.map((block) => {
    if (!block.startsWith('[[components]]')) return block;
    const wasmMatch = /^wasm\s*=\s*"([^"]+)"/m.exec(block);
    if (!wasmMatch) return block;
    const wasmAbs = path.join(pkgDir, wasmMatch[1]);
    if (!fs.existsSync(wasmAbs)) {
      throw new Error(`Cannot stamp sha256 for missing component: ${wasmAbs}`);
    }
    const sha = sha256File(wasmAbs);
    stamped++;
    if (/^sha256\s*=\s*"[^"]*"/m.test(block)) {
      return block.replace(/^sha256\s*=\s*"[^"]*"/m, `sha256 = "${sha}"`);
    }
    return block.replace(/^(wasm\s*=\s*"[^"]*")/m, `$1\nsha256 = "${sha}"`);
  });

  fs.writeFileSync(manifestPath, updatedBlocks.join(''), 'utf8');
  console.log(
    `[fetch-toolbox] stamped ${stamped} sha256 digest(s) into ${path.relative(repoRoot, manifestPath)}`
  );
}

async function main() {
  const {
    repo,
    tag: explicitTag,
    track,
    allowFallback,
    suiteList,
    fromDir,
    force,
    allowMissing,
    verifyChecksums,
    syncManifests,
  } = parseArgs(process.argv.slice(2));

  let resolvedRepo = repo;
  let tag = explicitTag;
  if (!fromDir && !tag) {
    tag = await resolveTagForTrack(resolvedRepo, track, allowFallback, {
      ignoreNotFound: resolvedRepo !== LEGACY_FALLBACK_REPO,
    });
    if (!tag && resolvedRepo !== LEGACY_FALLBACK_REPO) {
      const legacyTag = await resolveTagForTrack(LEGACY_FALLBACK_REPO, track, allowFallback);
      if (legacyTag) {
        console.log(
          `[fetch-toolbox] No accessible toolbox release in ${resolvedRepo}; falling back to ${LEGACY_FALLBACK_REPO}@${legacyTag}.`
        );
        resolvedRepo = LEGACY_FALLBACK_REPO;
        tag = legacyTag;
      }
    }
    if (!tag) {
      if (allowMissing) {
        console.log(
          `[fetch-toolbox] No toolbox-v${track}.* release found at ${repo} (--allow-missing set); skipping baseline fetch.`
        );
        return;
      }
      throw new Error(
        `No 'toolbox-v${track}.*' release found in ${repo}. Publish an initial toolbox-v${track}.0 pre-release first.`
      );
    }
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-toolbox-fetch-'));
  try {
    let checksums = null;
    const baseUrl = tag
      ? `https://github.com/${resolvedRepo}/releases/download/${encodeURIComponent(tag)}`
      : null;

    if (fromDir) {
      const localSumsPath = path.join(fromDir, 'SHA256SUMS.txt');
      if (verifyChecksums && fs.existsSync(localSumsPath)) {
        checksums = parseChecksums(fs.readFileSync(localSumsPath, 'utf8'));
      }
    } else if (verifyChecksums) {
      const sumsPath = path.join(tmpDir, 'SHA256SUMS.txt');
      const ok = await downloadFile(`${baseUrl}/SHA256SUMS.txt`, sumsPath, {
        allowMissing: true,
      });
      if (ok) {
        checksums = parseChecksums(fs.readFileSync(sumsPath, 'utf8'));
      } else if (allowMissing) {
        console.log(
          `[fetch-toolbox] No release assets found at ${repo}@${tag} (--allow-missing set); skipping baseline fetch.`
        );
        return;
      } else {
        throw new Error(
          `Could not download SHA256SUMS.txt from ${baseUrl}/SHA256SUMS.txt. ` +
            `Has the '${tag}' release been published yet?`
        );
      }
    }

    for (const suiteName of suiteList) {
      const spec = SUITES[suiteName];
      const versionLabel = tag ? tag.replace(/^toolbox-v?/, '').replace(/^v/, '') : '0.0.0';
      const defaultAssetName = `${spec.assetPrefix}${versionLabel}.tar.gz`;

      let archivePath;
      let assetName = defaultAssetName;

      if (fromDir) {
        archivePath = findLocalAsset(fromDir, spec.assetPattern);
        if (!archivePath) {
          if (allowMissing) {
            console.log(
              `[fetch-toolbox] (${suiteName}) not found in ${path.relative(repoRoot, fromDir)}; skipping.`
            );
            continue;
          }
          throw new Error(`Missing ${spec.assetPrefix}*.tar.gz in ${fromDir}`);
        }
        assetName = path.basename(archivePath);
      } else {
        if (checksums) {
          const matchedKey = [...checksums.keys()].find((k) => spec.assetPattern.test(k));
          if (matchedKey) {
            assetName = matchedKey;
          }
        }

        const expectedSha = checksums?.get(assetName) ?? null;
        if (!force && isUpToDate(spec.destDir, expectedSha, spec.expectedCount)) {
          console.log(
            `[fetch-toolbox] (${suiteName}) up-to-date (${expectedSha.slice(0, 12)}) -> ${path.relative(repoRoot, spec.destDir)}`
          );
          continue;
        }

        archivePath = path.join(tmpDir, assetName);
        const url = `${baseUrl}/${assetName}`;
        console.log(`[fetch-toolbox] (${suiteName}) downloading ${url}`);
        const ok = await downloadFile(url, archivePath, { allowMissing });
        if (!ok) {
          console.log(
            `[fetch-toolbox] (${suiteName}) ${assetName} not present at ${tag}; skipping.`
          );
          continue;
        }
      }

      const actualSha = sha256File(archivePath);
      const expectedSha = checksums?.get(assetName) ?? null;
      if (verifyChecksums && expectedSha && actualSha !== expectedSha) {
        throw new Error(
          `SHA256 mismatch for ${assetName}: expected ${expectedSha}, got ${actualSha}`
        );
      }

      if (!force && isUpToDate(spec.destDir, actualSha, spec.expectedCount)) {
        console.log(
          `[fetch-toolbox] (${suiteName}) up-to-date (${actualSha.slice(0, 12)}) -> ${path.relative(repoRoot, spec.destDir)}`
        );
        continue;
      }

      const count = installFromArchive(archivePath, spec.destDir, actualSha);
      console.log(
        `[fetch-toolbox] (${suiteName}) installed ${count} .wasm components (${actualSha.slice(0, 12)}) -> ${path.relative(repoRoot, spec.destDir)}`
      );
    }

    // Ensure `brush.wasm` (owned by `nanocell-labs/nanocell`) is present alongside base CLI tools
    // when the base suite was fetched from `nanocell-labs/wasi-toolbox` (which omits `brush.wasm`).
    if (!fromDir && suiteList.includes('base')) {
      const brushPath = path.join(SUITES.base.destDir, 'brush.wasm');
      if (!fs.existsSync(brushPath)) {
        const brushTag = await resolveTagForTrack(LEGACY_FALLBACK_REPO, track, true);
        if (brushTag) {
          const brushVer = brushTag.replace(/^toolbox-v?/, '').replace(/^v/, '');
          const legacyArchive = path.join(tmpDir, `legacy-base-${brushVer}.tar.gz`);
          const legacyUrl = `https://github.com/${LEGACY_FALLBACK_REPO}/releases/download/${encodeURIComponent(brushTag)}/nanocell-toolbox-${brushVer}.tar.gz`;
          console.log(`[fetch-toolbox] (brush) fetching brush.wasm from ${LEGACY_FALLBACK_REPO}@${brushTag}`);
          const ok = await downloadFile(legacyUrl, legacyArchive, { allowMissing: true });
          if (ok) {
            const extractDir = path.join(tmpDir, 'brush-extract');
            extractArchive(legacyArchive, extractDir);
            const foundBrush = findFileRecursive(extractDir, 'brush.wasm');
            if (foundBrush) {
              fs.copyFileSync(foundBrush, brushPath);
              console.log(`[fetch-toolbox] (brush) installed brush.wasm -> ${path.relative(repoRoot, brushPath)}`);
            }
          }
        }
      }
    }

    if (syncManifests) {
      for (const suiteName of suiteList) {
        const spec = SUITES[suiteName];
        if (spec.manifestPath && fs.existsSync(spec.destDir)) {
          stampManifestChecksums(spec.manifestPath);
        }
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(`[fetch-toolbox] FAILED: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
