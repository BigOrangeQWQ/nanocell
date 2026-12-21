/**
 * Shared helpers for resolving the host packages watched by the development
 * loop and rendering the DSH `hmr` row that points at their build output.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';

export function toPosix(value) {
  return value.split(path.sep).join('/');
}

/** Deepest directory that contains every given directory. */
function commonAncestor(dirs) {
  const split = dirs.map((dir) => path.resolve(dir).split(path.sep));
  let prefix = split[0] ?? [];
  for (const parts of split.slice(1)) {
    let index = 0;
    while (index < prefix.length && index < parts.length && prefix[index] === parts[index]) index += 1;
    prefix = prefix.slice(0, index);
  }
  return prefix.join(path.sep) || path.sep;
}

function resolveDistDir(dir) {
  const tsconfigPath = path.join(dir, 'tsconfig.json');
  if (!fs.existsSync(tsconfigPath)) throw new Error(`no tsconfig.json in ${dir}`);
  let outDir = 'dist';
  try {
    const tsconfig = JSON.parse(fs.readFileSync(tsconfigPath, 'utf8'));
    if (typeof tsconfig?.compilerOptions?.outDir === 'string') outDir = tsconfig.compilerOptions.outDir;
  } catch {
    // Fall back to the workspace convention; tsc will report real config errors.
  }
  const distDir = path.resolve(dir, outDir);
  if (!fs.existsSync(distDir)) {
    throw new Error(
      `${distDir} does not exist yet - run "pnpm build" from the repository root once before starting the dev loop`
    );
  }
  return distDir;
}

/**
 * Resolve and validate the plugin package plus extra workspace packages.
 * @param {string} pluginDir absolute path to harnesses/dsh
 * @param {string[]} extraDirs absolute paths passed with --extra
 * @returns {{ dir: string, distDir: string }[]}
 */
export function resolvePackages(pluginDir, extraDirs) {
  const seen = new Set();
  const packages = [];
  for (const candidate of [pluginDir, ...extraDirs]) {
    let dir;
    try {
      dir = fs.realpathSync(candidate);
    } catch {
      throw new Error(`no such package directory: ${candidate}`);
    }
    if (seen.has(dir)) continue;
    seen.add(dir);
    packages.push({ dir, distDir: resolveDistDir(dir) });
  }
  return packages;
}

/**
 * Directory holding the default WASI toolbox components, when this checkout has one.
 * DSH's `hmr` root also watches it so rebuilt `*.wasm` files emit `hmr/change`;
 * dsh-nanocell resets the shared native engine in response.
 * @param {string} pluginDir absolute path to harnesses/dsh
 * @returns {string | undefined} canonical wasm directory
 */
export function resolveWasmDir(pluginDir) {
  const dir = path.resolve(pluginDir, '../../packages/runtime-brush/wasm');
  return fs.existsSync(dir) ? fs.realpathSync(dir) : undefined;
}

/** YAML `hmr` row pointing DSH's host watcher at the built dist directories. */
export function renderHmrRow(packages, { header = true, extraWatchDirs = [] } = {}) {
  const base = commonAncestor([...packages.map((pkg) => pkg.dir), ...extraWatchDirs]);
  const roots = [
    ...packages.map((pkg) => toPosix(path.relative(base, pkg.distDir))),
    ...extraWatchDirs.map((dir) => toPosix(path.relative(base, dir))),
  ];
  const lines = [];
  if (header) {
    lines.push(
      '# Append this row to the cordis.patch.yml of the profile you are iterating in.',
      '# With it, every host rebuild restarts dsh-nanocell in that DSH process: live sandboxes',
      '# and in-flight commands are disposed, while profile config and conversation history stay.',
      '# Extra roots (the runtime-brush wasm directory) do not reload the plugin: DSH emits',
      '# hmr/change for them and dsh-nanocell resets the shared native engine in place.',
      '# Omit the row for safe client-only hot reload; host rebuilds are then picked up at the',
      '# next profile recomposition (touch the profile patch file) or restart.',
      '# `config` replaces the row config wholesale. `base` keeps root paths relative and short.'
    );
  }
  lines.push('- id: hmr', '  config:', `    base: ${JSON.stringify(base)}`, '    root:');
  for (const root of roots) lines.push(`      - ${JSON.stringify(root)}`);
  return lines.join('\n') + '\n';
}
