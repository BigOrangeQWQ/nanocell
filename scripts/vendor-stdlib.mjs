#!/usr/bin/env node
/**
 * Reproducibly bundle pinned official npm packages into standalone, zero-dependency
 * ESM modules under `crates/nanocell-core/stdlib/js/vendor/` using `esbuild`.
 *
 * Usage:
 *   node scripts/vendor-stdlib.mjs
 */
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const vendorDir = path.join(repoRoot, 'crates', 'nanocell-core', 'stdlib', 'js', 'vendor');
const manifestPath = path.join(vendorDir, 'VENDOR.json');

// Locate esbuild installed in the workspace
const require = createRequire(import.meta.url);
const esbuild = (() => {
  const candidates = [
    path.join(repoRoot, 'node_modules', '.pnpm', 'node_modules', 'esbuild'),
    path.join(repoRoot, 'harnesses', 'dsh', 'node_modules', 'esbuild'),
    'esbuild',
  ];
  for (const c of candidates) {
    try {
      return require(c);
    } catch {
      // try next
    }
  }
  throw new Error('Could not locate esbuild in workspace node_modules');
})();

const PACKAGES = [
  {
    name: 'zod',
    version: '3.24.2',
    entry: 'zod',
    outfile: 'zod.js',
  },
  {
    name: 'dayjs',
    version: '1.11.13',
    entry: 'dayjs',
    outfile: 'dayjs.js',
  },
  {
    name: 'yaml',
    version: '2.7.1',
    entry: 'yaml',
    outfile: 'yaml.js',
  },
  {
    name: 'smol-toml',
    version: '1.3.3',
    entry: 'smol-toml',
    outfile: 'toml.js',
  },
  {
    name: 'papaparse',
    version: '5.5.2',
    entry: 'papaparse',
    outfile: 'papaparse.js',
    browserEntry: true,
    shimEmptyStream: true,
  },
  {
    name: 'uuid',
    version: '11.1.0',
    entry: 'uuid',
    outfile: 'uuid.js',
    browserEntry: true,
  },
  {
    name: 'nanoid',
    version: '5.1.5',
    entry: 'nanoid',
    outfile: 'nanoid.js',
    browserEntry: true,
  },
];

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-vendor-js-'));
try {
  const deps = Object.fromEntries(PACKAGES.map((p) => [p.name, p.version]));
  fs.writeFileSync(
    path.join(tmpDir, 'package.json'),
    JSON.stringify({ name: 'nanocell-vendor-tmp', private: true, type: 'module', dependencies: deps }, null, 2)
  );

  console.log(`[vendor-stdlib] Installing ${PACKAGES.length} pinned packages in ${tmpDir}...`);
  execFileSync('npm', ['install', '--no-audit', '--no-fund', '--silent'], {
    cwd: tmpDir,
    stdio: 'inherit',
  });

  fs.mkdirSync(vendorDir, { recursive: true });
  const manifest = [];

  for (const pkg of PACKAGES) {
    const pkgJsonPath = path.join(tmpDir, 'node_modules', pkg.name, 'package.json');
    const pkgMeta = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
    const outPath = path.join(vendorDir, pkg.outfile);

    // Build using esbuild to a single self-contained ESM file
    const buildOpts = {
      stdin: {
        contents:
          pkg.name === 'dayjs'
            ? `import dayjs from 'dayjs';\nexport default dayjs;\nexport { dayjs };\n`
            : pkg.name === 'papaparse'
              ? `import Papa from 'papaparse';\nexport default Papa;\nexport const parse = Papa.parse;\nexport const unparse = Papa.unparse;\n`
              : `export * from '${pkg.entry}';\nimport * as __ns from '${pkg.entry}';\nexport default (__ns.default !== undefined ? __ns.default : __ns);\n`,
        resolveDir: tmpDir,
        loader: 'js',
      },
      bundle: true,
      format: 'esm',
      platform: pkg.browserEntry ? 'browser' : 'neutral',
      mainFields: pkg.browserEntry ? ['browser', 'module', 'main'] : ['module', 'main'],
      conditions: pkg.browserEntry ? ['browser', 'import', 'default'] : ['import', 'module', 'default'],
      target: ['es2022'],
      minify: true,
      legalComments: 'none',
      banner: {
        js: `// Vendored from ${pkg.name}@${pkgMeta.version} (${pkgMeta.license || 'MIT'}) via scripts/vendor-stdlib.mjs`,
      },
      plugins: pkg.shimEmptyStream
        ? [
            {
              name: 'shim-optional-stream',
              setup(build) {
                build.onResolve({ filter: /^stream$/ }, () => ({ path: 'stream', namespace: 'shim' }));
                build.onLoad({ filter: /.*/, namespace: 'shim' }, () => ({
                  contents: 'export class Duplex {} export default { Duplex };',
                  loader: 'js',
                }));
              },
            },
          ]
        : [],
      outfile: outPath,
    };

    await esbuild.build(buildOpts);
    const content = fs.readFileSync(outPath);
    const sha256 = crypto.createHash('sha256').update(content).digest('hex');
    manifest.push({
      name: pkg.name,
      version: pkgMeta.version,
      license: pkgMeta.license || 'MIT',
      file: pkg.outfile,
      bytes: content.byteLength,
      sha256,
    });
    console.log(
      `[vendor-stdlib] Bundled ${pkg.name}@${pkgMeta.version} -> vendor/${pkg.outfile} (${(content.byteLength / 1024).toFixed(1)} KiB)`
    );
  }

  fs.writeFileSync(manifestPath, JSON.stringify({ generatedBy: 'scripts/vendor-stdlib.mjs', packages: manifest }, null, 2) + '\n');
  console.log(`[vendor-stdlib] Wrote ${manifestPath}`);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
