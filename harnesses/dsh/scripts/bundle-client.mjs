import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(scriptDir, '..');
const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8'));
const pkgId = String(pkgJson.name);
const entryPoint = path.join(pkgDir, 'src/client/index.ts');
const outFile = path.join(pkgDir, 'dist/client.js');

// External modules provided by DSH's web shell (`ClientModuleSystem` seed table).
const ALLOWED_EXTERNALS = new Set(['react']);

const banner = [
  `window.__ModuleLoader__.load({id:${JSON.stringify(pkgId)},factory:(require)=>{`,
  `var module={exports:{}};var exports=module.exports;`,
].join('');

const footer = [
  `if(module.exports&&typeof module.exports==="object"&&!(Symbol.toStringTag in module.exports)){`,
  `Object.defineProperty(module.exports,Symbol.toStringTag,{value:"Module"});`,
  `}`,
  `return module.exports;`,
  `}});`,
].join('');

/**
 * Bundle purity gate mirroring `@deepseek-ai/dsh-client-modules` runtime rules.
 * @param {string} [file] Bundle to inspect.
 */
export function assertClientBundle(file = outFile) {
  const bundled = fs.readFileSync(file, 'utf8');
  if (!bundled.startsWith(`window.__ModuleLoader__.load({id:${JSON.stringify(pkgId)}`)) {
    throw new Error(`bundle-client: ${file} missing __ModuleLoader__.load registration for ${pkgId}`);
  }

  const requirePattern = /\brequire\(\s*["'`]([^"'`]+)["'`]\s*\)/g;
  const unexpected = new Set();
  for (const match of bundled.matchAll(requirePattern)) {
    const spec = match[1];
    if (!ALLOWED_EXTERNALS.has(spec)) {
      unexpected.add(spec);
    }
  }
  if (unexpected.size > 0) {
    throw new Error(
      `bundle-client: forbidden external require() in browser bundle ${file}: ${[...unexpected].join(', ')}`
    );
  }
}

function clientBuildOptions() {
  return {
    entryPoints: [entryPoint],
    outfile: outFile,
    bundle: true,
    platform: 'browser',
    format: 'cjs',
    target: ['es2022'],
    external: [...ALLOWED_EXTERNALS],
    sourcemap: true,
    banner: { js: banner },
    footer: { js: footer },
    logLevel: 'info',
  };
}

/** Build `dist/client.js` once and enforce the bundle purity gate. */
export async function buildClient() {
  await esbuild.build(clientBuildOptions());
  assertClientBundle();
}

/**
 * Rebuild `dist/client.js` on changes. DSH's client HMR transport
 * (`@deepseek-ai/dsh-client-hmr`) stat-polls this artifact and hot-swaps the
 * plugin in open Web pages after each successful rebuild.
 * @returns {Promise<import('esbuild').BuildContext>} the watch context; call `dispose()` to stop watching.
 */
export async function watchClient() {
  const context = await esbuild.context({
    ...clientBuildOptions(),
    plugins: [
      {
        name: 'nanocell-client-purity',
        setup(build) {
          build.onEnd((result) => {
            if (result.errors.length > 0) return;
            try {
              assertClientBundle();
            } catch (error) {
              // Keep watching: the next successful edit can replace the bad bundle.
              console.error(error instanceof Error ? error.message : String(error));
            }
          });
        },
      },
    ],
  });
  await context.watch();
  return context;
}

const isMain =
  process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  if (process.argv.includes('--watch')) {
    const context = await watchClient();
    const stop = () => {
      void context.dispose().finally(() => process.exit(0));
    };
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
  } else {
    await buildClient();
  }
}
