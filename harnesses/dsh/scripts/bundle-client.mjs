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

await esbuild.build({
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
});

// Bundle purity gate mirroring `@deepseek-ai/dsh-client-modules` runtime rules
const bundled = fs.readFileSync(outFile, 'utf8');
if (!bundled.startsWith(`window.__ModuleLoader__.load({id:${JSON.stringify(pkgId)}`)) {
  throw new Error(`bundle-client: ${outFile} missing __ModuleLoader__.load registration for ${pkgId}`);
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
    `bundle-client: forbidden external require() in browser bundle ${outFile}: ${[...unexpected].join(', ')}`
  );
}
