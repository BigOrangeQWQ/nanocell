#!/usr/bin/env node
/**
 * Cross-compile the 5 upstream Rust CLI crates (`coreutils`, `rg`, `sed`, `diffutils`, `awk-rs`)
 * to WASI 0.3 (`wasm32-wasip3`) with `nanocell-wasi-init-cwd` injected at `main()` startup so
 * every toolbox component honors `wasi:cli/environment.get-initial-cwd` and runs cleanly with a
 * single `/` root preopen.
 *
 * Uses the canonical single release profile (`opt-level="s"`, fat LTO, `codegen-units=1`,
 * `strip=true`, `panic="abort"`) followed by Binaryen `wasm-opt -Os` when available.
 *
 * Usage:
 *   node scripts/build-upstream-toolbox-wasm.mjs --all
 *   node scripts/build-upstream-toolbox-wasm.mjs --component coreutils --out-dir dist/toolbox-overrides
 */

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { repoRoot, runCommand } from './_lib.mjs';
import { findWasmOpt, optimizeWasmFile } from './optimize-toolbox-wasm.mjs';

const WASM_TARGET = 'wasm32-wasip3';

const UPSTREAM_COMPONENTS = {
  coreutils: {
    crateDir: 'coreutils-0.13.0',
    outputName: 'coreutils.wasm',
    binName: 'coreutils',
    mainRelPath: 'src/bin/coreutils.rs',
    mainPattern: /fn main\(\)\s*->\s*ExitCode\s*\{/,
    extraCargoArgs: ['--no-default-features', '--features', 'feat_wasm', '--bin', 'coreutils'],
    uucoreDir: 'uucore-0.13.0',
  },
  rg: {
    crateDir: 'ripgrep-16.0.0',
    outputName: 'rg.wasm',
    binName: 'rg',
    mainRelPath: 'crates/core/main.rs',
    mainPattern: /fn main\(\)\s*->\s*ExitCode\s*\{/,
    extraCargoArgs: ['--bin', 'rg'],
    grepCliDir: 'grep-cli-0.1.13',
  },
  sed: {
    crateDir: 'sed-0.3.0',
    outputName: 'sed.wasm',
    binName: 'sed',
    mainRelPath: 'src/bin/sed.rs',
    mainPattern: /fn main\(\)\s*\{/,
    extraCargoArgs: ['--bin', 'sed'],
    uucoreDir: 'uucore-0.12.0',
  },
  diffutils: {
    crateDir: 'diffutils-0.6.0',
    outputName: 'diffutils.wasm',
    binName: 'diffutils',
    mainRelPath: 'src/main.rs',
    mainPattern: /fn main\(\)\s*->\s*ExitCode\s*\{/,
    extraCargoArgs: ['--bin', 'diffutils'],
  },
  'awk-rs': {
    crateDir: 'awk-rs-0.2.0',
    outputName: 'awk-rs.wasm',
    binName: 'awk-rs',
    mainRelPath: 'src/main.rs',
    mainPattern: /fn main\(\)\s*\{/,
    extraCargoArgs: ['--bin', 'awk-rs'],
  },
};

function findCrateInCargoCache(crateDirName) {
  const cargoHome = process.env.CARGO_HOME || path.join(os.homedir(), '.cargo');
  const regSrc = path.join(cargoHome, 'registry', 'src');
  if (!fs.existsSync(regSrc)) {
    throw new Error(`Cargo registry src directory not found at ${regSrc}`);
  }
  for (const idx of fs.readdirSync(regSrc)) {
    const candidate = path.join(regSrc, idx, crateDirName);
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    `Upstream crate '${crateDirName}' not found in ${regSrc}. Run 'cargo fetch' or install it into cargo cache first.`
  );
}

function preparePatchedUucore(uucoreDirName, buildRoot) {
  const src = findCrateInCargoCache(uucoreDirName);
  const dst = path.join(buildRoot, uucoreDirName);
  if (!fs.existsSync(dst)) {
    fs.cpSync(src, dst, { recursive: true });
    const fsRs = path.join(dst, 'src', 'lib', 'features', 'fs.rs');
    let content = fs.readFileSync(fsRs, 'utf8');
    content = content.replaceAll(
      'target_env = "p2"',
      'any(target_env = "p2", target_env = "p3")'
    );
    fs.writeFileSync(fsRs, content, 'utf8');

    // Patch `build.rs` so copied `uucore` still discovers `uu_*-<ver>/locales/en-US.ftl`
    // in the real Cargo registry cache (matching `CARGO_PKG_VERSION` to avoid duplicate arms).
    const buildRs = path.join(dst, 'build.rs');
    let buildContent = fs.readFileSync(buildRs, 'utf8');
    const regTarget = `    let Some(registry_dir) = Path::new(&manifest_dir).parent() else {
        return Ok(()); // nothing to scan
    };`;
    const regReplacement = `    let registry_dir_override = env::var("UUCORE_REGISTRY_SRC_DIR").ok().map(PathBuf::from);
    let Some(registry_dir) = registry_dir_override
        .as_deref()
        .or_else(|| Path::new(&manifest_dir).parent())
    else {
        return Ok(()); // nothing to scan
    };`;
    if (!buildContent.includes(regTarget)) {
      throw new Error(`Failed to locate registry_dir lookup in ${buildRs}`);
    }
    buildContent = buildContent.replace(regTarget, regReplacement);

    const verTarget = `let Some((util_part, _)) = dir_name.split_once('-') &&`;
    const verReplacement = `let Some((util_part, ver)) = dir_name.split_once('-') &&
                ver == env!("CARGO_PKG_VERSION") &&`;
    if (!buildContent.includes(verTarget)) {
      throw new Error(`Failed to locate uu_* version match in ${buildRs}`);
    }
    buildContent = buildContent.replace(verTarget, verReplacement);
    fs.writeFileSync(buildRs, buildContent, 'utf8');
  }
  return { dst, registrySrcDir: path.dirname(src) };
}

function preparePatchedGrepCli(grepCliDirName, buildRoot) {
  const src = findCrateInCargoCache(grepCliDirName);
  const dst = path.join(buildRoot, grepCliDirName);
  if (!fs.existsSync(dst)) {
    fs.cpSync(src, dst, { recursive: true });
    const libRs = path.join(dst, 'src', 'lib.rs');
    let content = fs.readFileSync(libRs, 'utf8');
    const target = `    #[cfg(not(any(unix, windows)))]
    fn imp() -> bool {
        log::debug!("on non-{{Unix,Windows}}, assuming stdin is not readable");
        false
    }`;
    const replacement = `    #[cfg(not(any(unix, windows)))]
    fn imp() -> bool {
        std::env::var_os("NANOCELL_STDIN_READABLE").is_some_and(|v| v == "1")
    }`;
    if (!content.includes(target)) {
      throw new Error(`Failed to locate non-Unix/Windows is_readable_stdin() stub in ${libRs}`);
    }
    content = content.replace(target, replacement);
    fs.writeFileSync(libRs, content, 'utf8');
  }
  return dst;
}

function patchCrateWithInitCwd(workDir, spec, initCwdPath, patchCrates) {
  const cargoTomlPath = path.join(workDir, 'Cargo.toml');
  let cargoToml = fs.readFileSync(cargoTomlPath, 'utf8');
  if (!cargoToml.includes('nanocell-wasi-init-cwd')) {
    const depLine = `nanocell-wasi-init-cwd = { path = ${JSON.stringify(initCwdPath)} }\n`;
    if (cargoToml.includes('[dependencies]')) {
      cargoToml = cargoToml.replace('[dependencies]\n', `[dependencies]\n${depLine}`);
    } else {
      cargoToml += `\n[dependencies]\n${depLine}`;
    }
  }
  if (patchCrates.length > 0) {
    cargoToml += `\n[patch.crates-io]\n`;
    for (const [crateName, cratePath] of patchCrates) {
      cargoToml += `${crateName} = { path = ${JSON.stringify(cratePath)} }\n`;
    }
  }
  fs.writeFileSync(cargoTomlPath, cargoToml, 'utf8');

  const mainPath = path.join(workDir, spec.mainRelPath);
  let mainSrc = fs.readFileSync(mainPath, 'utf8');
  if (!mainSrc.includes('nanocell_wasi_init_cwd::init_cwd()')) {
    const match = mainSrc.match(spec.mainPattern);
    if (!match) {
      throw new Error(`Failed to locate fn main() in ${mainPath}`);
    }
    mainSrc = mainSrc.replace(
      spec.mainPattern,
      `${match[0]}\n    nanocell_wasi_init_cwd::init_cwd();`
    );
    fs.writeFileSync(mainPath, mainSrc, 'utf8');
  }
}

async function buildUpstreamComponent(name, { toolchain, outDir, wasmOptTool, buildRoot }) {
  const spec = UPSTREAM_COMPONENTS[name];
  if (!spec) {
    throw new Error(
      `Unknown upstream component '${name}'. Available: ${Object.keys(UPSTREAM_COMPONENTS).join(', ')}`
    );
  }

  const srcDir = findCrateInCargoCache(spec.crateDir);
  const workDir = path.join(buildRoot, name);
  fs.rmSync(workDir, { recursive: true, force: true });
  fs.cpSync(srcDir, workDir, { recursive: true });

  const initCwdPath = path.join(repoRoot, 'crates', 'nanocell-wasi-init-cwd');
  const patchCrates = [];
  const cargoEnv = { ...process.env, LANG: 'C', LC_ALL: 'C' };
  if (spec.uucoreDir) {
    const uucore = preparePatchedUucore(spec.uucoreDir, buildRoot);
    patchCrates.push(['uucore', uucore.dst]);
    cargoEnv.UUCORE_REGISTRY_SRC_DIR = uucore.registrySrcDir;
  }
  if (spec.grepCliDir) {
    patchCrates.push(['grep-cli', preparePatchedGrepCli(spec.grepCliDir, buildRoot)]);
  }
  patchCrateWithInitCwd(workDir, spec, initCwdPath, patchCrates);

  const cargoArgs = [
    `+${toolchain}`,
    'build',
    '--manifest-path',
    path.join(workDir, 'Cargo.toml'),
    '--target',
    WASM_TARGET,
    '--release',
    '--target-dir',
    path.join(buildRoot, 'target'),
    '--config',
    'profile.release.opt-level="s"',
    '--config',
    'profile.release.lto=true',
    '--config',
    'profile.release.codegen-units=1',
    '--config',
    'profile.release.strip=true',
    '--config',
    'profile.release.panic="abort"',
    ...spec.extraCargoArgs,
  ];

  console.log(`[build-upstream-toolbox-wasm] (${name}) cargo ${cargoArgs.join(' ')}`);
  runCommand('cargo', cargoArgs, { cwd: workDir, env: cargoEnv });

  const builtAbs = path.join(
    buildRoot,
    'target',
    WASM_TARGET,
    'release',
    `${spec.binName}.wasm`
  );
  if (!fs.existsSync(builtAbs)) {
    throw new Error(`Expected built wasm at ${builtAbs}`);
  }

  fs.mkdirSync(outDir, { recursive: true });
  const destAbs = path.join(outDir, spec.outputName);
  fs.copyFileSync(builtAbs, destAbs);

  if (wasmOptTool) {
    const r = await optimizeWasmFile(destAbs, destAbs, {
      wasmOptBin: wasmOptTool.bin,
      level: 'Os',
      stripCustom: true,
    });
    const pct = (((r.beforeBytes - r.afterBytes) / r.beforeBytes) * 100).toFixed(1);
    console.log(
      `[build-upstream-toolbox-wasm] wasm-opt -Os ${spec.outputName}: ${(r.beforeBytes / (1024 * 1024)).toFixed(2)} MB -> ${(r.afterBytes / (1024 * 1024)).toFixed(2)} MB (-${pct}%)`
    );
  }

  const raw = fs.readFileSync(destAbs);
  if (!raw.includes(Buffer.from('get-initial-cwd'))) {
    throw new Error(`Built ${spec.outputName} does not import get-initial-cwd!`);
  }
  if (spec.grepCliDir && !raw.includes(Buffer.from('NANOCELL_STDIN_READABLE'))) {
    throw new Error(`Built ${spec.outputName} does not contain patched NANOCELL_STDIN_READABLE check!`);
  }
  if (name === 'coreutils' && !raw.includes(Buffer.from('disorder:'))) {
    throw new Error(`Built ${spec.outputName} is missing embedded uutils en-US locale strings!`);
  }
  const mb = (raw.length / (1024 * 1024)).toFixed(2);
  console.log(
    `[build-upstream-toolbox-wasm] staged ${spec.outputName} (${mb} MB, initial-cwd=yes) -> ${path.relative(repoRoot, destAbs)}`
  );
}

async function main() {
  const args = process.argv.slice(2);
  let toolchain = 'nightly';
  let outDir = path.join(repoRoot, 'packages', 'toolbox', 'wasm');
  let noOpt = false;
  let buildAll = false;
  const selected = [];

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--all') buildAll = true;
    else if (a === '--no-opt') noOpt = true;
    else if (a === '--component' && args[i + 1]) selected.push(args[++i]);
    else if (a === '--toolchain' && args[i + 1]) toolchain = args[++i];
    else if (a === '--out-dir' && args[i + 1]) outDir = path.resolve(repoRoot, args[++i]);
  }

  const targets = buildAll ? Object.keys(UPSTREAM_COMPONENTS) : selected;
  if (targets.length === 0) {
    console.error(
      'Usage: node scripts/build-upstream-toolbox-wasm.mjs --all [--no-opt] | --component <name>'
    );
    process.exit(1);
  }

  const wasmOptTool = noOpt ? null : findWasmOpt();
  if (!noOpt && !wasmOptTool) {
    console.warn(
      '[build-upstream-toolbox-wasm] WARN: wasm-opt not found on PATH; skipping post-link wasm-opt -Os pass.'
    );
  }
  const buildRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-upstream-wasi-'));
  try {
    for (const name of targets) {
      await buildUpstreamComponent(name, { toolchain, outDir, wasmOptTool, buildRoot });
    }
  } finally {
    fs.rmSync(buildRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
