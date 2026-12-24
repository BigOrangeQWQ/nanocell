import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  configToNanocellOptions,
  createNanocell,
  createNanocellFromConfig,
  getActiveSandboxPath,
  getNanocellAotCacheDir,
  getNanocellCacheDir,
  getNanocellConfigDir,
  getNanocellDataDir,
  getNanocellOsDataDir,
  getNanocellOsImageCacheDir,
  getNanocellStateDir,
  getNanocellToolboxesDir,
  getSandboxesRootDir,
  loadNanocellConfig,
  parseNanocellConfigToml,
  resolveNanocellConfigPath,
  resolveNanocellStorage,
  type OsSandboxRuntimeOptions,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../../..');
const OFFICE_PKG_DIR = path.join(REPO_ROOT, 'packages/toolbox-office');
const TYPST_PKG_DIR = path.join(REPO_ROOT, 'packages/toolbox-typst');
const CLI_PATH = path.join(REPO_ROOT, 'packages/core/dist/cli.js');

const tmpDirs: string[] = [];

function makeTmpDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('XDG Base Directory layout & config.toml CLI startup', () => {
  it('follows XDG Base Directory spec and resolves config priority: explicit > NANOCELL_CONFIG > ./nanocell.toml > $XDG_CONFIG_HOME/nanocell/config.toml', () => {
    const workDir = makeTmpDir('nanocell-proj-');
    const xdgRoot = makeTmpDir('nanocell-xdg-');
    const xdgConfig = path.join(xdgRoot, 'config');
    const xdgData = path.join(xdgRoot, 'data');
    const xdgState = path.join(xdgRoot, 'state');
    const xdgCache = path.join(xdgRoot, 'cache');

    const explicitCfg = path.join(workDir, 'custom.toml');
    const envCfg = path.join(workDir, 'env.toml');
    const localCfg = path.join(workDir, 'nanocell.toml');
    const userCfg = path.join(xdgConfig, 'nanocell', 'config.toml');

    fs.mkdirSync(path.dirname(userCfg), { recursive: true });
    fs.writeFileSync(explicitCfg, 'sandbox = "explicit"\n');
    fs.writeFileSync(envCfg, 'sandbox = "env"\n');
    fs.writeFileSync(localCfg, 'sandbox = "local"\n');
    fs.writeFileSync(userCfg, 'sandbox = "user"\n');

    const envKeys = [
      'NANOCELL_HOME',
      'NANOCELL_CONFIG',
      'NANOCELL_CONFIG_DIR',
      'NANOCELL_DATA_DIR',
      'NANOCELL_STATE_DIR',
      'NANOCELL_CACHE_DIR',
      'XDG_CONFIG_HOME',
      'XDG_DATA_HOME',
      'XDG_STATE_HOME',
      'XDG_CACHE_HOME',
    ] as const;
    const savedEnv = Object.fromEntries(envKeys.map((k) => [k, process.env[k]]));

    try {
      for (const k of envKeys) delete process.env[k];
      process.env.XDG_CONFIG_HOME = xdgConfig;
      process.env.XDG_DATA_HOME = xdgData;
      process.env.XDG_STATE_HOME = xdgState;
      process.env.XDG_CACHE_HOME = xdgCache;

      // Verify XDG directory separation
      expect(getNanocellConfigDir()).toBe(path.join(xdgConfig, 'nanocell'));
      expect(getNanocellDataDir()).toBe(path.join(xdgData, 'nanocell'));
      expect(getNanocellStateDir()).toBe(path.join(xdgState, 'nanocell'));
      expect(getNanocellCacheDir()).toBe(path.join(xdgCache, 'nanocell'));
      expect(getSandboxesRootDir()).toBe(path.join(xdgData, 'nanocell', 'sandboxes'));
      expect(getActiveSandboxPath()).toBe(path.join(xdgState, 'nanocell', 'active-sandbox'));

      // 1. Explicit wins over everything
      expect(resolveNanocellConfigPath(explicitCfg, workDir)).toBe(explicitCfg);

      // 2. NANOCELL_CONFIG wins over local & user
      process.env.NANOCELL_CONFIG = envCfg;
      expect(resolveNanocellConfigPath(undefined, workDir)).toBe(envCfg);
      delete process.env.NANOCELL_CONFIG;

      // 3. Untrusted ./nanocell.toml in cwd is NOT auto-loaded by default (falls through to user config)
      expect(resolveNanocellConfigPath(undefined, workDir)).toBe(userCfg);

      // 3b. Opting into local config (`allowLocalConfig: true`) resolves ./nanocell.toml ahead of user config
      expect(resolveNanocellConfigPath(undefined, workDir, { allowLocalConfig: true })).toBe(
        localCfg
      );

      // 4. Removing ./nanocell.toml falls back to $XDG_CONFIG_HOME/nanocell/config.toml
      fs.rmSync(localCfg);
      expect(resolveNanocellConfigPath(undefined, workDir, { allowLocalConfig: true })).toBe(
        userCfg
      );

      // 5. Removing user config returns null
      fs.rmSync(userCfg);
      expect(resolveNanocellConfigPath(undefined, workDir)).toBeNull();
    } finally {
      for (const k of envKeys) {
        const prev = savedEnv[k];
        if (prev === undefined) delete process.env[k];
        else process.env[k] = prev;
      }
    }

    const parsed = parseNanocellConfigToml(`
sandbox = "demo"
runtime = "bash"
[policy]
default_access = "rw"
[[policy.rules]]
prefix = "/secret"
access = "deny"
`);
    expect(parsed.sandbox).toBe('demo');
    expect(parsed.runtime).toBe('bash');
    expect(parsed.policy?.rules).toEqual([{ prefix: '/secret', access: 'deny' }]);
    expect(loadNanocellConfig(explicitCfg).sandbox).toBe('explicit');

    expect(() => parseNanocellConfigToml('tier = "l2"\n')).toThrow(/Legacy 'tier'/);
    expect(() => parseNanocellConfigToml('[l3]\nenabled = false\n')).toThrow(/Legacy 'l3'/);
  });

  it(
    'creates a Nanocell instance from config.toml with enabled=true toolbox gating, preset, env, and timezone',
    async () => {
      const cfgDir = makeTmpDir('nanocell-cfg-sdk-');
      const relOffice = path.relative(cfgDir, OFFICE_PKG_DIR);
      const cfgPath = path.join(cfgDir, 'nanocell.toml');
      fs.writeFileSync(
        cfgPath,
        `
timezone = "Asia/Shanghai"

[os]
enabled = false

[env]
APP_STAGE = "office-test"

[toolboxes.office]
enabled = true
source = ${JSON.stringify(relOffice)}
preset = "docs"

[toolboxes.typst]
enabled = false
source = ${JSON.stringify(path.relative(cfgDir, TYPST_PKG_DIR))}
`
      );

      const enabledCell = createNanocellFromConfig(cfgPath);
      try {
        const resOk = await enabledCell.exec(
          'pdf --help >/dev/null && echo "PDF=OK APP=$APP_STAGE TZ=$TZ"',
          { runtime: 'bash' }
        );
        expect(resOk.exitCode).toBe(0);
        expect(resOk.stdout.trim()).toBe('PDF=OK APP=office-test TZ=Asia/Shanghai');

        // Disabled toolbox (`typst` enabled=false) is NOT loaded
        const resTypst = await enabledCell.exec('typst --help', { runtime: 'bash' });
        expect(resTypst.exitCode).toBe(127);

        // Excluded from preset='docs' (`chart`) is NOT loaded
        const resChart = await enabledCell.exec('chart --help', { runtime: 'bash' });
        expect(resChart.exitCode).toBe(127);
      } finally {
        await enabledCell.close();
      }
    },
    60_000
  );

  it(
    'starts nanocell CLI from -c/--config and auto-discovers XDG config.toml unless --no-config',
    () => {
      const xdgRoot = makeTmpDir('nanocell-cli-xdg-');
      const runCwd = makeTmpDir('nanocell-cli-cwd-');
      const xdgConfig = path.join(xdgRoot, 'config');
      const xdgData = path.join(xdgRoot, 'data');
      const xdgState = path.join(xdgRoot, 'state');
      const userCfg = path.join(xdgConfig, 'nanocell', 'config.toml');
      fs.mkdirSync(path.dirname(userCfg), { recursive: true });
      fs.writeFileSync(
        userCfg,
        `
sandbox = "cfg-box"
timezone = "Asia/Shanghai"

[os]
enabled = false

[env]
FROM_USER_CFG = "yes"

[toolboxes.office]
enabled = true
source = ${JSON.stringify(OFFICE_PKG_DIR)}
include = ["pdf"]
`
      );

      const baseEnv: NodeJS.ProcessEnv = {
        ...process.env,
        XDG_CONFIG_HOME: xdgConfig,
        XDG_DATA_HOME: xdgData,
        XDG_STATE_HOME: xdgState,
      };
      delete baseEnv.NANOCELL_CONFIG;
      delete baseEnv.NANOCELL_HOME;
      delete baseEnv.NANOCELL_CONFIG_DIR;
      delete baseEnv.NANOCELL_DATA_DIR;
      delete baseEnv.NANOCELL_STATE_DIR;

      // 1. Auto-discovers $XDG_CONFIG_HOME/nanocell/config.toml and persists sandbox under XDG_DATA_HOME
      const outAuto = execFileSync(
        process.execPath,
        [CLI_PATH, 'exec', 'pdf --help >/dev/null && echo "AUTO=$FROM_USER_CFG TZ=$TZ"'],
        { cwd: runCwd, env: baseEnv, encoding: 'utf8' }
      );
      expect(outAuto.trim()).toBe('AUTO=yes TZ=Asia/Shanghai');
      expect(
        fs.existsSync(path.join(xdgData, 'nanocell', 'sandboxes', 'cfg-box', 'vfs.sqlite'))
      ).toBe(true);

      // 2. --no-config ignores XDG config.toml (no FROM_USER_CFG, no pdf)
      const outNoCfg = execFileSync(
        process.execPath,
        [CLI_PATH, '--no-config', 'exec', '--no-os', 'echo "AUTO=${FROM_USER_CFG:-none}"'],
        { cwd: runCwd, env: baseEnv, encoding: 'utf8' }
      );
      expect(outNoCfg.trim()).toBe('AUTO=none');

      // 3. Explicit -c <file> overrides user config (both leading and after subcommand)
      const customCfg = path.join(runCwd, 'override.toml');
      fs.writeFileSync(
        customCfg,
        `
[os]
enabled = false

[env]
FROM_USER_CFG = "custom"
`
      );
      const outExplicit = execFileSync(
        process.execPath,
        [CLI_PATH, '-c', customCfg, 'exec', 'echo "CFG=$FROM_USER_CFG"'],
        { cwd: runCwd, env: baseEnv, encoding: 'utf8' }
      );
      expect(outExplicit.trim()).toBe('CFG=custom');
    },
    60_000
  );

  it('parses [limits] memory_mb / memory_bytes and mem_mib into NanocellOptions.limits.memoryBytes', () => {
    const fromTable = parseNanocellConfigToml(`
[limits]
memory_mb = 512
`);
    expect(fromTable.memMiB).toBe(512);
    expect(configToNanocellOptions(fromTable).limits?.memoryBytes).toBe(512 * 1024 * 1024);

    const fromTop = parseNanocellConfigToml(`mem_mib = 128\n`);
    expect(fromTop.memMiB).toBe(128);
    expect(configToNanocellOptions(fromTop).limits?.memoryBytes).toBe(128 * 1024 * 1024);

    const fromBytes = parseNanocellConfigToml(`
[limits]
memory_bytes = 67108864
`);
    expect(fromBytes.memMiB).toBe(64);
    expect(configToNanocellOptions(fromBytes).limits?.memoryBytes).toBe(64 * 1024 * 1024);

    expect(
      configToNanocellOptions(fromTable, { limits: { memoryBytes: 32 * 1024 * 1024 } }).limits
        ?.memoryBytes
    ).toBe(32 * 1024 * 1024);
  });

  it(
    'resolves injectable NanocellStoragePaths ({ rootDir } & per-slot overrides) and forwards AOT/OS/config paths',
    async () => {
      const rootDir = makeTmpDir('nanocell-storage-root-');
      const customCache = path.join(makeTmpDir('nanocell-storage-cache-'), 'fast-cache');
      const emptyCwd = makeTmpDir('nanocell-storage-cwd-');

      // 1. Single-root harness layout (`{ rootDir }`)
      const fromRoot = resolveNanocellStorage({ rootDir });
      expect(fromRoot).toEqual({
        configDir: path.join(rootDir, 'config'),
        dataDir: path.join(rootDir, 'data'),
        stateDir: path.join(rootDir, 'state'),
        cacheDir: path.join(rootDir, 'cache'),
      });
      expect(getNanocellAotCacheDir({ rootDir })).toBe(path.join(rootDir, 'cache', 'aot'));
      expect(getNanocellOsDataDir({ rootDir })).toBe(path.join(rootDir, 'data', 'os'));
      expect(getNanocellOsImageCacheDir({ rootDir })).toBe(
        path.join(rootDir, 'cache', 'os-images')
      );
      expect(getNanocellToolboxesDir({ rootDir })).toBe(path.join(rootDir, 'data', 'toolboxes'));

      // 2. Partial override layered over `{ rootDir }`
      const overridden = resolveNanocellStorage({ rootDir, cacheDir: customCache });
      expect(overridden.cacheDir).toBe(customCache);
      expect(overridden.dataDir).toBe(path.join(rootDir, 'data'));

      // 3. `resolveNanocellConfigPath` discovers `<storage.configDir>/config.toml`
      const harnessCfgPath = path.join(fromRoot.configDir, 'config.toml');
      fs.mkdirSync(fromRoot.configDir, { recursive: true });
      fs.writeFileSync(harnessCfgPath, 'sandbox = "from-harness-storage"\n');
      expect(resolveNanocellConfigPath(undefined, emptyCwd, { storage: { rootDir } })).toBe(
        harnessCfgPath
      );

      // 4. `createNanocell({ storage, os })` forwards `persist` to `dataDir/os/` and `distroCacheDir` to `cacheDir/os-images`
      let capturedOsOpts: OsSandboxRuntimeOptions | undefined;
      const cell = createNanocell({
        storage: { rootDir },
        os: {
          distro: 'debian',
          factory: (_host, opts) => {
            capturedOsOpts = opts;
            return {
              booted: true,
              exec: async () => ({
                exitCode: 0,
                signal: null,
                stdout: 'mock-os\n',
                stderr: '',
                durationMs: 1,
              }),
              stop: async () => {},
            };
          },
        },
      });

      try {
        expect(cell.storagePaths).toEqual(fromRoot);
        await cell.os.exec('echo hi');
        expect(capturedOsOpts?.persist).toBe(path.join(rootDir, 'data', 'os', 'debian-data.img'));
        expect(capturedOsOpts?.distroCacheDir).toBe(path.join(rootDir, 'cache', 'os-images'));

        // Executing bash materializes the AOT cache under `<storage.cacheDir>/aot`
        const res = await cell.exec('echo storage-aot-ok', { runtime: 'bash' });
        expect(res.exitCode).toBe(0);
        expect(res.stdout.trim()).toBe('storage-aot-ok');
        expect(fs.existsSync(path.join(rootDir, 'cache', 'aot'))).toBe(true);
      } finally {
        await cell.close();
      }
    },
    60_000
  );

  it(
    'honors NANOCELL_CACHE_DIR over harness fallbacks, on Windows defaults, and in standalone AOT + OS distro caches',
    async () => {
      const envKeys = [
        'NANOCELL_HOME',
        'NANOCELL_CONFIG_DIR',
        'NANOCELL_DATA_DIR',
        'NANOCELL_STATE_DIR',
        'NANOCELL_CACHE_DIR',
        'XDG_CONFIG_HOME',
        'XDG_DATA_HOME',
        'XDG_STATE_HOME',
        'XDG_CACHE_HOME',
        'APPDATA',
        'LOCALAPPDATA',
      ] as const;
      const savedEnv = Object.fromEntries(envKeys.map((k) => [k, process.env[k]]));
      const originalPlatform = process.platform;

      const envCacheDir = makeTmpDir('nanocell-env-cache-');
      const fallbackRoot = makeTmpDir('nanocell-fallback-root-');
      const explicitRoot = makeTmpDir('nanocell-explicit-root-');
      const fakeAppData = makeTmpDir('nanocell-win-appdata-');
      const fakeLocalAppData = makeTmpDir('nanocell-win-localappdata-');

      try {
        for (const k of envKeys) delete process.env[k];

        // 1. Windows defaults align across all 4 slots (`%APPDATA%\nanocell\config`,
        //    `%LOCALAPPDATA%\nanocell\{data,state,cache}` -> `<cacheDir>/aot`)
        process.env.APPDATA = fakeAppData;
        process.env.LOCALAPPDATA = fakeLocalAppData;
        Object.defineProperty(process, 'platform', { value: 'win32', configurable: true });
        expect(getNanocellConfigDir()).toBe(path.join(fakeAppData, 'nanocell', 'config'));
        expect(getNanocellDataDir()).toBe(path.join(fakeLocalAppData, 'nanocell', 'data'));
        expect(getNanocellStateDir()).toBe(path.join(fakeLocalAppData, 'nanocell', 'state'));
        expect(getNanocellCacheDir()).toBe(path.join(fakeLocalAppData, 'nanocell', 'cache'));
        expect(getNanocellAotCacheDir()).toBe(
          path.join(fakeLocalAppData, 'nanocell', 'cache', 'aot')
        );

        // 1b. Tilde expansion (`~/...` and `~\...`) resolves against os.homedir()
        process.env.NANOCELL_CACHE_DIR = '~\\custom-win-cache';
        expect(getNanocellCacheDir()).toBe(path.join(os.homedir(), 'custom-win-cache'));

        // 2. NANOCELL_CACHE_DIR wins over Windows LOCALAPPDATA and harness fallback
        process.env.NANOCELL_CACHE_DIR = envCacheDir;
        expect(getNanocellCacheDir()).toBe(envCacheDir);
        expect(getNanocellAotCacheDir()).toBe(path.join(envCacheDir, 'aot'));
        expect(getNanocellOsImageCacheDir()).toBe(path.join(envCacheDir, 'os-images'));
        expect(
          resolveNanocellStorage(undefined, {
            configDir: path.join(fallbackRoot, 'config'),
            dataDir: path.join(fallbackRoot, 'data'),
            stateDir: path.join(fallbackRoot, 'state'),
            cacheDir: path.join(fallbackRoot, 'cache'),
          })
        ).toEqual({
          configDir: path.join(fallbackRoot, 'config'),
          dataDir: path.join(fallbackRoot, 'data'),
          stateDir: path.join(fallbackRoot, 'state'),
          cacheDir: envCacheDir,
        });

        // Explicit storage overrides still win over NANOCELL_CACHE_DIR
        expect(
          resolveNanocellStorage(
            { rootDir: explicitRoot },
            { cacheDir: path.join(fallbackRoot, 'cache') }
          ).cacheDir
        ).toBe(path.join(explicitRoot, 'cache'));

        Object.defineProperty(process, 'platform', { value: originalPlatform, configurable: true });

        // 3. config.toml `[storage]` & `[os] distro_cache_dir` / `persist` support user customization
        const cfgDir = makeTmpDir('nanocell-toml-storage-');
        const parsedStorageCfg = parseNanocellConfigToml(
          `
[storage]
root_dir = "./store"
cache_dir = "~/nanocell-toml-cache"

[os]
distro = "debian"
distro_cache_dir = "./os-imgs"
persist = "./os-data/debian.img"
`,
          { configDir: cfgDir }
        );
        expect(parsedStorageCfg.storage).toEqual({
          rootDir: path.join(cfgDir, 'store'),
          cacheDir: '~/nanocell-toml-cache',
        });
        expect(parsedStorageCfg.os?.distroCacheDir).toBe(path.join(cfgDir, 'os-imgs'));
        expect(parsedStorageCfg.os?.persist).toBe(path.join(cfgDir, 'os-data', 'debian.img'));

        const fromTomlOpts = configToNanocellOptions(parsedStorageCfg);
        expect(resolveNanocellStorage(fromTomlOpts.storage)).toEqual({
          configDir: path.join(cfgDir, 'store', 'config'),
          dataDir: path.join(cfgDir, 'store', 'data'),
          stateDir: path.join(cfgDir, 'store', 'state'),
          cacheDir: path.join(os.homedir(), 'nanocell-toml-cache'),
        });
        const overriddenFromToml = configToNanocellOptions(parsedStorageCfg, {
          storage: { rootDir: explicitRoot },
        });
        expect(resolveNanocellStorage(overriddenFromToml.storage).cacheDir).toBe(
          path.join(explicitRoot, 'cache')
        );

        // 4. Standalone createNanocell (no `storage` option) forwards NANOCELL_CACHE_DIR to both
        //    OS Sandbox distroCacheDir (`<NANOCELL_CACHE_DIR>/os-images`) and AOT cache (`<NANOCELL_CACHE_DIR>/aot`)
        let capturedOsOpts: OsSandboxRuntimeOptions | undefined;
        const cell = createNanocell({
          os: {
            distro: 'debian',
            factory: (_host, opts) => {
              capturedOsOpts = opts;
              return {
                booted: true,
                exec: async () => ({
                  exitCode: 0,
                  signal: null,
                  stdout: 'mock-os\n',
                  stderr: '',
                  durationMs: 1,
                }),
                stop: async () => {},
              };
            },
          },
        });
        try {
          await cell.os.exec('echo hi');
          expect(capturedOsOpts?.distroCacheDir).toBe(path.join(envCacheDir, 'os-images'));

          const res = await cell.exec('echo env-cache-aot-ok', { runtime: 'bash' });
          expect(res.exitCode).toBe(0);
          expect(res.stdout.trim()).toBe('env-cache-aot-ok');
          expect(fs.existsSync(path.join(envCacheDir, 'aot'))).toBe(true);
        } finally {
          await cell.close();
        }
      } finally {
        Object.defineProperty(process, 'platform', { value: originalPlatform, configurable: true });
        for (const k of envKeys) {
          const prev = savedEnv[k];
          if (prev === undefined) delete process.env[k];
          else process.env[k] = prev;
        }
      }
    },
    60_000
  );
});
