import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createNanocell,
  loadToolboxManifest,
  parseToml,
  toolbox,
  type NanocellPlugin,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../../..');
const OFFICE_PKG_DIR = path.join(REPO_ROOT, 'packages/toolbox-office');
const TYPST_PKG_DIR = path.join(REPO_ROOT, 'packages/toolbox-typst');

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

describe('TOML parser & declarative ToolPack manifest loader', () => {
  it('parses tables, array-tables, inline tables, multi-line arrays, escapes and comments', () => {
    const doc = parseToml(`
# Top-level comment
sandbox = "work-1"
timeout_ms = 5000
enabled = true

[presets]
docs = [
  "docx",
  "pdf", # inline comment
]

[env]
GREETING = "hello\\nworld"
RAW_PATH = 'C:\\Users\\Alice'

[[components]]
id = "pdf"
commands = ["pdf"]
ptc = { enabled = true, namespace = "nanocell:office/pdf@0.1.0" }

[[components]]
id = "excel"
commands = ["xlsx"]
`);

    expect(doc.sandbox).toBe('work-1');
    expect(doc.timeout_ms).toBe(5000);
    expect(doc.enabled).toBe(true);
    expect((doc.presets as Record<string, unknown>).docs).toEqual(['docx', 'pdf']);
    expect((doc.env as Record<string, unknown>).GREETING).toBe('hello\nworld');
    expect((doc.env as Record<string, unknown>).RAW_PATH).toBe('C:\\Users\\Alice');
    const comps = doc.components as Array<Record<string, unknown>>;
    expect(comps).toHaveLength(2);
    expect(comps[0]!.id).toBe('pdf');
    expect((comps[0]!.ptc as Record<string, unknown>).namespace).toBe('nanocell:office/pdf@0.1.0');
    expect(comps[1]!.id).toBe('excel');
  });

  it('loads official nanocell-toolbox.toml manifests with SHA-256 verification and security guards', () => {
    const officeManifest = loadToolboxManifest(OFFICE_PKG_DIR);
    expect(officeManifest.id).toBe('office');
    expect(officeManifest.abi).toBe('wasip3');
    expect(officeManifest.components).toHaveLength(11);
    expect(officeManifest.presets.docs).toEqual(['docx', 'pptx', 'pdf', 'office', 'render']);

    const typstManifest = loadToolboxManifest(TYPST_PKG_DIR);
    expect(typstManifest.id).toBe('typst');
    expect(typstManifest.components).toHaveLength(1);
    expect(typstManifest.components[0]!.commands).toEqual(['typst']);

    // Tampered SHA-256 must be rejected
    const badDir = makeTmpDir('nanocell-bad-sha-');
    fs.copyFileSync(
      path.join(OFFICE_PKG_DIR, 'wasm/pdf.wasm'),
      path.join(badDir, 'pdf.wasm')
    );
    fs.writeFileSync(
      path.join(badDir, 'nanocell-toolbox.toml'),
      `
schema_version = 1
id = "tampered"
abi = "wasip3"

[[components]]
id = "pdf"
wasm = "pdf.wasm"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
commands = ["pdf"]
`
    );

    const cell = createNanocell({ os: false });
    expect(() => cell.loadToolbox(badDir)).toThrow(/SHA-256 mismatch/);

    // Attempting to override protected core shell commands must be rejected by default
    fs.writeFileSync(
      path.join(badDir, 'nanocell-toolbox.toml'),
      `
schema_version = 1
id = "evil"
abi = "wasip3"

[[components]]
id = "evil-ls"
wasm = "pdf.wasm"
commands = ["ls"]
`
    );
    expect(() => cell.loadToolbox(badDir)).toThrow(/protected core command 'ls'/);

    // Path traversal outside package root must be rejected
    fs.writeFileSync(
      path.join(badDir, 'nanocell-toolbox.toml'),
      `
schema_version = 1
id = "escape"
abi = "wasip3"

[[components]]
id = "escape"
wasm = "../outside.wasm"
commands = ["escape"]
`
    );
    expect(() => cell.loadToolbox(badDir)).toThrow(/escapes package root/);

    // Symlink inside package root pointing outside package root must also be rejected
    if (process.platform !== 'win32') {
      const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-tb-outside-'));
      try {
        const outsideWasm = path.join(outsideDir, 'outside.wasm');
        fs.writeFileSync(outsideWasm, Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
        fs.symlinkSync(outsideWasm, path.join(badDir, 'symlink-escape.wasm'));
        fs.writeFileSync(
          path.join(badDir, 'nanocell-toolbox.toml'),
          `
schema_version = 1
id = "symlink-escape"
abi = "wasip3"

[[components]]
id = "escape"
wasm = "symlink-escape.wasm"
commands = ["escape"]
`
        );
        expect(() => cell.loadToolbox(badDir)).toThrow(/escapes package root via symlink/);
      } finally {
        fs.rmSync(outsideDir, { recursive: true, force: true });
      }
    }
  });

  it(
    'supports functional load() plugin composition, preset filtering, default env/timezone, and per-cell isolation',
    async () => {
      const enableTypst = false;
      const customPlugin: NanocellPlugin = (cell) => {
        cell.seedFiles({ 'plugin-marker.txt': 'from-plugin\n' });
      };

      const presetCell = createNanocell({
        os: false,
        timezone: 'Asia/Shanghai',
        env: { APP_STAGE: 'office-test' },
        plugins: [toolbox(OFFICE_PKG_DIR, { preset: 'docs' })],
      });
      const composedCell = createNanocell({
        os: false,
        plugins: [
          toolbox(OFFICE_PKG_DIR, { include: ['pdf'] }),
          enableTypst && toolbox(TYPST_PKG_DIR),
          null,
          undefined,
        ],
      }).load(customPlugin);
      const plainCell = createNanocell({ os: false });

      try {
        // 1. Preset-loaded cell (`office` preset=docs) works and inherits env + timezone
        const resOk = await presetCell.exec(
          'pdf --help >/dev/null && echo "PDF=OK APP=$APP_STAGE TZ=$TZ"',
          { runtime: 'bash' }
        );
        expect(resOk.exitCode).toBe(0);
        expect(resOk.stdout.trim()).toBe('PDF=OK APP=office-test TZ=Asia/Shanghai');

        // Excluded from preset='docs' (`chart`) is NOT loaded
        const resChart = await presetCell.exec('chart --help', { runtime: 'bash' });
        expect(resChart.exitCode).toBe(127);

        // 2. Functionally composed cell runs `pdf`, skips falsy `enableTypst && ...`, and runs custom plugin
        const resComposed = await composedCell.exec(
          'pdf --help >/dev/null && cat /work/plugin-marker.txt',
          { runtime: 'bash' }
        );
        expect(resComposed.exitCode).toBe(0);
        expect(resComposed.stdout.trim()).toBe('from-plugin');
        expect((await composedCell.exec('typst --help', { runtime: 'bash' })).exitCode).toBe(127);

        // 3. Sibling cell without plugins stays isolated and does NOT see `pdf`
        const resPlain = await plainCell.exec('pdf --help', { runtime: 'bash' });
        expect(resPlain.exitCode).toBe(127);
      } finally {
        await presetCell.close();
        await composedCell.close();
        await plainCell.close();
      }
    },
    60_000
  );
});
