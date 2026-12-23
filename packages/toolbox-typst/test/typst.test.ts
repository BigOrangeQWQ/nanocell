import * as fs from 'node:fs';
import { describe, expect, it } from 'vitest';
import { createNanocell } from '../../core/dist/index.js';
import {
  TYPST_TOOLBOX_MANIFEST,
  WASM_DIR,
  registerTypstToolbox,
  resolveTypstWasmPath,
  typst,
} from '../src/index.js';

describe('@nanocell/toolbox-typst', () => {
  it('exposes manifest and typst.wasm component', () => {
    expect(TYPST_TOOLBOX_MANIFEST.id).toBe('typst');
    expect(TYPST_TOOLBOX_MANIFEST.packageName).toBe('@nanocell/toolbox-typst');
    expect(fs.existsSync(WASM_DIR)).toBe(true);
    expect(fs.existsSync(resolveTypstWasmPath())).toBe(true);
  });

  it(
    'compiles Typst markup to PDF and SVG inside Nanocell Core Sandbox and lists bundled fonts',
    { timeout: 120_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      const reg = registerTypstToolbox(cell);
      expect(reg.commands).toEqual(['typst']);

      cell.seedFiles({
        'report.typ': [
          '#set page(paper: "a4", margin: 2cm)',
          '= Quarterly Review',
          '',
          'Revenue reached *\\$4.2M* in Q4.',
          '',
          '#table(columns: 2, [Metric], [Value], [Growth], [+24%])',
        ].join('\n'),
      });

      const res = await cell.exec(`
        set -e
        typst --version
        typst fonts | head -n 5
        typst compile /work/report.typ /work/report.pdf
        typst compile /work/report.typ /work/report.svg
      `);
      expect(res.exitCode, res.stderr).toBe(0);
      expect(res.stdout).toContain('typst 0.15.1');
      expect(res.stdout).toContain('Libertinus Serif');

      const pdfBytes = cell.fs.readFile('/work/report.pdf');
      expect(new TextDecoder().decode(pdfBytes.subarray(0, 5))).toBe('%PDF-');
      expect(pdfBytes.length).toBeGreaterThan(1000);

      const svgText = new TextDecoder().decode(cell.fs.readFile('/work/report.svg'));
      expect(svgText).toContain('<svg');
    }
  );

  it('composes cleanly via functional typst() plugin with cell.load(...) and exposes cell.plugins metadata', async () => {
    await using cell = createNanocell({ os: false }).load(typst());
    expect(cell.plugins.has('typst')).toBe(true);
    expect(cell.plugins.get('typst')).toMatchObject({
      id: 'typst',
      name: '@nanocell/toolbox-typst',
      kind: 'toolbox',
      commands: ['typst'],
    });
    const res = await cell.exec('typst --version', { runtime: 'bash' });
    expect(res.exitCode, res.stderr).toBe(0);
    expect(res.stdout).toContain('typst 0.15.1');
  });
});
