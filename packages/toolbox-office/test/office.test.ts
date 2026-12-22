import { describe, expect, it } from 'vitest';
import * as fs from 'node:fs';
import { createNanocell } from '../../core/dist/index.js';
import {
  ALL_OFFICE_COMMAND_GROUPS,
  OFFICE_TOOLBOX_MANIFEST,
  WASM_DIR,
  listOfficeCommands,
  registerOfficeToolbox,
  resolveOfficeWasmPath,
} from '../src/index.js';

describe('@nanocell/toolbox-office', () => {
  it('exposes independent wasm components, manifest, and selective registration', () => {
    expect(OFFICE_TOOLBOX_MANIFEST.id).toBe('office');
    expect(OFFICE_TOOLBOX_MANIFEST.packageName).toBe('@nanocell/toolbox-office');
    expect(fs.existsSync(WASM_DIR)).toBe(true);

    for (const group of ALL_OFFICE_COMMAND_GROUPS) {
      const spec = OFFICE_TOOLBOX_MANIFEST.components[group];
      expect(fs.existsSync(resolveOfficeWasmPath(spec.wasmFile))).toBe(true);
    }

    const all = listOfficeCommands();
    expect(all).toEqual(
      expect.arrayContaining([
        'office',
        'office2md',
        'xlsx',
        'xlsx2csv',
        'xls2csv',
        'docx',
        'docx2txt',
        'doc2txt',
        'pptx',
        'pptx2txt',
        'ppt2txt',
        'pdf',
        'pdftotext',
        'pdfinfo',
        'pdfmerge',
        'pdfsplit',
      ])
    );

    const pdfOnly = listOfficeCommands({ include: ['pdf'] });
    expect(pdfOnly).toEqual(['pdf', 'pdftotext', 'pdfinfo', 'pdfmerge', 'pdfsplit']);

    const noAliases = listOfficeCommands({ include: ['pdf', 'excel'], aliases: false });
    expect(noAliases).toEqual(['pdf', 'xlsx']);

    const withoutPdf = listOfficeCommands({ exclude: ['pdf'] });
    expect(withoutPdf).not.toContain('pdf');
    expect(withoutPdf).not.toContain('pdftotext');
    expect(withoutPdf).toContain('xlsx');

    // Verify selective registration loads ONLY the requested .wasm file(s)
    const calls: Array<{ cmd: string; wasmPath: string; aliases?: string[] }> = [];
    const mockTarget = {
      registerWasip3File(cmd: string, wasmPath: string, opts?: { aliases?: string[] }) {
        calls.push({ cmd, wasmPath, aliases: opts?.aliases });
        return { ok: true };
      },
    };
    const selective = registerOfficeToolbox(mockTarget, { include: ['pdf'] });
    expect(selective.components).toHaveLength(1);
    expect(selective.components[0]?.id).toBe('pdf');
    expect(calls).toHaveLength(1);
    expect(calls[0]?.cmd).toBe('pdf');
    expect(calls[0]?.wasmPath.endsWith('pdf.wasm')).toBe(true);
    expect(calls[0]?.aliases).toEqual(['pdftotext', 'pdfinfo', 'pdfmerge', 'pdfsplit']);
  });

  it(
    'runs Excel write, read (csv/jsonl/md), edit, formulas, and jq piping inside Nanocell L2',
    { timeout: 60_000 },
    async () => {
      const cell = createNanocell({ l3: false });
      try {
        const reg = registerOfficeToolbox(cell);
        expect(reg.commands).toContain('xlsx');
        expect(cell.listCommands()).toContain('office2md');

        cell.seedFiles({
          'sales.csv': 'Product,Qty,Price\nWidget,10,25.5\nGadget,4,100\n',
        });

        const res = await cell.exec(`
          set -e
          xlsx write /work/sales.xlsx --from /work/sales.csv --sheet Sales --header-bold --autofit
          xlsx info /work/sales.xlsx --json
          echo "---JSONL---"
          xlsx read /work/sales.xlsx --sheet Sales --format jsonl | jq -c '{product: .Product, qty: .Qty}'
          echo "---EDIT---"
          xlsx edit /work/sales.xlsx -o /work/sales2.xlsx --set Sales!B2=20 --formula Sales!D2='=B2*C2' --add-sheet Summary --set Summary!A1='Total'
          xlsx info /work/sales2.xlsx --json
          echo "---CSV---"
          xlsx2csv /work/sales2.xlsx -s Sales
        `);

        expect(res.exitCode, res.stderr).toBe(0);
        expect(res.stdout).toContain('"sheetCount": 1');
        expect(res.stdout).toContain('{"product":"Widget","qty":10}');
        expect(res.stdout).toContain('{"product":"Gadget","qty":4}');
        expect(res.stdout).toContain('"sheetCount": 2');
        expect(res.stdout).toContain('Summary');
        expect(res.stdout).toContain('Widget,20,25.5');
      } finally {
        await cell.close();
      }
    }
  );

  it(
    'runs DOCX create, info, read, template replacement, docx2txt, and office2md',
    { timeout: 60_000 },
    async () => {
      const cell = createNanocell({ l3: false });
      try {
        registerOfficeToolbox(cell);

        cell.seedFiles({
          'draft.md': [
            '# Quarterly Report',
            '',
            'Prepared for {{client}} in {{region}}.',
            '',
            '| Metric | Value |',
            '| --- | --- |',
            '| Revenue | 42000 |',
          ].join('\n'),
          'vars.json': JSON.stringify({ client: 'Acme Labs', region: 'APAC 中文区' }),
        });

        const res = await cell.exec(`
          set -e
          docx create /work/report.docx --from /work/draft.md --title "Q4 Report"
          docx info /work/report.docx --json
          echo "---TEMPLATE---"
          docx template /work/report.docx -o /work/final.docx --vars /work/vars.json
          office2md /work/final.docx
          echo "---TXT---"
          docx2txt /work/final.docx
        `);

        expect(res.exitCode, res.stderr).toBe(0);
        expect(res.stdout).toContain('"title": "Q4 Report"');
        expect(res.stdout).toContain('"tableCount": 1');
        expect(res.stdout).toContain('Prepared for Acme Labs in APAC 中文区.');
        expect(res.stdout).toContain('| Revenue | 42000 |');
      } finally {
        await cell.close();
      }
    }
  );

  it(
    'runs PPTX create, info, notes extraction, template + keep-slides, and pptx2txt',
    { timeout: 60_000 },
    async () => {
      const cell = createNanocell({ l3: false });
      try {
        registerOfficeToolbox(cell);

        cell.seedFiles({
          'slides.md': [
            '# Intro for {{org}}',
            '- Point Alpha',
            '> Notes: Open with roadmap',
            '',
            '---',
            '',
            '# Deep Dive',
            '- Architecture overview',
            '> Notes: Show benchmark chart',
          ].join('\n'),
        });

        const res = await cell.exec(`
          set -e
          pptx create /work/deck.pptx --from /work/slides.md
          pptx info /work/deck.pptx --json
          echo "---READ---"
          pptx read /work/deck.pptx --slides 1-2 --format md --notes
          echo "---TEMPLATE---"
          pptx template /work/deck.pptx -o /work/short.pptx --var org=Nanocell --keep-slides 1
          pptx info /work/short.pptx --json
          pptx2txt /work/short.pptx
        `);

        expect(res.exitCode, res.stderr).toBe(0);
        expect(res.stdout).toContain('"slideCount": 2');
        expect(res.stdout).toContain('Open with roadmap');
        expect(res.stdout).toContain('Show benchmark chart');
        expect(res.stdout).toContain('"slideCount": 1');
        expect(res.stdout).toContain('Intro for Nanocell');
      } finally {
        await cell.close();
      }
    }
  );

  it(
    'runs PDF create, info/pdfinfo, pdftotext, merge, split, rotate, delete, meta, and office2md',
    { timeout: 60_000 },
    async () => {
      const cell = createNanocell({ l3: false });
      try {
        registerOfficeToolbox(cell);

        cell.seedFiles({
          'p1.md': '# Page One\n\nFirst document body text.',
          'p2.md': '# Page Two\n\nSecond document body text.',
        });

        const res = await cell.exec(`
          set -e
          pdf create /work/a.pdf --from /work/p1.md --title "Part A"
          pdf create /work/b.pdf --from /work/p2.md --title "Part B"
          pdfmerge /work/a.pdf /work/b.pdf -o /work/merged.pdf
          pdfinfo /work/merged.pdf
          echo "---TEXT---"
          pdftotext -f 2 -l 2 /work/merged.pdf -
          echo "---META---"
          pdf meta /work/merged.pdf --set title="Merged Doc" --set author="Nanocell 测试" -o /work/meta.pdf
          pdf meta /work/meta.pdf --json
          echo "---ROTATE-DELETE---"
          pdf rotate /work/meta.pdf -o /work/rot.pdf --pages 1 --angle 90
          pdf delete /work/rot.pdf -o /work/one.pdf --pages 2
          pdf info /work/one.pdf --json
          echo "---SPLIT---"
          pdfsplit /work/merged.pdf -o /work/parts --every 1
          ls /work/parts
          echo "---OFFICE2MD---"
          office2md /work/merged.pdf --pages 1-2
        `);

        expect(res.exitCode, res.stderr).toBe(0);
        expect(res.stdout).toContain('Pages:          2');
        expect(res.stdout).toContain('Second document body text.');
        expect(res.stdout).toContain('"title": "Merged Doc"');
        expect(res.stdout).toContain('"author": "Nanocell 测试"');
        expect(res.stdout).toContain('"pages": 1');
        expect(res.stdout).toContain('part_001.pdf');
        expect(res.stdout).toContain('part_002.pdf');
        expect(res.stdout).toContain('## Page 1');
        expect(res.stdout).toContain('## Page 2');
      } finally {
        await cell.close();
      }
    }
  );

  it(
    'enforces PolicyVfs boundaries for office commands',
    { timeout: 60_000 },
    async () => {
      const cell = createNanocell({
        l3: false,
        policy: {
          rules: [
            { prefix: '/work/secret', access: 'deny' },
            { prefix: '/work/readonly', access: 'ro' },
          ],
        },
      });
      try {
        registerOfficeToolbox(cell);
        cell.seedFiles({
          'secret/private.md': '# Secret',
          'readonly/doc.md': '# Public ReadOnly',
        });

        // Create inside /work (rw) works, reading /work/secret fails, writing to /work/readonly fails
        const denyRes = await cell.exec('docx create /work/out.docx --from /work/secret/private.md');
        expect(denyRes.exitCode).not.toBe(0);

        const roWriteRes = await cell.exec(
          'docx create /work/readonly/blocked.docx --from /work/readonly/doc.md'
        );
        expect(roWriteRes.exitCode).not.toBe(0);

        const allowedRes = await cell.exec(
          'docx create /work/ok.docx --from /work/readonly/doc.md && docx2txt /work/ok.docx'
        );
        expect(allowedRes.exitCode, allowedRes.stderr).toBe(0);
        expect(allowedRes.stdout).toContain('Public ReadOnly');
      } finally {
        await cell.close();
      }
    }
  );
});
