import { describe, expect, it } from 'vitest';
import * as fs from 'node:fs';
import { createNanocell } from '../../core/dist/index.js';
import {
  ALL_OFFICE_COMMAND_GROUPS,
  OFFICE_TOOLBOX_MANIFEST,
  WASM_DIR,
  listOfficeCommands,
  office,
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
        'img',
        'img2pdf',
        'qr',
        'qrcode',
        'qrencode',
        'zbarimg',
        'pdftoppm',
        'rsvg-convert',
        'resvg',
        'mmdc',
        'dot',
        'neato',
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
    'runs Excel write, read (csv/jsonl/md), edit, formulas, and jq piping inside Nanocell Core Sandbox',
    { timeout: 60_000 },
    async () => {
      const cell = createNanocell({ os: false });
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
      const cell = createNanocell({ os: false });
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
      const cell = createNanocell({ os: false });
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
      const cell = createNanocell({ os: false });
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
        os: false,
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

  it(
    'supports PDF watermark & transparent PNG stamp, Excel merge & split, and office2md for HTML/RTF/ODT',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      registerOfficeToolbox(cell);

      cell.seedFiles({
        'q1.csv': 'Dept,Amount\nEng,100\nSales,200\n',
        'q2.csv': 'Dept,Amount\nEng,150\nHR,80\n',
        'page.html':
          '<!DOCTYPE html><html><head><title>Ignored</title><style>body{color:red}</style></head><body><h1>Monthly Brief</h1><p>Hello <b>World</b> &amp; team.</p><table><tr><th>Item</th><th>Qty</th></tr><tr><td>Pen</td><td>10</td></tr></table></body></html>',
        'memo.rtf': '{\\rtf1\\ansi{\\fonttbl{\\f0 Arial;}}Hello RTF\\par Second line.\\par}',
        'contract.md': '# Service Agreement\n\nClause 1: Confidentiality.\n',
      });

      // 1. Excel merge (rows & sheets) + split (--by-col & --by sheets)
      const xlRes = await cell.exec(`
        set -e
        xlsx write /work/q1.xlsx --from /work/q1.csv --sheet Data
        xlsx write /work/q2.xlsx --from /work/q2.csv --sheet Data
        xlsx merge /work/q1.xlsx /work/q2.xlsx -o /work/all_rows.xlsx --mode rows --sheet Data
        xlsx read /work/all_rows.xlsx --format csv
        echo "---SPLIT---"
        xlsx split /work/all_rows.xlsx -o /work/by_dept --by-col Dept
        ls /work/by_dept | sort
        echo "---ENG---"
        xlsx read /work/by_dept/Eng.xlsx --format csv
      `);
      expect(xlRes.exitCode, xlRes.stderr).toBe(0);
      expect(xlRes.stdout).toContain('Eng,100');
      expect(xlRes.stdout).toContain('HR,80');
      expect(xlRes.stdout).toContain('Eng.xlsx');
      expect(xlRes.stdout).toContain('Sales.xlsx');
      expect(xlRes.stdout).toContain('Eng,150');

      // 2. PDF watermark + PNG stamp (using qr-generated PNG as stamp image!)
      const pdfRes = await cell.exec(`
        set -e
        pdf create /work/contract.pdf --from /work/contract.md --title "Agreement"
        qr "APPROVED-2026" -o /work/seal.png --size 128
        pdf watermark /work/contract.pdf -o /work/wm.pdf --text "CONFIDENTIAL" --opacity 0.25 --angle 45
        pdf stamp /work/wm.pdf -o /work/signed.pdf --image /work/seal.png --pages 1 --x 420 --y 80 --width 96
        pdf info /work/signed.pdf --json
      `);
      expect(pdfRes.exitCode, pdfRes.stderr).toBe(0);
      expect(pdfRes.stdout).toContain('"pages": 1');
      expect(cell.fs.readFile('/work/signed.pdf').length).toBeGreaterThan(
        cell.fs.readFile('/work/contract.pdf').length
      );

      // 3. office2md for HTML and RTF
      const convRes = await cell.exec(`
        set -e
        office2md /work/page.html
        echo "---RTF---"
        office2md /work/memo.rtf
      `);
      expect(convRes.exitCode, convRes.stderr).toBe(0);
      expect(convRes.stdout).toContain('# Monthly Brief');
      expect(convRes.stdout).toContain('Hello **World** & team.');
      expect(convRes.stdout).toContain('| Pen | 10 |');
      expect(convRes.stdout).toContain('Hello RTF');
      expect(convRes.stdout).toContain('Second line.');
    }
  );

  it(
    'runs email (.eml), ical/vcf, chart (SVG), and image (resize/convert/img2pdf/qr)',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      registerOfficeToolbox(cell);

      cell.seedFiles({
        'attach.txt': 'attached-invoice-data\n',
        'cal.ics': [
          'BEGIN:VCALENDAR',
          'VERSION:2.0',
          'BEGIN:VEVENT',
          'UID:1',
          'SUMMARY:Design Sync',
          'DTSTART:20261222T100000Z',
          'DTEND:20261222T110000Z',
          'END:VEVENT',
          'BEGIN:VEVENT',
          'UID:2',
          'SUMMARY:Client Call',
          'DTSTART:20261222T103000Z',
          'DTEND:20261222T113000Z',
          'END:VEVENT',
          'END:VCALENDAR',
        ].join('\r\n'),
        'contacts.vcf': [
          'BEGIN:VCARD',
          'VERSION:3.0',
          'FN:Alice Zhang',
          'EMAIL:alice@example.com',
          'END:VCARD',
          'BEGIN:VCARD',
          'VERSION:3.0',
          'FN:Alice Duplicate',
          'EMAIL:ALICE@EXAMPLE.COM',
          'END:VCARD',
          'BEGIN:VCARD',
          'VERSION:3.0',
          'FN:Bob Li',
          'EMAIL:bob@example.com',
          'END:VCARD',
        ].join('\r\n'),
        'rev.csv': 'Quarter,Revenue,Profit\nQ1,100,20\nQ2,140,35\nQ3,180,50\n',
      });

      const res = await cell.exec(`
        set -e
        email create /work/draft.eml --from alice@acme.com --to bob@acme.com --subject "Q4 Invoice" --body "Please find attached." --attach /work/attach.txt
        email read /work/draft.eml --format md
        email attachments /work/draft.eml -o /work/att_out
        cat /work/att_out/attach.txt
        echo "---ICAL---"
        ical conflicts /work/cal.ics --json
        echo "---VCF---"
        vcf list /work/contacts.vcf --dedup --format csv
        echo "---CHART---"
        chart bar --from /work/rev.csv --title "Q1-Q3" -o /work/bar.svg
        chart pie --from /work/rev.csv --y Revenue -o /work/pie.svg
        echo "---IMG---"
        qr "https://nanocell.dev" -o /work/qr.png --size 200
        img resize /work/qr.png -o /work/qr_small.jpg --width 100 --quality 80
        img info /work/qr_small.jpg --json
        img2pdf /work/qr.png /work/qr_small.jpg -o /work/scans.pdf
        pdf info /work/scans.pdf --json
      `);
      expect(res.exitCode, res.stderr).toBe(0);
      expect(res.stdout).toContain('# Q4 Invoice');
      expect(res.stdout).toContain('attached-invoice-data');
      expect(res.stdout).toContain('Design Sync');
      expect(res.stdout).toContain('Client Call');
      expect(res.stdout).toContain('Alice Zhang');
      expect(res.stdout).not.toContain('Alice Duplicate');
      expect(res.stdout).toContain('"width": 100');
      expect(res.stdout).toContain('"format": "jpeg"');
      expect(res.stdout).toContain('"pages": 2');

      const barSvg = new TextDecoder().decode(cell.fs.readFile('/work/bar.svg'));
      expect(barSvg).toContain('<svg');
      expect(barSvg).toContain('Q1-Q3');
    }
  );

  it('composes cleanly via functional office() plugin with cell.load(...) and exposes cell.plugins metadata', async () => {
    await using cell = createNanocell({ os: false }).load(office({ include: ['pdf'] }));
    expect(cell.plugins.has('office')).toBe(true);
    expect(cell.plugins.get('office')).toMatchObject({
      id: 'office',
      name: '@nanocell/toolbox-office',
      kind: 'toolbox',
      config: { include: ['pdf'] },
    });
    expect(cell.plugins.get('office')?.commands).toContain('pdf');
    const res = await cell.exec('pdf --help >/dev/null && echo OK', { runtime: 'bash' });
    expect(res.exitCode, res.stderr).toBe(0);
    expect(res.stdout.trim()).toBe('OK');
  });

  it(
    'runs barcode/QR decode (zbarimg, qr decode, qrencode), PDF/SVG rasterization (pdftoppm, rsvg-convert, resvg), and diagrams (mmdc, dot, neato)',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      registerOfficeToolbox(cell, { preset: 'media' });

      cell.seedFiles({
        'flow.mmd': 'flowchart LR\n  A[Start] --> B{Ready?}\n  B -->|Yes| C[Ship]\n  B -->|No| D[Fix]\n',
        'arch.dot': 'digraph G { rankdir=LR; Client -> Gateway -> Sandbox; }\n',
        'doc.md': '# Visual Check\n\nRendered via pure-Rust hayro inside Nanocell.\n',
      });

      const res = await cell.exec(`
        set -e
        # 1. QR / Barcode encode & decode (qrencode + qr + zbarimg + qr decode)
        qrencode -o /work/q1.png "https://nanocell.dev/test-qr"
        zbarimg --raw -q /work/q1.png
        zbarimg --json /work/q1.png
        qr decode --raw /work/q1.png

        # 2. Mermaid -> SVG & PNG (mmdc)
        mmdc -i /work/flow.mmd -o /work/flow.svg -t dark
        mmdc -i /work/flow.mmd -o /work/flow.png -w 640
        img info /work/flow.png --json

        # 3. Graphviz DOT -> SVG, PNG & neato
        dot -Tsvg /work/arch.dot -o /work/arch.svg
        dot -Tpng -Gdpi=120 /work/arch.dot -o /work/arch.png
        neato -Tsvg /work/arch.dot -o /work/arch_neato.svg
        img info /work/arch.png --json

        # 4. SVG -> PNG rasterization (rsvg-convert & resvg)
        rsvg-convert -w 500 -b white -o /work/rsvg.png /work/arch.svg
        resvg -w 400 --background white /work/flow.svg /work/resvg.png
        img info /work/rsvg.png --json
        img info /work/resvg.png --json

        # 5. PDF -> PNG & JPEG rasterization (pdftoppm via hayro)
        pdf create /work/doc.md -o /work/doc.pdf --title "Visual Check"
        pdftoppm -png -r 100 -singlefile /work/doc.pdf /work/page_single
        pdftoppm -jpeg -r 72 -f 1 -l 1 /work/doc.pdf /work/page_jpg
        img info /work/page_single.png --json
        img info /work/page_jpg-1.jpg --json
      `);

      expect(res.exitCode, res.stderr).toBe(0);
      expect(res.stdout).toContain('https://nanocell.dev/test-qr');
      expect(res.stdout).toContain('"format": "QR-Code"');
      expect(res.stdout).toContain('"width": 640');
      expect(res.stdout).toContain('"width": 500');
      expect(res.stdout).toContain('"width": 400');
      expect(res.stdout).toContain('"format": "jpeg"');

      const flowSvg = new TextDecoder().decode(cell.fs.readFile('/work/flow.svg'));
      expect(flowSvg).toContain('<svg');
      expect(flowSvg).toContain('Ship');

      const archSvg = new TextDecoder().decode(cell.fs.readFile('/work/arch.svg'));
      expect(archSvg).toContain('<svg');
      expect(archSvg).toContain('Gateway');

      const pdfPng = cell.fs.readFile('/work/page_single.png');
      // PNG magic bytes: 89 50 4E 47
      expect(Array.from(pdfPng.subarray(0, 4))).toEqual([0x89, 0x50, 0x4e, 0x47]);
    }
  );
});
