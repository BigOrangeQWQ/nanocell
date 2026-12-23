# `@nanocell/toolbox-office`

Optional WASI 0.3 (`wasm32-wasip3`) dual-export (Bash CLI + WIT PTC) Office, PDF, Email, Calendar, Chart, Image, Rasterizer & Diagram toolbox for Nanocell, packaged as 11 independent per-domain `.wasm` components:

| Component | Commands & Aliases | WIT PTC Interface | Capabilities |
| :--- | :--- | :--- | :--- |
| **`excel.wasm`** | `xlsx`, `xlsx2csv`, `xls2csv` | `nanocell:office/excel@0.1.0` | Read `xlsx`/`xls`/`ods`; write & edit `xlsx`; **merge** (sheets/rows) & **split** (by sheet/column) |
| **`docx.wasm`** | `docx`, `docx2txt`, `doc2txt` | `nanocell:office/docx@0.1.0` | Read `docx` & legacy `.doc`; split-run `{{var}}` templating; create `docx` from MD/JSON |
| **`pptx.wasm`** | `pptx`, `pptx2txt`, `ppt2txt` | `nanocell:office/pptx@0.1.0` | Read `pptx` (with speaker notes) & legacy `.ppt`; templating & `--keep-slides`; create `pptx` |
| **`pdf.wasm`** | `pdf`, `pdftotext`, `pdfinfo`, `pdfmerge`, `pdfsplit` | `nanocell:office/pdf@0.1.0` | Extract text/metadata/outlines/images/AcroForm; merge, split, rotate, delete, fill forms, **watermark**, **transparent PNG/JPEG stamp**, create |
| **`office.wasm`** | `office`, `office2md` | `nanocell:office/office@0.1.0` | Magic-byte auto-detect & all-format Markdown conversion (PDF, DOCX, DOC, PPTX, PPT, XLSX, XLS, ODS, **ODT**, **HTML**, **RTF**) |
| **`email.wasm`** | `email`, `eml2md`, `msg2md` | `nanocell:office/email@0.1.0` | Parse RFC 5322 `.eml` (MIME/Base64/QP/RFC 2047) & Outlook `.msg` (CFB); extract attachments; convert to Markdown; create `.eml` drafts |
| **`ical.wasm`** | `ical`, `vcf`, `vcard` | `nanocell:office/ical@0.1.0` | Parse/create `.ics` calendar events & detect overlapping conflicts; parse/deduplicate `.vcf` contacts & export CSV/JSON |
| **`chart.wasm`** | `chart` | `nanocell:office/chart@0.1.0` | Generate crisp SVG charts (`bar`, `hbar`, `line`, `pie`, `donut`, `gantt`) from CSV/JSON or typed series |
| **`image.wasm`** | `img`, `img2pdf`, `qr`, `qrcode`, `qrencode`, `zbarimg` | `nanocell:office/image@0.1.0` | Inspect, resize, crop, rotate, convert PNG/JPEG/WebP/GIF/BMP (stripping EXIF); combine images to PDF (`img2pdf`); generate SVG/PNG QR codes (`qr`/`qrencode`); decode 1D/2D barcodes & QR codes (`zbarimg`/`qr decode`) |
| **`render.wasm`** | `pdftoppm`, `rsvg-convert`, `resvg` | `nanocell:office/render@0.1.0` | Pure-Rust PDF page rasterization (`hayro` -> PNG/JPEG via `pdftoppm`) and SVG rasterization (`resvg` -> PNG via `rsvg-convert`/`resvg`) with bundled DejaVu fonts & custom VFS `--font-path` |
| **`diagram.wasm`** | `mmdc`, `mmdr`, `mermaid`, `dot`, `neato`, `fdp`, `sfdp`, `twopi`, `circo` | `nanocell:office/diagram@0.1.0` | Pure-Rust Mermaid (`mmdc`, 23 diagram types) & Graphviz 16 (`dot`/`neato`/`fdp`/`sfdp`/`twopi`/`circo`) rendering to SVG, JSON, or raster PNG |

For publication-grade PDF/SVG typesetting with Typst, see the companion optional package `@nanocell/toolbox-typst`.

## Usage

```ts
import { createNanocell } from '@nanocell/core';
import { registerOfficeToolbox } from '@nanocell/toolbox-office';

const cell = createNanocell();
registerOfficeToolbox(cell);

// Convert any Office / PDF / HTML / RTF / ODT file to Markdown
const res = await cell.exec('office2md /work/report.docx');

// Merge spreadsheets or split by department
await cell.exec('xlsx split /work/sales.xlsx -o /work/by_dept --by-col Dept');

// Watermark or stamp a PDF with a transparent PNG seal
await cell.exec('pdf watermark /work/contract.pdf -o /work/wm.pdf --text "CONFIDENTIAL"');
await cell.exec('pdf stamp /work/wm.pdf -o /work/signed.pdf --image /work/seal.png --x 420 --y 80');

// Generate an SVG chart directly from CSV
await cell.exec('chart bar --from /work/revenue.csv --title "Q4 Revenue" -o /work/chart.svg');
```

Role-oriented preset or selective loading:

```ts
registerOfficeToolbox(cell, { preset: 'data' }); // excel, chart, pdf, office
registerOfficeToolbox(cell, { include: ['pdf', 'email', 'ical'], aliases: true });
```

## Rebuilding `.wasm` Components

Requires Rust nightly with the `wasm32-wasip3` target (and optional `wasm-opt` from Binaryen):

```bash
pnpm --filter @nanocell/toolbox-office build:wasm
pnpm --filter @nanocell/toolbox-office verify:wasm
```
