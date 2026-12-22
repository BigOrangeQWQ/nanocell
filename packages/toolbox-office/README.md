# `@nanocell/toolbox-office`

Optional WASI 0.3 (`wasm32-wasip3`) Office & PDF CLI toolbox for Nanocell, packaged as independent per-domain `.wasm` components:

| Component | Commands & Aliases | Capabilities |
| :--- | :--- | :--- |
| **`excel.wasm`** | `xlsx`, `xlsx2csv`, `xls2csv` | Read `xlsx`/`xls`/`ods`; write & in-place edit `xlsx` (formulas, sheets, styles) |
| **`docx.wasm`** | `docx`, `docx2txt`, `doc2txt` | Read `docx` & legacy `.doc`; split-run `{{var}}` templating; create `docx` from MD/JSON |
| **`pptx.wasm`** | `pptx`, `pptx2txt`, `ppt2txt` | Read `pptx` (with speaker notes) & legacy `.ppt`; templating & `--keep-slides`; create `pptx` |
| **`pdf.wasm`** | `pdf`, `pdftotext`, `pdfinfo`, `pdfmerge`, `pdfsplit` | Extract text/metadata/outlines/images/AcroForm; merge, split, rotate, delete, fill forms, create |
| **`office.wasm`** | `office`, `office2md` | Magic-byte auto-detect & unified all-format Markdown conversion |

All components transparently decompress `.zst` (pure-Rust `ruzstd`), `.bz2` (pure-Rust `libbz2-rs-sys`), and `.gz` wrappers and enforce Nanocell's `PolicyVfs` uniformly.

## Usage

```ts
import { createNanocell } from '@nanocell/core';
import { registerOfficeToolbox } from '@nanocell/toolbox-office';

const cell = createNanocell();
registerOfficeToolbox(cell);

// Convert any Office / PDF file to Markdown
const res = await cell.exec('office2md /work/report.docx');

// Pipe spreadsheet rows directly into jq
const filtered = await cell.exec(
  'xlsx read /work/sales.xlsx --format jsonl | jq -c "select(.Qty > 5)"'
);
```

Selective component loading (only loads the chosen `.wasm` files):

```ts
registerOfficeToolbox(cell, {
  include: ['pdf', 'excel'],
  aliases: true,
});
```

## Rebuilding `.wasm` Components

Requires Rust nightly with the `wasm32-wasip3` target (and optional `wasm-opt` from Binaryen):

```bash
pnpm --filter @nanocell/toolbox-office build:wasm
pnpm --filter @nanocell/toolbox-office verify:wasm
```
