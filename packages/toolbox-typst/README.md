# `@nanocell/toolbox-typst`

Optional WASI 0.3 (`wasm32-wasip3`) dual-export (L2 CLI + L1 WIT PTC) **Typst 0.15** typesetting engine for Nanocell.

Compiles `.typ` markup (reports, contracts, invoices, resumes, mathematical equations, multi-page tables) into publication-grade **PDF** and **SVG** inside the sandbox with bundled Libertinus Serif / New Computer Modern / DejaVu Sans Mono fonts and support for custom VFS fonts (`--font-path /work/fonts`) including CJK fonts.

## Usage

```ts
import { createNanocell } from '@nanocell/core';
import { registerTypstToolbox } from '@nanocell/toolbox-typst';

const cell = createNanocell();
registerTypstToolbox(cell);

cell.seedFiles({
  'report.typ': '= Q4 Executive Summary\n\nRevenue grew *+24%* year-over-year.\n',
});

await cell.exec('typst compile /work/report.typ /work/report.pdf');
await cell.exec('typst compile /work/report.typ /work/page.svg');
```

## WIT PTC Interface

Exports `nanocell:typst/typst@0.1.0` (`compile-pdf`, `compile-pdf-stream`, `compile-svg`, `compile-file`).

## Rebuilding `typst.wasm`

```bash
pnpm --filter @nanocell/toolbox-typst build:wasm
pnpm --filter @nanocell/toolbox-typst verify:wasm
```
