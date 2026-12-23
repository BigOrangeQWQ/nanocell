import { describe, expect, it } from 'vitest';
import { createNanocell } from '../src/index.js';

describe('PTC BM25 search_tool & Claude Code defer_loading schemas', () => {
  it('ranks namespaced tools via BM25, clamps results to max 8, and formats Agent-Native output without __', async () => {
    await using cell = createNanocell({ os: false });

    cell.ptc.registerPreset({
      name: 'ping',
      description: 'Health check ping',
      parameters: { type: 'object', properties: {} },
      execute: () => ({ ok: true }),
    });

    cell.ptc.register({
      namespace: 'pdf',
      name: 'info',
      description: 'Inspect PDF metadata and page count',
      parameters: {
        type: 'object',
        properties: { path: { type: 'string', description: 'PDF VFS path' } },
        required: ['path'],
      },
      execute: () => ({ pages: 3 }),
    });

    cell.ptc.register({
      namespace: 'image',
      name: 'info',
      description: 'Inspect image dimensions and format',
      parameters: {
        type: 'object',
        properties: { path: { type: 'string', description: 'Image VFS path' } },
        required: ['path'],
      },
      execute: () => ({ width: 640 }),
    });

    cell.ptc.register({
      namespace: 'pdf',
      name: 'watermark',
      description: 'Overlay rotated text watermark on PDF pages (支持中文水印)',
      parameters: {
        type: 'object',
        properties: {
          path: { type: 'string', description: 'Input PDF path' },
          mode: { type: 'string', enum: ['center', 'tile'], description: 'Placement mode' },
          tags: { type: 'array', items: { type: 'string' }, description: 'Optional tags' },
          opacity: { type: 'number', description: 'Transparency level 0..1' },
        },
        required: ['path'],
      },
      execute: ({ path }) => ({ stamped: path }),
    });

    // Register 10 extra bulk tools matching "report" to verify the hard max-8 cap
    for (let i = 1; i <= 10; i++) {
      cell.ptc.register({
        namespace: 'analytics',
        name: `report_${i}`,
        description: `Generate quarterly report variant ${i}`,
        parameters: { type: 'object', properties: {} },
        execute: () => ({ i }),
      });
    }

    // 1. Namespace prefix disambiguates `pdf.info` vs `image.info`
    const pdfHits = cell.ptc.search('pdf info');
    expect(pdfHits[0]?.name).toBe('pdf__info');
    expect(pdfHits[0]?.ptc_call).toBe('ptc.pdf.info');
    expect(pdfHits[0]?.preset).toBe(false);

    const imgHits = cell.ptc.search('image info');
    expect(imgHits[0]?.name).toBe('image__info');
    expect(imgHits[0]?.ptc_call).toBe('ptc.image.info');

    // 2. Parameter descriptions & CJK tokens match cleanly
    const cjkHits = cell.ptc.search('中文水印 transparency');
    expect(cjkHits[0]?.name).toBe('pdf__watermark');

    // 3. Hard cap at 8 matches even when caller requests limit: 20
    const capped = cell.ptc.search('report', { limit: 20 });
    expect(capped).toHaveLength(8);

    // 4. Agent-Native text output uses `ptc.<ns>.<tool>`, expands enum/array, and NEVER leaks `__`
    const agentText = cell.ptc.renderSearch('pdf watermark');
    expect(agentText).toContain('ptc.pdf.watermark(');
    expect(agentText).toContain('path*: string');
    expect(agentText).toContain('mode?: "center" | "tile"');
    expect(agentText).toContain('tags?: string[]');
    expect(agentText).not.toContain('pdf__watermark');

    const truncText = cell.ptc.renderSearch('report');
    expect(truncText).toContain('showing top 8 of 10');

    // 5. Standard PTC tool schemas (strict wire format + search_tool, no vendor defer_loading field)
    const strictSchemas = cell.ptc.schemas({ strict: true, includeSearchTool: true });
    expect(strictSchemas[0]?.name).toBe('search_tool');

    const pingSchema = strictSchemas.find((s) => s.name === 'preset__ping');
    expect(pingSchema).toBeDefined();
    expect(pingSchema?.description).toContain('[PTC: ptc.preset.ping]');

    const wmSchema = strictSchemas.find((s) => s.name === 'pdf__watermark');
    expect(wmSchema).toBeDefined();
    expect(wmSchema?.description).toContain('[PTC: ptc.pdf.watermark]');
    expect(Object.keys(wmSchema!).sort()).toEqual(['description', 'input_schema', 'name']);

    const searchTool = cell.ptc.searchToolSchema(true);
    expect(searchTool.name).toBe('search_tool');
    expect(Object.keys(searchTool).sort()).toEqual(['description', 'input_schema', 'name']);
  });

  it('exposes ptc.search() inside QuickJS and Monty and dispatches matched tools cleanly', async () => {
    await using cell = createNanocell({ os: false });

    cell.ptc.register({
      namespace: 'pdf',
      name: 'watermark',
      description: 'Apply text watermark to a PDF file',
      parameters: {
        type: 'object',
        properties: { text: { type: 'string' } },
        required: ['text'],
      },
      execute: ({ text }) => ({ applied: text }),
    });

    const jsRes = await cell.execJs(`
      import ptc from 'ptc';
      const found = ptc.search('pdf watermark');
      const r1 = (await ptc.pdf.watermark({ text: 'CONFIDENTIAL' })).data;
      const r2 = (await ptc.call('pdf__watermark', { text: 'DRAFT' })).data;
      console.log(JSON.stringify({ found, r1, r2 }));
    `);
    expect(jsRes.exitCode, jsRes.stderr).toBe(0);
    const jsOut = JSON.parse(jsRes.stdout.trim()) as {
      found: string;
      r1: { applied: string };
      r2: { applied: string };
    };
    expect(jsOut.found).toContain('watermark');
    expect(jsOut.found).not.toContain('pdf__watermark');
    expect(jsOut.r1).toEqual({ applied: 'CONFIDENTIAL' });
    expect(jsOut.r2).toEqual({ applied: 'DRAFT' });

    const pyRes = await cell.execPy(`
import ptc, json
found = ptc.search('pdf watermark')
r1 = (await ptc.pdf.watermark(text='PY_OK'))['data']
r2 = (await ptc.call('pdf__watermark', {'text': 'PY_PREF'}))['data']
print(json.dumps([found, r1, r2]))
`);
    expect(pyRes.exitCode, pyRes.stderr).toBe(0);
    const [pyFound, pyR1, pyR2] = JSON.parse(pyRes.stdout.trim()) as [
      string,
      { applied: string },
      { applied: string },
    ];
    expect(pyFound).toContain('ptc.pdf.watermark');
    expect(pyFound).not.toContain('pdf__watermark');
    expect(pyR1).toEqual({ applied: 'PY_OK' });
    expect(pyR2).toEqual({ applied: 'PY_PREF' });
  });
});
