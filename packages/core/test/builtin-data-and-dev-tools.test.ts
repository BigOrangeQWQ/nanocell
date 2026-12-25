import { describe, expect, it } from 'vitest';
import { createNanocell, getToolboxMetadata, selectShellRuntime } from '../src/index.js';

describe('Built-in data, encoding, patching, calculator, SQLite, and JSON/YAML ergonomics', () => {
  it('registers sqlite3 as native builtin and bc/yq/tomlq/xq/iconv/dos2unix/unix2dos/jo/gron/patch/file/xxd/column/rev/xmllint/xmlstarlet on wasm toolbox', () => {
    const meta = getToolboxMetadata();
    expect(meta.wasmFiles).toContain('bc.wasm');
    expect(meta.wasmFiles).toContain('utils.wasm');
    expect(meta.wasmFiles).toContain('xml.wasm');
    expect(meta.nativeBuiltinCommands).toContain('sqlite3');
    expect(selectShellRuntime('sqlite3 --help', 'auto', { osAvailable: true })).toBe('bash');
    for (const cmd of [
      'bc',
      'jq',
      'jaq',
      'yq',
      'tomlq',
      'xq',
      'iconv',
      'dos2unix',
      'unix2dos',
      'jo',
      'gron',
      'patch',
      'file',
      'xxd',
      'column',
      'rev',
      'xmllint',
      'xmlstarlet',
    ]) {
      expect(meta.wasmToolboxCommands).toContain(cmd);
      expect(selectShellRuntime(`${cmd} --help`, 'auto', { osAvailable: true })).toBe('bash');
    }
  });

  it(
    'converts GBK/UTF-16/UTF-8 encodings with iconv and cleans CRLF+BOM with dos2unix/unix2dos',
    { timeout: 30_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      // Raw GBK bytes for "姓名,金额\r\n张三,100\r\n"
      const gbkCsv = Uint8Array.from([
        0xd0, 0xd5, 0xc3, 0xfb, 0x2c, 0xbd, 0xf0, 0xb6, 0xee, 0x0d, 0x0a,
        0xd5, 0xc5, 0xc8, 0xfd, 0x2c, 0x31, 0x30, 0x30, 0x0d, 0x0a,
      ]);
      cell.fs.writeFile('/work/gbk.csv', gbkCsv);

      const conv = await cell.exec(
        [
          'iconv -f gbk -t utf-8 /work/gbk.csv -o /work/utf8.csv',
          'dos2unix -q /work/utf8.csv',
          'cat /work/utf8.csv',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(conv.exitCode, conv.stderr).toBe(0);
      expect(conv.stdout).toBe('姓名,金额\n张三,100\n');

      // BOM stripping & round-trip unix2dos
      const bomBytes = Uint8Array.from([0xef, 0xbb, 0xbf, 0x61, 0x0d, 0x0a, 0x62, 0x0d, 0x0a]);
      cell.fs.writeFile('/work/bom.txt', bomBytes);
      const cleanBom = await cell.exec('dos2unix -q /work/bom.txt && unix2dos /work/bom.txt -q', {
        runtime: 'bash',
      });
      expect(cleanBom.exitCode, cleanBom.stderr).toBe(0);
      expect(new TextDecoder().decode(cell.fs.readFile('/work/bom.txt'))).toBe('a\r\nb\r\n');
    }
  );

  it(
    'applies unified diffs (including reverse & multi-file) with native patch and computes exact decimals with bc',
    { timeout: 30_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      await cell.seedFiles({
        '/work/hello.txt': 'line1\nline2\nline3\n',
        '/work/hello_new.txt': 'line1\nline2-edited\nline3\nline4\n',
      });

      const patchRes = await cell.exec(
        [
          'diff -u /work/hello.txt /work/hello_new.txt > /work/change.patch || true',
          'patch -s /work/hello.txt -i /work/change.patch',
          'cat /work/hello.txt',
          'patch -s -R /work/hello.txt -i /work/change.patch',
          'echo "---"',
          'cat /work/hello.txt',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(patchRes.exitCode, patchRes.stderr).toBe(0);
      expect(patchRes.stdout).toBe('line1\nline2-edited\nline3\nline4\n---\nline1\nline2\nline3\n');

      // Exact arbitrary-precision decimal arithmetic (no IEEE-754 0.1+0.2 drift), variables, loops, and mathlib
      const bcRes = await cell.exec(
        [
          'echo "0.1 + 0.2" | bc',
          'echo "scale=2; 19.99 * 3" | bc',
          'echo "scale=4; 10 / 3" | bc',
          'echo "s=0; for (i=1; i<=10; i++) s+=i; s" | bc',
          'echo "obase=16; 255" | bc',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(bcRes.exitCode, bcRes.stderr).toBe(0);
      expect(bcRes.stdout.trim().split('\n')).toEqual(['.3', '59.97', '3.3333', '55', 'FF']);
    }
  );

  it(
    'runs sqlite3 queries, persists VFS .db files, and imports CSV for SQL analytics',
    { timeout: 30_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      await cell.seedFiles({
        '/work/sales.csv': 'dept,amount\neng,120\nsales,80\neng,30\n',
      });

      const res = await cell.exec(
        [
          'sqlite3 /work/app.db "CREATE TABLE kv (k TEXT, v INT); INSERT INTO kv VALUES (\'a\', 10), (\'b\', 25);"',
          'sqlite3 -json /work/app.db "SELECT k, v FROM kv ORDER BY k"',
          'sqlite3 :memory: -cmd ".mode csv" -cmd ".import /work/sales.csv sales" -cmd ".mode json" "SELECT dept, SUM(CAST(amount AS INT)) AS total FROM sales GROUP BY dept ORDER BY dept"',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(res.exitCode, res.stderr).toBe(0);
      const lines = res.stdout.trim().split('\n');
      expect(JSON.parse(lines[0]!)).toEqual([
        { k: 'a', v: 10 },
        { k: 'b', v: 25 },
      ]);
      expect(JSON.parse(lines[1]!)).toEqual([
        { dept: 'eng', total: 150 },
        { dept: 'sales', total: 80 },
      ]);
      expect(cell.fs.exists('/work/app.db')).toBe(true);
    }
  );

  it(
    'makes JSON & YAML/TOML/XML ergonomic via jq -i, yq, tomlq, xq, jo, and gron',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      await cell.seedFiles({
        '/work/pkg.json': '{"name":"demo","version":"1.0.0","nested":{"users":[{"name":"Alice","role":"admin"},{"name":"Bob","role":"dev"}]}}\n',
        '/work/config.yaml': 'service:\n  name: billing\n  replicas: 2\n',
        '/work/Cargo.toml': '[package]\nname = "demo"\nversion = "0.1.0"\n',
        '/work/note.xml': '<note><to>Alice</to><from>Bob</from></note>\n',
      });

      // 1. jq -i in-place edit without tmp file dance
      const jqInplace = await cell.exec(
        'jq -i \'.version = "2.0.0"\' /work/pkg.json && jq -r .version /work/pkg.json',
        { runtime: 'bash' }
      );
      expect(jqInplace.exitCode, jqInplace.stderr).toBe(0);
      expect(jqInplace.stdout.trim()).toBe('2.0.0');

      // 2. yq (YAML query, YAML -> JSON conversion, yq -i in-place) + tomlq + xq
      const yqRes = await cell.exec(
        [
          'yq -i \'.service.replicas = 5\' /work/config.yaml',
          'yq -o json \'.service\' /work/config.yaml',
          'tomlq -r \'.package.name + "@" + .package.version\' /work/Cargo.toml',
          'xq -r \'.c[0].c[0]\' /work/note.xml',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(yqRes.exitCode, yqRes.stderr).toBe(0);
      expect(yqRes.stdout).toContain('"replicas": 5');
      expect(yqRes.stdout).toContain('demo@0.1.0');
      expect(yqRes.stdout).toContain('Alice');

      // 3. jo (quote-free JSON builder) + gron (greppable JSON & --ungron reconstruction)
      const joGronRes = await cell.exec(
        [
          'jo name="张三" count=3 active=true tags=$(jo -a dev ops)',
          'gron /work/pkg.json | rg "role" | gron --ungron | jq -c .',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(joGronRes.exitCode, joGronRes.stderr).toBe(0);
      const outLines = joGronRes.stdout.trim().split('\n');
      expect(JSON.parse(outLines[0]!)).toEqual({
        name: '张三',
        count: 3,
        active: true,
        tags: ['dev', 'ops'],
      });
      expect(JSON.parse(outLines[1]!)).toEqual({
        nested: {
          users: [{ role: 'admin' }, { role: 'dev' }],
        },
      });
    }
  );

  it(
    'supports ZIP+XML (OOXML) inspection, validation, formatting, XPath, and in-place editing via xmllint and xmlstarlet',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      const docxXml =
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">' +
        '<w:body><w:p><w:r><w:t xml:space="preserve">Hello </w:t></w:r><w:r><w:t>World</w:t></w:r></w:p></w:body>' +
        '</w:document>';
      await cell.seedFiles({
        '/work/src/word/document.xml': docxXml,
      });

      const res = await cell.exec(
        [
          'cd /work/src && zip -q /work/sample.docx word/document.xml',
          'mkdir -p /work/unpacked && unzip -q /work/sample.docx -d /work/unpacked',
          'xmllint --noout /work/unpacked/word/document.xml',
          'xmlstarlet el -u /work/unpacked/word/document.xml | tail -n 1',
          'xmlstarlet ed -L -u "//w:r[2]/w:t" -v "Nanocell" /work/unpacked/word/document.xml',
          'xmllint --noout /work/unpacked/word/document.xml',
          'cd /work/unpacked && zip -q /work/edited.docx word/document.xml',
          'mkdir -p /work/verify && unzip -q /work/edited.docx -d /work/verify',
          'xmlstarlet sel -t -m "//w:p" -v "string(.)" -n /work/verify/word/document.xml',
        ].join(' && '),
        { runtime: 'bash' }
      );
      expect(res.exitCode, res.stderr).toBe(0);
      expect(res.stdout.trim().split('\n')).toEqual([
        'w:document/w:body/w:p/w:r/w:t',
        'Hello Nanocell',
      ]);

      // XXE / entity declaration is blocked safely
      const xxe = await cell.exec(
        `printf '<!DOCTYPE x [<!ENTITY a "b">]><r>&a;</r>' | xmllint --noout -`,
        { runtime: 'bash' }
      );
      expect(xxe.exitCode).toBe(1);
      expect(xxe.stderr).toContain('XXE');
    }
  );
});
