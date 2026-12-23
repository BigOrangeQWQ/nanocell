import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createNanocell,
  plugin,
  skills,
  toolbox,
  type NanocellPluginObject,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../../..');
const OFFICE_PKG_DIR = path.join(REPO_ROOT, 'packages/toolbox-office');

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

describe('plugin system: cell.plugins namespace, descriptor objects, and FP plugin() builder', () => {
  it('supports plain plugin descriptor objects, bare functions, skills(), and reverse-order dispose()', async () => {
    const base = makeTmpDir('nanocell-plugin-obj-');
    const skillsA = path.join(base, 'skills-a');
    const skillsB = path.join(base, 'skills-b');
    fs.mkdirSync(skillsA, { recursive: true });
    fs.mkdirSync(skillsB, { recursive: true });

    const events: string[] = [];

    const descriptor: NanocellPluginObject = {
      name: '@acme/audit-plugin',
      id: 'audit',
      kind: 'custom',
      version: '1.2.3',
      description: 'Audit CLI tool',
      config: { level: 'strict' },
      commands: ['audit-cli'],
      setup(c) {
        c.registerTool('audit-cli', () => ({ exitCode: 0, stdout: 'AUDIT_OK\n' }));
        return {
          dispose() {
            events.push('audit:setup-dispose');
          },
        };
      },
      dispose() {
        events.push('audit:descriptor-dispose');
      },
    };

    function seedHelper(c: ReturnType<typeof createNanocell>) {
      c.seedFiles({ 'from-fn.txt': 'ok\n' });
      return {
        dispose() {
          events.push('fn:dispose');
        },
      };
    }

    const cell = createNanocell({ os: false });
    expect(cell.plugins.list()).toEqual([]);
    expect(cell.plugins.has('audit')).toBe(false);

    cell
      .skills(skillsA)
      .skills({ hostDir: skillsB, guestPath: '~/.claude/skills' })
      .load(descriptor, false, null, undefined);
    cell.plugins.load(seedHelper);

    expect(cell.plugins.has('audit')).toBe(true);
    expect(cell.plugins.has('@acme/audit-plugin')).toBe(true);
    expect(cell.plugins.has('skills')).toBe(true);
    expect(cell.plugins.has('seedHelper')).toBe(true);

    const listed = cell.plugins.list();
    expect(listed.map((p) => p.id)).toEqual(['skills', 'audit', 'seedHelper']);

    // Repeated `.skills()` calls merge mounts cleanly under the single `'skills'` record
    expect(cell.plugins.get('skills')).toMatchObject({
      id: 'skills',
      name: 'skills',
      kind: 'skills',
      mounts: ['/root/.agents/skills', '/root/.claude/skills'],
    });

    expect(cell.plugins.get('audit')).toMatchObject({
      id: 'audit',
      name: '@acme/audit-plugin',
      kind: 'custom',
      version: '1.2.3',
      description: 'Audit CLI tool',
      config: { level: 'strict' },
      commands: ['audit-cli'],
    });
    // Lookup by canonical name works as well as id
    expect(cell.plugins.get('@acme/audit-plugin')?.id).toBe('audit');

    const res = await cell.exec('audit-cli && cat /work/from-fn.txt', { runtime: 'bash' });
    expect(res.exitCode).toBe(0);
    expect(res.stdout).toBe('AUDIT_OK\nok\n');

    await cell.close();
    // Reverse load order teardown
    expect(events).toEqual(['fn:dispose', 'audit:setup-dispose', 'audit:descriptor-dispose']);
  });

  it(
    'supports immutable FP plugin() builder for WASI ToolPack command filtering and custom plugins',
    async () => {
      // Immutability check: branching from a shared base builder never mutates siblings
      const baseBuilder = plugin(OFFICE_PKG_DIR);
      const pdfAndXlsx = baseBuilder.id('office-selected').commands('pdf', 'xlsx');
      const pdfNoAlias = baseBuilder.id('office-pdf-only').commands('pdf').aliases(false);

      expect(pdfAndXlsx.toPlugin().id).toBe('office-selected');
      expect(pdfNoAlias.toPlugin().id).toBe('office-pdf-only');
      expect(baseBuilder.toPlugin().id).toBeUndefined();

      const customFp = plugin('greet-plugin')
        .id('greeter')
        .version('0.1.0')
        .config({ prefix: 'HI' })
        .commands('greet-cli')
        .setup((c) => {
          c.registerTool('greet-cli', (req) => ({
            exitCode: 0,
            stdout: `HI:${req.args.join(' ')}\n`,
          }));
        });

      await using cell = createNanocell({ os: false }).load(pdfAndXlsx, customFp);

      const officeInfo = cell.plugins.get('office-selected');
      expect(officeInfo).toMatchObject({
        id: 'office-selected',
        kind: 'toolbox',
        config: { commands: ['pdf', 'xlsx'] },
      });
      expect(officeInfo?.version).toBeTruthy();
      expect(officeInfo?.commands).toContain('pdf');
      expect(officeInfo?.commands).toContain('xlsx');
      expect(officeInfo?.commands).toContain('pdftotext');
      expect(officeInfo?.commands).not.toContain('chart');

      // Selected commands work; unselected commands stay unavailable
      const ok = await cell.exec(
        'pdf --help >/dev/null && xlsx --help >/dev/null && greet-cli world',
        { runtime: 'bash' }
      );
      expect(ok.exitCode, ok.stderr).toBe(0);
      expect(ok.stdout.trim()).toBe('HI:world');

      const missing = await cell.exec('chart --help', { runtime: 'bash' });
      expect(missing.exitCode).toBe(127);

      // Unknown command throws a clear error
      await using badCell = createNanocell({ os: false });
      expect(() =>
        badCell.load(plugin(OFFICE_PKG_DIR).commands('nonexistent-cmd'))
      ).toThrow(/Unknown command 'nonexistent-cmd'/);

      // aliases(false) omits classic aliases like pdftotext
      await using noAliasCell = createNanocell({ os: false }).load(pdfNoAlias);
      expect(noAliasCell.plugins.get('office-pdf-only')?.commands).toEqual(['pdf']);
      const noAliasRes = await noAliasCell.exec('pdftotext --help', { runtime: 'bash' });
      expect(noAliasRes.exitCode).toBe(127);

      // toolbox() helper also populates cell.plugins.list() metadata
      await using tbCell = createNanocell({ os: false }).load(
        toolbox(OFFICE_PKG_DIR, { preset: 'docs' })
      );
      const tbInfo = tbCell.plugins.list()[0];
      expect(tbInfo?.kind).toBe('toolbox');
      expect(tbInfo?.config).toEqual({ preset: 'docs' });
      expect(tbInfo?.commands).toContain('pdf');
      expect(tbInfo?.commands).toContain('docx');
    },
    60_000
  );
});
