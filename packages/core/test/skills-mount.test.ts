import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  DEFAULT_SKILLS_SUBPATH,
  createNanocell,
  createNanocellFromConfig,
  expandHomePath,
  parseNanocellConfigToml,
  resolveDefaultSkillsDir,
  resolveSkillsMount,
  skills,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../../..');
const CLI_PATH = path.join(REPO_ROOT, 'packages/core/dist/cli.js');

const tmpDirs: string[] = [];

function makeTmpDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

function createSampleSkillsDir(base: string, name = 'skills', skillName = 'commit-message'): string {
  const skillsDir = path.join(base, name);
  fs.mkdirSync(path.join(skillsDir, skillName), { recursive: true });
  fs.writeFileSync(
    path.join(skillsDir, skillName, 'SKILL.md'),
    `# ${skillName}\nUse concise commit messages.\n`,
    'utf8'
  );
  return skillsDir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('generic ~/.agents/skills functional plugin in @nanocell/core', () => {
  it('resolves default host skills dir and auto-mirrors ~/... paths to matching sandbox ~/... paths', () => {
    const fakeHome = makeTmpDir('nanocell-skills-home-');
    const defaultSkills = createSampleSkillsDir(path.join(fakeHome, '.agents'), 'skills');
    const claudeSkills = createSampleSkillsDir(path.join(fakeHome, '.claude'), 'skills', 'claude-skill');
    const envSkills = createSampleSkillsDir(fakeHome, 'env-skills', 'custom-env');

    expect(DEFAULT_SKILLS_SUBPATH).toBe('.agents/skills');
    expect(expandHomePath('~', fakeHome)).toBe(fakeHome);
    expect(expandHomePath('~/.agents/skills', fakeHome)).toBe(defaultSkills);
    expect(expandHomePath('/abs/path', fakeHome)).toBe('/abs/path');

    expect(resolveDefaultSkillsDir({ env: {}, hostHomeDir: fakeHome })).toBe(defaultSkills);
    expect(
      resolveDefaultSkillsDir({
        env: { NANOCELL_SKILLS_DIR: '~/env-skills' },
        hostHomeDir: fakeHome,
      })
    ).toBe(envSkills);

    // Default (no hostDir) -> ~/.agents/skills
    expect(resolveSkillsMount(undefined, '/root', { env: {}, hostHomeDir: fakeHome })).toEqual({
      hostDir: defaultSkills,
      guestPath: '/root/.agents/skills',
      mode: 'ro',
    });

    // `~/`-prefixed hostDir automatically mirrors to `<homeDir>/...` without repeating guestPath!
    expect(
      resolveSkillsMount({ hostDir: '~/.claude/skills' }, '/home/agent', {
        env: {},
        hostHomeDir: fakeHome,
      })
    ).toEqual({
      hostDir: claudeSkills,
      guestPath: '/home/agent/.claude/skills',
      mode: 'ro',
    });

    // Non-`~` hostDir without guestPath defaults to `<homeDir>/.agents/skills`
    expect(
      resolveSkillsMount({ hostDir: envSkills }, '/home/agent', {
        env: {},
        hostHomeDir: fakeHome,
      })
    ).toEqual({
      hostDir: envSkills,
      guestPath: '/home/agent/.agents/skills',
      mode: 'ro',
    });

    // Explicit guestPath always overrides auto-mirroring
    expect(
      resolveSkillsMount(
        { hostDir: '~/.claude/skills', guestPath: '/skills', mode: 'cow' },
        '/root',
        { env: {}, hostHomeDir: fakeHome }
      )
    ).toEqual({
      hostDir: claudeSkills,
      guestPath: '/skills',
      mode: 'cow',
    });

    // Missing directory skips cleanly unless strict: true
    const missingDir = path.join(fakeHome, 'does-not-exist');
    expect(
      resolveSkillsMount({ hostDir: missingDir }, '/root', { env: {}, hostHomeDir: fakeHome })
    ).toBeNull();
    expect(() =>
      resolveSkillsMount({ hostDir: missingDir, strict: true }, '/root', {
        env: {},
        hostHomeDir: fakeHome,
      })
    ).toThrow(/Skills directory does not exist/);

    // Conflicting mode + ro throws eagerly when constructing skills() plugin
    expect(() => skills({ hostDir: envSkills, mode: 'cow', ro: true })).toThrow(
      /Conflicting mount options/
    );
    expect(() => skills('~/.agents/skills', { mode: 'cow', ro: true })).toThrow(
      /Conflicting mount options/
    );
  });

  it('mounts multiple skill directories in a single skills(...) call, supports trailing shared opts and conditional entries', async () => {
    const base = makeTmpDir('nanocell-skills-cell-');
    const skillsDir = createSampleSkillsDir(base, 'agents-skills', 'ptc-wit');
    const claudeSkillsDir = createSampleSkillsDir(base, 'claude-skills', 'claude-helper');
    const overrideSkillsDir = createSampleSkillsDir(base, 'override-skills', 'override-only');

    const prevEnv = process.env.NANOCELL_SKILLS_DIR;
    process.env.NANOCELL_SKILLS_DIR = skillsDir;
    try {
      // 1. Default without .skills(): zero host exposure
      await using isolated = createNanocell({ os: false });
      expect(isolated.listMounts()).toEqual([]);

      // 2. Direct fluent chaining: cell.skills(...) + chainable core methods (.mountMemory / .seedFiles / .unmount)
      await using cell = createNanocell({ os: false, homeDir: '/home/agent' })
        .skills(
          {},
          { hostDir: claudeSkillsDir, guestPath: '~/.claude/skills' },
          false && { hostDir: overrideSkillsDir, guestPath: '~/.ignored/skills' }
        )
        .mountMemory('/scratch')
        .seedFiles({ '/scratch/note.txt': 'ok\n' })
        .unmount('/scratch');

      expect(cell.listMounts()).toEqual([
        {
          guestPath: '/home/agent/.agents/skills',
          hostDir: path.resolve(skillsDir),
          mode: 'ro',
        },
        {
          guestPath: '/home/agent/.claude/skills',
          hostDir: path.resolve(claudeSkillsDir),
          mode: 'ro',
        },
      ]);

      // Accessible via Bash `~`, QuickJS, Monty, and cell.fs
      expect(cell.fs.readTextFile('/home/agent/.agents/skills/ptc-wit/SKILL.md')).toContain(
        '# ptc-wit'
      );
      const sh = await cell.exec(
        'cat ~/.agents/skills/ptc-wit/SKILL.md && cat ~/.claude/skills/claude-helper/SKILL.md',
        { runtime: 'bash' }
      );
      expect(sh.exitCode).toBe(0);
      expect(sh.stdout).toContain('# ptc-wit');
      expect(sh.stdout).toContain('# claude-helper');

      const js = await cell.execJs(
        "return fs.readFile('/home/agent/.agents/skills/ptc-wit/SKILL.md').trim();"
      );
      expect(js.exitCode).toBe(0);
      expect(js.value).toContain('# ptc-wit');

      const py = await cell.execPy(
        "from pathlib import Path\nPath('/home/agent/.agents/skills/ptc-wit/SKILL.md').read_text()"
      );
      expect(String(py.value)).toContain('# ptc-wit');

      // Read-only by default: writes fail and host stays untouched
      expect(() =>
        cell.fs.writeFile('/home/agent/.agents/skills/ptc-wit/mutated.md', 'nope')
      ).toThrow();
      expect(fs.existsSync(path.join(skillsDir, 'ptc-wit', 'mutated.md'))).toBe(false);

      // 3. Explicit mount on the same guestPath takes precedence over `.skills()` / `.load(skills())`
      await using overridden = createNanocell({ os: false })
        .mount(overrideSkillsDir, '/root/.agents/skills', { mode: 'ro' })
        .load(skills());
      expect(overridden.fs.exists('/root/.agents/skills/override-only/SKILL.md')).toBe(true);
      expect(overridden.fs.exists('/root/.agents/skills/ptc-wit/SKILL.md')).toBe(false);

      // 4. Trailing shared options (`mode: 'cow'`) apply across all entries in a single .skills(...) call
      await using cowCell = createNanocell({ os: false }).skills(
        skillsDir,
        { hostDir: claudeSkillsDir, guestPath: '~/.claude/skills' },
        { mode: 'cow' }
      );
      cowCell.fs.writeFile('/root/.agents/skills/ptc-wit/draft.md', 'sandbox-only\n');
      cowCell.fs.writeFile('/root/.claude/skills/claude-helper/draft.md', 'claude-only\n');
      expect(cowCell.fs.readTextFile('/root/.agents/skills/ptc-wit/draft.md')).toBe(
        'sandbox-only\n'
      );
      expect(cowCell.fs.readTextFile('/root/.claude/skills/claude-helper/draft.md')).toBe(
        'claude-only\n'
      );
      expect(fs.existsSync(path.join(skillsDir, 'ptc-wit', 'draft.md'))).toBe(false);
      expect(fs.existsSync(path.join(claudeSkillsDir, 'claude-helper', 'draft.md'))).toBe(false);

      // 5. All-falsy args is a no-op (does not fall back to default ~/.agents/skills)
      await using noopCell = createNanocell({ os: false }).skills(false, null, undefined);
      expect(noopCell.listMounts()).toEqual([]);

      // 6. Array form with shared options via .load(skills(...)) works identically
      await using arrCell = createNanocell({ os: false }).load(
        skills([skillsDir, { hostDir: claudeSkillsDir, guestPath: '~/.claude/skills' }], {
          mode: 'ro',
        })
      );
      expect(arrCell.listMounts()).toHaveLength(2);
    } finally {
      if (prevEnv === undefined) delete process.env.NANOCELL_SKILLS_DIR;
      else process.env.NANOCELL_SKILLS_DIR = prevEnv;
    }
  }, 60_000);

  it('parses skills in config.toml (bool, string, string[], [skills], [[skills]]) into use plugins for SDK and CLI', async () => {
    const cfgDir = makeTmpDir('nanocell-skills-cfg-');
    const relSkillsDir = createSampleSkillsDir(cfgDir, 'shared-skills', 'code-review');
    const extraSkillsDir = createSampleSkillsDir(cfgDir, 'extra-skills', 'harness-skill');

    // TOML parsing variants
    expect(parseNanocellConfigToml('skills = true\n', { configDir: cfgDir }).skills).toEqual([{}]);
    expect(parseNanocellConfigToml('skills = false\n', { configDir: cfgDir }).skills).toEqual([]);
    expect(
      parseNanocellConfigToml('skills = "./shared-skills"\n', { configDir: cfgDir }).skills
    ).toEqual([{ hostDir: relSkillsDir }]);
    expect(
      parseNanocellConfigToml('skills = ["~/.agents/skills", "~/.claude/skills"]\n', {
        configDir: cfgDir,
      }).skills
    ).toEqual([{ hostDir: '~/.agents/skills' }, { hostDir: '~/.claude/skills' }]);
    expect(
      parseNanocellConfigToml(
        `
[skills]
enabled = true
host_dir = "./shared-skills"
guest_path = "/custom/skills"
mode = "ro"
strict = true
`,
        { configDir: cfgDir }
      ).skills
    ).toEqual([
      {
        hostDir: relSkillsDir,
        guestPath: '/custom/skills',
        mode: 'ro',
        strict: true,
      },
    ]);
    expect(
      parseNanocellConfigToml(
        `
[[skills]]
host_dir = "./shared-skills"

[[skills]]
host_dir = "./extra-skills"
guest_path = "~/.extra/skills"
`,
        { configDir: cfgDir }
      ).skills
    ).toEqual([
      { hostDir: relSkillsDir },
      { hostDir: extraSkillsDir, guestPath: '~/.extra/skills' },
    ]);

    expect(() =>
      parseNanocellConfigToml('[skills]\nmode = "rw"\n', { configDir: cfgDir })
    ).toThrow(/Invalid skills\.mode/);
    expect(() =>
      parseNanocellConfigToml('skills = 123\n', { configDir: cfgDir })
    ).toThrow(/Invalid 'skills'/);

    // End-to-end via createNanocellFromConfig with multiple [[skills]]
    const cfgPath = path.join(cfgDir, 'nanocell.toml');
    fs.writeFileSync(
      cfgPath,
      `
[os]
enabled = false

[[skills]]
host_dir = "./shared-skills"

[[skills]]
host_dir = "./extra-skills"
guest_path = "~/.extra/skills"
`
    );

    await using fromCfg = createNanocellFromConfig(cfgPath);
    const res = await fromCfg.exec(
      'cat ~/.agents/skills/code-review/SKILL.md && cat ~/.extra/skills/harness-skill/SKILL.md',
      { runtime: 'bash' }
    );
    expect(res.exitCode).toBe(0);
    expect(res.stdout).toContain('# code-review');
    expect(res.stdout).toContain('# harness-skill');

    // End-to-end via nanocell CLI with -c
    const xdgRoot = makeTmpDir('nanocell-skills-cli-xdg-');
    const cliEnv: NodeJS.ProcessEnv = {
      ...process.env,
      XDG_CONFIG_HOME: path.join(xdgRoot, 'config'),
      XDG_DATA_HOME: path.join(xdgRoot, 'data'),
      XDG_STATE_HOME: path.join(xdgRoot, 'state'),
    };
    delete cliEnv.NANOCELL_CONFIG;
    delete cliEnv.NANOCELL_HOME;
    delete cliEnv.NANOCELL_CONFIG_DIR;
    delete cliEnv.NANOCELL_DATA_DIR;
    delete cliEnv.NANOCELL_STATE_DIR;

    const out = execFileSync(
      process.execPath,
      [CLI_PATH, '-c', cfgPath, 'exec', 'cat ~/.agents/skills/code-review/SKILL.md'],
      { cwd: cfgDir, env: cliEnv, encoding: 'utf8' }
    );
    expect(out).toContain('# code-review');
  }, 60_000);
});
