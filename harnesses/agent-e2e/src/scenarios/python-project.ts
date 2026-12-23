import type { AgentScript, AgentToolkit, AgentRunResult } from '../agent.js';
import type { AgentCheck } from '../report.js';
import type { AgentSandbox } from '../sandbox.js';

/** Where the scenario project lives inside the sandbox. */
export const PYTHON_PROJECT_DIR = '/work/project';

export const PYTHON_PROJECT_GOAL =
  'Make the wordstat Python project\'s test suite pass (uv + pytest), fetch the README badge page with curl, and commit the fix with git.';

const PYTEST = 'uv run --with pytest python -m pytest -q';

/** Seeded files: a small src-layout Python project with two real bugs. */
export const pythonProjectFiles: Record<string, string> = {
  'project/README.md': [
    '# wordstat',
    '',
    'Tiny word statistics helpers used by the agent E2E scenario.',
    '',
    '## Install / test',
    '',
    '```bash',
    'uv run --with pytest python -m pytest -q',
    '```',
    '',
    'The public API is `wordstat.core.words`, `top_words` and `summarize`.',
    'See https://example.com for the page the scenario fetches with curl.',
    '',
  ].join('\n'),
  'project/pyproject.toml': [
    '[project]',
    'name = "wordstat"',
    'version = "0.1.0"',
    'requires-python = ">=3.11"',
    '',
    '[tool.pytest.ini_options]',
    'testpaths = ["tests"]',
    'pythonpath = ["src"]',
    '',
  ].join('\n'),
  'project/src/wordstat/__init__.py': [
    'from .core import summarize, top_words, words',
    '',
    '__all__ = ["summarize", "top_words", "words"]',
    '',
  ].join('\n'),
  'project/src/wordstat/core.py': [
    '"""Word statistics used by the wordstat CLI."""',
    '',
    'from collections import Counter',
    'import re',
    '',
    '_WORD_RE = re.compile(r"[A-Za-z\']+")',
    '',
    '',
    'def words(text: str) -> list[str]:',
    '    """Split *text* into lowercase words, dropping punctuation."""',
    '    return [word.lower() for word in _WORD_RE.findall(text)]',
    '',
    '',
    'def top_words(text: str, limit: int = 3) -> list[tuple[str, int]]:',
    '    """Return the *limit* most common words, most common first."""',
    '    return Counter(words(text)).most_common(limit)',
    '',
    '',
    'def summarize(text: str) -> dict:',
    '    """Return total word count, distinct word count and the most common word."""',
    '    tokens = text.split()',
    '    counts = Counter(words(text))',
    '    top = counts.most_common(1)',
    '    return {',
    '        "total": len(tokens),',
    '        "unique": len(counts),',
    '        "top": top[0][1] if top else "",',
    '    }',
    '',
  ].join('\n'),
  'project/tests/test_core.py': [
    'from wordstat.core import summarize, top_words, words',
    '',
    '',
    'def test_words_lowercases_and_drops_punctuation():',
    '    assert words("Hello, hello! World.") == ["hello", "hello", "world"]',
    '',
    '',
    'def test_summarize_counts_words_not_whitespace_tokens():',
    '    assert summarize("one,two three")["total"] == 3',
    '',
    '',
    'def test_summarize_reports_most_common_word():',
    '    assert summarize("red blue red green red")["top"] == "red"',
    '',
    '',
    'def test_top_words_orders_by_frequency():',
    '    assert top_words("a b b c c c", 2) == [("c", 3), ("b", 2)]',
    '',
  ].join('\n'),
};

interface Fix {
  /** Test that has to appear in the failing output for this fix to apply. */
  test: string;
  needle: string;
  replacement: string;
}

/** Diagnosis table the simulated agent uses: pick the fix matching the failing test. */
const FIXES: Fix[] = [
  {
    test: 'test_summarize_counts_words_not_whitespace_tokens',
    needle: '"total": len(tokens),',
    replacement: '"total": len(words(text)),',
  },
  {
    test: 'test_summarize_reports_most_common_word',
    needle: '"top": top[0][1] if top else "",',
    replacement: '"top": top[0][0] if top else "",',
  },
];

/**
 * The simulated agent: explore (`bash`), reason about the expected word counts with Core Sandbox Python,
 * run the real toolchain in the OS Sandbox (`uv` -> `pytest`), read the failure, patch the file, re-run until
 * green, then fetch with `curl` and commit with `git`. Everything happens in one cell.
 */
export function createPythonProjectScript(): AgentScript {
  return async function* (tools: AgentToolkit) {
    // 1. Look around with ordinary Core Sandbox shell commands and the VFS API.
    yield tools.list('src/wordstat');
    const readme = yield tools.exec('cat README.md', { runtime: 'bash' });
    if (!readme.stdout.includes('uv run')) {
      return 'README is missing the test command';
    }

    // 2. Use Core Sandbox Python (Monty) to work out the expected counts from the failing example.
    const reasoning = [
      'text = "one,two three"',
      'import re',
      'ws = re.findall(r"[A-Za-z\']+", text)',
      'print("words:", len(ws))',
      'counts = {}',
      'for w in ["red", "blue", "red", "green", "red"]:',
      '    counts[w] = counts.get(w, 0) + 1',
      'best = max(counts, key=lambda w: counts[w])',
      'print("top:", best)',
    ].join('\n');
    yield tools.exec(reasoning, { runtime: 'py' });

    // 3. Run the project's own tests through the real toolchain (OS Sandbox: uv -> pytest).
    let source = '';
    let passed = false;
    for (let attempt = 0; attempt < 6; attempt += 1) {
      const tests = yield tools.exec(PYTEST, { runtime: 'os', timeoutMs: 600_000 });
      const output = `${tests.stdout}\n${tests.stderr}`;
      if (tests.exitCode === 0 && output.includes('passed')) {
        passed = true;
        break;
      }

      if (!source) {
        const file = yield tools.read('src/wordstat/core.py');
        source = file.stdout;
      }

      const fix = FIXES.find((candidate) => output.includes(candidate.test) && source.includes(candidate.needle));
      if (!fix) {
        return `stopped: no fix matched the failing tests\n${output.slice(0, 400)}`;
      }

      source = source.replace(fix.needle, fix.replacement);
      yield tools.write('src/wordstat/core.py', source);
      // Show the change through Core Sandbox Bash, the way a coding agent reviews its own edit.
      yield tools.exec('rg -n "total|top\\[" src/wordstat/core.py', { runtime: 'bash' });
    }

    if (!passed) return 'stopped: tests never passed';

    // 4. curl the page referenced by the README into docs/ (OS Sandbox, real network).
    const fetched = yield tools.exec(
      'mkdir -p docs && curl -sS -o docs/example.html https://example.com && wc -c < docs/example.html',
      { runtime: 'os', timeoutMs: 120_000 }
    );
    if (fetched.exitCode !== 0) return 'stopped: curl failed';

    // 5. Commit the fix and the downloaded page (OS Sandbox git).
    const git = yield tools.exec(
      'git init -q && git add -A && git -c user.email=agent@nanocell.local -c user.name="nanocell agent" commit -qm "fix(wordstat): count words correctly and report the top word" && git log --oneline -1 && git status --porcelain',
      { runtime: 'os', timeoutMs: 300_000 }
    );
    if (git.exitCode !== 0) return `stopped: git failed: ${git.stderr.slice(0, 200)}`;
    const commit = git.stdout.split(/\s+/)[0] ?? 'unknown';

    // 6. One last Core Sandbox check that the committed tree has no leftover work.
    const status = yield tools.exec('git status --porcelain | wc -l', { runtime: 'bash' });
    const clean = status.stdout.trim() === '0';

    yield tools.exec('ls docs; echo; git log --oneline -1', { runtime: 'bash' });

    return `tests pass, downloaded docs/example.html, committed ${commit}${clean ? ' (clean tree)' : ' (dirty tree)'}`;
  };
}

/** Host-side assertions over a finished run; the report renders them as checks. */
export function verifyPythonProject(
  run: AgentRunResult,
  sandbox: AgentSandbox
): AgentCheck[] {
  const checks: AgentCheck[] = [];
  const push = (name: string, passed: boolean, detail?: string): void => {
    checks.push({ name, passed, ...(detail ? { detail } : {}) });
  };

  const runtimes = sandbox.runtimesUsed();
  push('agent finished within its step budget', run.finished && run.stopReason === 'finished', run.stopReason);
  push('used Core Sandbox bash commands', runtimes.includes('bash'), runtimes.join(', '));
  push('used Core Sandbox Python (monty)', runtimes.includes('py'), runtimes.join(', '));
  push('used OS Sandbox Linux', runtimes.includes('os'), runtimes.join(', '));

  const pytestRuns = run.records.filter((record) => record.command.includes('pytest'));
  const firstRun = pytestRuns[0];
  const lastRun = pytestRuns.at(-1);
  push('at least one failing test run before fixing', Boolean(firstRun && firstRun.exitCode !== 0), firstRun ? `exit ${firstRun.exitCode}` : 'no pytest run');
  push(
    'final test run passes',
    Boolean(lastRun && lastRun.exitCode === 0 && lastRun.stdout.includes('passed')),
    lastRun ? lastRun.stdout.split('\n').filter((line) => line.includes('passed')).join(' ').trim() : 'no pytest run'
  );
  push('the agent wrote the corrected source', run.records.some((record) => record.action === 'write'));

  const curl = run.records.find((record) => record.command.includes('curl'));
  push('curl fetched the README page in OS Sandbox', Boolean(curl && curl.exitCode === 0), curl ? curl.stdout.trim() : 'no curl step');
  push(
    'fetched page is in the shared VFS',
    sandbox.cell.fs.exists('/work/project/docs/example.html') &&
      sandbox.cell.fs.readTextFile('/work/project/docs/example.html').includes('Example Domain')
  );

  const gitLog = run.records.find((record) => record.command.includes('git log --oneline'));
  push('git commit exists', Boolean(gitLog && gitLog.exitCode === 0 && /[0-9a-f]{7}/.test(gitLog.stdout)), gitLog?.stdout.split('\n')[0]?.trim());
  push('OS Sandbox was booted exactly once and stayed up', sandbox.cell.os.booted);
  push(
    'a transient failure was not fatal',
    run.finished && run.records.some((record) => record.command.includes('pytest') && record.exitCode !== 0)
  );

  return checks;
}
