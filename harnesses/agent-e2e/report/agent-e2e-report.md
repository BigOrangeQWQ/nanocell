## Simulated agent E2E: python-project (L1 + L2 + L3, uv/curl/git)

- goal: Make the wordstat Python project's test suite pass (uv + pytest), fetch the README badge page with curl, and commit the fix with git.
- outcome: **finished** in 15 steps, 8849 ms wall (11 commands, 8819 ms inside commands)
- tiers: l2×5 (74 ms), py×1 (0 ms), l3×5 (8745 ms)
- escalations: 0
- agent summary: tests pass, downloaded docs/example.html, committed e24a609 (clean tree)

### Transcript

| # | action | tier | exit | ms | command | output |
| ---: | --- | --- | ---: | ---: | --- | --- |
| 1 | list | — | 0 | 0 | `list src/wordstat` | __init__.py core.py |
| 2 | exec | l2 | 0 | 16 | `cat README.md` | # wordstat Tiny word statistics helpers used by the agent E2E scenario. ## Install / test ```ba… |
| 3 | exec | py | 0 | 0 | `text = "one,two three" import re ws = re.findall(r"[A-Za-z']+", text) p…` | words: 3 top: red |
| 4 | exec | l3 | 1 | 2686 | `uv run --with pytest python -m pytest -q` | .FF. [100%] =================================== FAILURES =================================== __… |
| 5 | read | — | 0 | 0 | `read src/wordstat/core.py` | """Word statistics used by the wordstat CLI.""" from collections import Counter import re _WORD… |
| 6 | write | — | 0 | 0 | `write src/wordstat/core.py` | 816 bytes |
| 7 | exec | l2 | 0 | 13 | `rg -n "total\|top\[" src/wordstat/core.py` | 20: """Return total word count, distinct word count and the most common word.""" 25: "total": l… |
| 8 | exec | l3 | 1 | 2625 | `uv run --with pytest python -m pytest -q` | ..F. [100%] =================================== FAILURES =================================== __… |
| 9 | write | — | 0 | 0 | `write src/wordstat/core.py` | 816 bytes |
| 10 | exec | l2 | 0 | 2 | `rg -n "total\|top\[" src/wordstat/core.py` | 20: """Return total word count, distinct word count and the most common word.""" 25: "total": l… |
| 11 | exec | l3 | 0 | 2164 | `uv run --with pytest python -m pytest -q` | .... [100%] 4 passed in 0.08s |
| 12 | exec | l3 | 0 | 1118 | `mkdir -p docs && curl -sS -o docs/example.html https://example.com && w…` | 577 |
| 13 | exec | l3 | 0 | 152 | `git init -q && git add -A && git -c user.email=agent@nanocell.local -c …` | e24a609 fix(wordstat): count words correctly and report the top word |
| 14 | exec | l2 | 0 | 38 | `git status --porcelain \| wc -l` | 0 |
| 15 | exec | l2 | 0 | 5 | `ls docs; echo; git log --oneline -1` | example.html e24a609 fix(wordstat): count words correctly and report the top word |

### Checks

- ✅ agent finished within its step budget — finished
- ✅ used L2 commands — l2, py, l3
- ✅ used L1 Python (monty) — l2, py, l3
- ✅ used L3 Linux — l2, py, l3
- ✅ at least one failing test run before fixing — exit 1
- ✅ final test run passes — 4 passed in 0.08s
- ✅ the agent wrote the corrected source
- ✅ curl fetched the README page in L3 — 577
- ✅ fetched page is in the shared VFS
- ✅ git commit exists — e24a609 fix(wordstat): count words correctly and report the top word
- ✅ L3 was booted exactly once and stayed up
- ✅ a transient failure was not fatal
