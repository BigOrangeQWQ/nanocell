import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import { createNanocell } from '../src/index.js';

describe('Multi-stage pipelines, pipefail, SIGPIPE backpressure, and mixed-backend plumbing', () => {
  it(
    'chains 6+ heterogeneous stages (coreutils -> rg -> sed -> python3 -> node -> jaq -> gzip/gunzip)',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      const mixed = await cell.exec(
        `printf 'keep:10\\ndrop:99\\nkeep:20\\nkeep:12\\n' \\
          | rg '^keep:' \\
          | sed 's/keep://' \\
          | python3 -c 'import json; nums = [int(x) for x in stdin_text.splitlines()]; print(json.dumps({"nums": nums, "sum": sum(nums)}))' \\
          | node -e 'const o = JSON.parse(stdin); o.doubled = o.sum * 2; console.log(JSON.stringify(o));' \\
          | jq -r '.doubled'`,
        { runtime: 'bash' }
      );
      expect(mixed.exitCode, mixed.stderr).toBe(0);
      expect(mixed.stdout.trim()).toBe('84');

      // High-volume multi-stage binary pipeline (512 KiB) verifying BytePipe backpressure never deadlocks
      const bigPipe = await cell.exec(
        `python3 -c 'print("0123456789abcdef" * 32768, end="")' | gzip -c | gunzip -c | wc -c`,
        { runtime: 'bash' }
      );
      expect(bigPipe.exitCode, bigPipe.stderr).toBe(0);
      expect(bigPipe.stdout.trim()).toBe('524288');

      // Deep 12-stage pipeline + tar streaming + diff stdin vs file
      const deepPipe = await cell.exec(
        `printf 'hello\\n' | cat | cat | cat | cat | cat | cat | cat | cat | cat | cat | tr a-z A-Z`,
        { runtime: 'bash' }
      );
      expect(deepPipe.exitCode, deepPipe.stderr).toBe(0);
      expect(deepPipe.stdout.trim()).toBe('HELLO');

      await cell.seedFiles({ '/work/tar_src.txt': 'tar-payload\n' });
      const tarPipe = await cell.exec(
        `tar -cf - tar_src.txt | (mkdir -p tar_out && tar -xf - -C tar_out) && cat tar_out/tar_src.txt`,
        { runtime: 'bash' }
      );
      expect(tarPipe.exitCode, tarPipe.stderr).toBe(0);
      expect(tarPipe.stdout).toBe('tar-payload\n');
    }
  );

  it(
    'handles rg and grep -r stdin vs cwd heuristics across pipes, here-strings, redirects, caller stdin, and env wrapper',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      await cell.seedFiles({
        '/work/a.txt': 'needle_in_a\n',
        '/work/sub/b.txt': 'needle_in_b\n',
      });

      // 1. `rg` with piped stdin searches stdin, NOT `./`
      const rgPipe = await cell.exec(`printf 'needle_from_pipe\\nother\\n' | rg needle`, {
        runtime: 'bash',
      });
      expect(rgPipe.exitCode, rgPipe.stderr).toBe(0);
      expect(rgPipe.stdout.trim()).toBe('needle_from_pipe');

      // 2. Empty pipe `true | rg needle` searches empty stdin (exit 1), NOT `./`
      const rgEmptyPipe = await cell.exec(`true | rg needle`, { runtime: 'bash' });
      expect(rgEmptyPipe.exitCode).toBe(1);
      expect(rgEmptyPipe.stdout).toBe('');

      // 3. `rg` with here-string, file redirect, and caller stdin all search stdin
      const rgHs = await cell.exec(`rg needle <<< 'needle_hs'`, { runtime: 'bash' });
      expect(rgHs.exitCode, rgHs.stderr).toBe(0);
      expect(rgHs.stdout.trim()).toBe('needle_hs');

      const rgRedir = await cell.exec(`rg needle < a.txt`, { runtime: 'bash' });
      expect(rgRedir.exitCode, rgRedir.stderr).toBe(0);
      expect(rgRedir.stdout.trim()).toBe('needle_in_a');

      const rgCallerStdin = await cell.exec(`rg needle`, {
        runtime: 'bash',
        stdin: 'needle_caller\n',
      });
      expect(rgCallerStdin.exitCode, rgCallerStdin.stderr).toBe(0);
      expect(rgCallerStdin.stdout.trim()).toBe('needle_caller');

      // 4. `rg` with no stdin searches `./`
      const rgCwd = await cell.exec(`rg needle`, { runtime: 'bash' });
      expect(rgCwd.exitCode, rgCwd.stderr).toBe(0);
      expect(rgCwd.stdout).toContain('a.txt:needle_in_a');
      expect(rgCwd.stdout).toContain('sub/b.txt:needle_in_b');

      // 5. `rg` flag edge cases: `-e`, `-- -dash`, and `-f -` (patterns from stdin -> search `./`)
      const rgDash = await cell.exec(`printf -- '-dash\\n' | rg -- -dash`, { runtime: 'bash' });
      expect(rgDash.exitCode, rgDash.stderr).toBe(0);
      expect(rgDash.stdout.trim()).toBe('-dash');

      const rgPatFromStdin = await cell.exec(`printf 'needle_in_b\\n' | rg -f -`, {
        runtime: 'bash',
      });
      expect(rgPatFromStdin.exitCode, rgPatFromStdin.stderr).toBe(0);
      expect(rgPatFromStdin.stdout.trim()).toBe('sub/b.txt:needle_in_b');

      // 6. `grep -r` with no stdin searches `.`, while piped / redirected `grep -r` searches stdin
      const grepRCwd = await cell.exec(`grep -r needle`, { runtime: 'bash' });
      expect(grepRCwd.exitCode, grepRCwd.stderr).toBe(0);
      expect(grepRCwd.stdout).toContain('a.txt:needle_in_a');
      expect(grepRCwd.stdout).toContain('sub/b.txt:needle_in_b');

      const grepRPipe = await cell.exec(`printf 'needle_grep_pipe\\n' | grep -r needle`, {
        runtime: 'bash',
      });
      expect(grepRPipe.exitCode, grepRPipe.stderr).toBe(0);
      expect(grepRPipe.stdout.trim()).toBe('needle_grep_pipe');

      const grepRRedir = await cell.exec(`grep -r needle < a.txt`, { runtime: 'bash' });
      expect(grepRRedir.exitCode, grepRRedir.stderr).toBe(0);
      expect(grepRRedir.stdout.trim()).toBe('needle_in_a');

      // 7. `env` builtin dispatches coreutils `sort`, `RgWrapper`, and `XargsBuiltin` cleanly in pipelines
      const envSort = await cell.exec(`printf 'b\\na\\nb\\n' | env LC_ALL=C sort -u`, {
        runtime: 'bash',
      });
      expect(envSort.exitCode, envSort.stderr).toBe(0);
      expect(envSort.stdout).toBe('a\nb\n');

      const envRg = await cell.exec(`printf 'keep:1\\ndrop:2\\n' | env FOO=bar rg '^keep:'`, {
        runtime: 'bash',
      });
      expect(envRg.exitCode, envRg.stderr).toBe(0);
      expect(envRg.stdout.trim()).toBe('keep:1');

      const envXargs = await cell.exec(
        `printf 'x\\ny\\n' | env TAG=ok xargs -n1 sh -c 'echo "$TAG:$1"' _`,
        { runtime: 'bash' }
      );
      expect(envXargs.exitCode, envXargs.stderr).toBe(0);
      expect(envXargs.stdout).toBe('ok:x\nok:y\n');
    }
  );

  it(
    'preserves PIPESTATUS and set -o pipefail across failing middle stages',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      const pipeStatus = await cell.exec(
        `(exit 3) | (exit 7) | (exit 0); echo "\${PIPESTATUS[*]}"`,
        { runtime: 'bash' }
      );
      expect(pipeStatus.exitCode).toBe(0);
      expect(pipeStatus.stdout.trim()).toBe('3 7 0');

      const pipefailFail = await cell.exec(
        `set -o pipefail; printf 'a\\nb\\n' | false | cat`,
        { runtime: 'bash' }
      );
      expect(pipefailFail.exitCode).not.toBe(0);

      const pipefailPyFail = await cell.exec(
        `set -o pipefail; echo hi | python3 -c 'raise ValueError("mid-stage")' | cat`,
        { runtime: 'bash' }
      );
      expect(pipefailPyFail.exitCode).not.toBe(0);
      expect(pipefailPyFail.stderr).toContain('mid-stage');

      // Negated pipeline `! cmd1 | cmd2`
      const negated = await cell.exec(`! (echo hi | false); echo "rc=$?"`, { runtime: 'bash' });
      expect(negated.exitCode).toBe(0);
      expect(negated.stdout.trim()).toBe('rc=0');
    }
  );

  it(
    'terminates infinite/large upstream producers cleanly on early downstream close (SIGPIPE/EPIPE)',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      await cell.exec('true', { runtime: 'bash' });

      const yesHead = await cell.exec(`yes hello | head -n 4`, {
        runtime: 'bash',
        timeoutMs: 5_000,
      });
      expect(yesHead.exitCode).toBe(0);
      expect(yesHead.stdout).toBe('hello\nhello\nhello\nhello\n');

      const seqHead = await cell.exec(`seq 1 100000 | head -n 5`, {
        runtime: 'bash',
        timeoutMs: 5_000,
      });
      expect(seqHead.exitCode).toBe(0);
      expect(seqHead.stdout).toBe('1\n2\n3\n4\n5\n');

      // Large Python / Node producer piped to `head -n 3`
      const pyHead = await cell.exec(
        `python3 -c 'for i in range(50000): print(f"py-{i}")' | head -n 3`,
        { runtime: 'bash', timeoutMs: 5_000 }
      );
      expect(pyHead.exitCode).toBe(0);
      expect(pyHead.stdout).toBe('py-0\npy-1\npy-2\n');

      const jsHead = await cell.exec(
        `node -e 'for (let i = 0; i < 50000; i++) console.log("js-" + i);' | head -n 3`,
        { runtime: 'bash', timeoutMs: 5_000 }
      );
      expect(jsHead.exitCode).toBe(0);
      expect(jsHead.stdout).toBe('js-0\njs-1\njs-2\n');
    }
  );
});

describe('Redirections, FD plumbing, |&, process substitution, subshells, traps, and xargs -0', () => {
  it(
    'handles 2>&1, |&, FD swapping, append vs truncate, here-strings, quoted/unquoted heredocs, and process substitution',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      // 1. `|&` pipes both stdout and stderr into downstream sort
      const pipeBoth = await cell.exec(`(echo b_out; echo a_err >&2) |& sort`, { runtime: 'bash' });
      expect(pipeBoth.exitCode).toBe(0);
      expect(pipeBoth.stdout).toBe('a_err\nb_out\n');

      // 2. FD swap `3>&1 1>&2 2>&3` sends original stdout to stderr and original stderr to stdout
      const swapFd = await cell.exec(
        `{ echo orig_out; echo orig_err >&2; } 3>&1 1>&2 2>&3`,
        { runtime: 'bash' }
      );
      expect(swapFd.exitCode).toBe(0);
      expect(swapFd.stdout).toBe('orig_err\n');
      expect(swapFd.stderr).toBe('orig_out\n');

      // 3. Truncate `>` vs append `>>`, `/dev/null`, here-string `<<<`, quoted vs unquoted heredoc
      const redirs = await cell.exec(
        `
        VAL=42
        echo first > /work/r.txt
        echo second >> /work/r.txt
        echo dropped > /dev/null
        cat <<EOF > /work/hd1.txt
expanded=$VAL
EOF
        cat <<'EOF' > /work/hd2.txt
literal=$VAL
EOF
        read -r hs <<< "here-$VAL"
        printf '%s|%s|%s|%s\n' "$(tr '\\n' ',' < /work/r.txt)" "$(cat /work/hd1.txt)" "$(cat /work/hd2.txt)" "$hs"
        `,
        { runtime: 'bash' }
      );
      expect(redirs.exitCode, redirs.stderr).toBe(0);
      expect(redirs.stdout.trim()).toBe('first,second,|expanded=42|literal=$VAL|here-42');

      // 4. Process substitution `<(...)` with `diff` and `cat`
      const procSub = await cell.exec(
        `cat <(printf 'L1\\nL2\\n') <(printf 'L3\\n')`,
        { runtime: 'bash' }
      );
      expect(procSub.exitCode, procSub.stderr).toBe(0);
      expect(procSub.stdout).toBe('L1\nL2\nL3\n');

      const diffSub = await cell.exec(
        `diff -u <(printf 'a\\nb\\n') <(printf 'a\\nc\\n'); echo "RC=$?"`,
        { runtime: 'bash' }
      );
      expect(diffSub.stdout).toContain('-b\n+c\n');
      expect(diffSub.stdout).toContain('RC=1');

      // 5. Output process substitution `>(...)`, `while read < <(...)`, custom FDs 3>/4<,
      //    `/dev/stdin` / `/dev/fd/0` in pipes, and `tee /dev/stderr`
      const outProcSub = await cell.exec(
        `printf 'hello\\n' | tee >(tr a-z A-Z > /work/up.txt) >(wc -c > /work/cnt.txt) >/dev/null
         sleep 0.05
         printf '%s:%s\\n' "$(cat /work/up.txt)" "$(tr -d ' ' < /work/cnt.txt)"`,
        { runtime: 'bash' }
      );
      expect(outProcSub.exitCode, outProcSub.stderr).toBe(0);
      expect(outProcSub.stdout.trim()).toBe('HELLO:6');

      const customFds = await cell.exec(
        `exec 3>/work/fd3.txt; echo fd3_ok >&3; exec 3>&-
         exec 4</work/fd3.txt; IFS= read -r v <&4; exec 4<&-
         acc=""; while IFS= read -r l; do acc="\${acc}[\$l]"; done < <(printf 'p\\nq\\n')
         s1=$(printf 'devstdin\\n' | cat /dev/stdin)
         s2=$(printf 'devfd0\\n' | cat /dev/fd/0)
         echo "$v|$acc|$s1|$s2"`,
        { runtime: 'bash' }
      );
      expect(customFds.exitCode, customFds.stderr).toBe(0);
      expect(customFds.stdout.trim()).toBe('fd3_ok|[p][q]|devstdin|devfd0');

      const teeStderr = await cell.exec(
        `printf 'both\\n' | tee /dev/stderr | tr a-z A-Z`,
        { runtime: 'bash' }
      );
      expect(teeStderr.exitCode).toBe(0);
      expect(teeStderr.stdout.trim()).toBe('BOTH');
      expect(teeStderr.stderr.trim()).toBe('both');
    }
  );

  it(
    'isolates subshells, supports compound pipeline targets, nested command substitutions, EXIT traps, and find -print0 | xargs -0',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      // 1. Subshell isolation + nested command substitution + compound pipeline targets
      const subshell = await cell.exec(
        `
        OUTER=keep
        (cd /; OUTER=changed; INNER=secret; echo "sub:$PWD:$OUTER")
        echo "parent:$PWD:$OUTER:\${INNER:-unset}"
        echo "nested:$(echo $(printf 'val-%d' $((6 * 7))))"
        { echo one; echo two; } | while read -r line; do echo "[$line]"; done
        `,
        { runtime: 'bash' }
      );
      expect(subshell.exitCode, subshell.stderr).toBe(0);
      expect(subshell.stdout).toBe(
        'sub:/:changed\nparent:/work:keep:unset\nnested:val-42\n[one]\n[two]\n'
      );

      // 2. EXIT trap fires on non-zero exit while preserving original exit code
      const trapRes = await cell.exec(
        `trap 'echo TRAP_RAN' EXIT; echo BODY; exit 5`,
        { runtime: 'bash' }
      );
      expect(trapRes.exitCode).toBe(5);
      expect(trapRes.stdout).toBe('BODY\nTRAP_RAN\n');

      // 3. Subshell partial stdin read + delegate remainder to external `cat`, and `&` + `wait`
      const partialPipe = await cell.exec(
        `printf 'first\\nsecond\\nthird\\n' | (IFS= read -r a; echo "H:$a"; cat)`,
        { runtime: 'bash' }
      );
      expect(partialPipe.exitCode, partialPipe.stderr).toBe(0);
      expect(partialPipe.stdout).toBe('H:first\nsecond\nthird\n');

      const bgWait = await cell.exec(
        `(echo bg1 > /work/b1.txt) & (echo bg2 > /work/b2.txt) & wait; cat /work/b1.txt /work/b2.txt | sort`,
        { runtime: 'bash' }
      );
      expect(bgWait.exitCode, bgWait.stderr).toBe(0);
      expect(bgWait.stdout).toBe('bg1\nbg2\n');

      // 4. `find -print0 | xargs -0` with spaces and quotes in filenames
      cell.fs.writeFile(`/work/dir/a b.txt`, '1', { recursive: true });
      cell.fs.writeFile(`/work/dir/c'd.txt`, '22', { recursive: true });
      const xargsRes = await cell.exec(
        `find /work/dir -type f -print0 | xargs -0 wc -c | grep -v 'total$' | sort`,
        { runtime: 'bash' }
      );
      expect(xargsRes.exitCode, xargsRes.stderr).toBe(0);
      expect(xargsRes.stdout).toContain("a b.txt");
      expect(xargsRes.stdout).toContain("c'd.txt");
    }
  );
});

describe('NetworkPolicy SSRF / redirect blocking and CoW whiteout edge cases', () => {
  it(
    'enforces NetworkPolicy blockPrivateIps across QuickJS fetch and Monty requests',
    { timeout: 60_000 },
    async () => {
      const server = http.createServer((_req, res) => {
        res.writeHead(200).end('loopback-secret');
      });
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
      const port = (server.address() as { port: number }).port;
      const loopbackUrl = `http://127.0.0.1:${port}/secret`;

      try {
        await using cell = createNanocell({ os: false });
        const strictPolicy = {
          allowNetwork: true,
          blockPrivateIps: true,
        };

        // 1. QuickJS fetch to 127.0.0.1 is blocked when blockPrivateIps: true
        const jsBlocked = await cell.execJs(
          `return await (await fetch(${JSON.stringify(loopbackUrl)})).text();`,
          { networkPolicy: strictPolicy }
        );
        expect(jsBlocked.exitCode).toBe(1);
        expect(jsBlocked.error ?? jsBlocked.stderr).toMatch(/private|denied|blocked|policy|loopback/i);

        // 2. Monty requests.get to 127.0.0.1 is blocked when blockPrivateIps: true
        const pyBlocked = await cell.execPy(
          `import requests\nrequests.get(${JSON.stringify(loopbackUrl)}).text`,
          { networkPolicy: strictPolicy }
        );
        expect(pyBlocked.exitCode).toBe(1);
        expect(pyBlocked.error ?? pyBlocked.stderr).toMatch(/private|denied|blocked|policy|loopback/i);
      } finally {
        server.close();
      }
    }
  );

  it(
    'tracks CoW overlay whiteout -> recreate -> re-delete and multi-snapshot rollback cleanly',
    { timeout: 60_000 },
    async () => {
      const hostDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-cow-edge-'));
      try {
        fs.writeFileSync(path.join(hostDir, 'orig.txt'), 'v0\n');
        fs.writeFileSync(path.join(hostDir, 'keep.txt'), 'stay\n');

        await using cell = createNanocell({
          os: false,
          mounts: [{ hostDir, guestPath: '/work', mode: 'cow' }],
        });

        // Delete lower file (whiteout), recreate it, snapshot, then delete again
        const r1 = await cell.exec(
          `rm /work/orig.txt && test ! -e /work/orig.txt && echo recreated > /work/orig.txt`,
          { runtime: 'bash' }
        );
        expect(r1.exitCode).toBe(0);
        expect(cell.diffFromHost('/work')).toEqual(
          expect.arrayContaining([expect.objectContaining({ path: '/orig.txt', kind: 'modified' })])
        );

        const snapMid = cell.snapshot('after-recreate');

        // Delete again + create extra file
        await cell.exec(`rm /work/orig.txt && echo extra > /work/extra.txt`, { runtime: 'bash' });
        expect(cell.fs.exists('/work/orig.txt')).toBe(false);
        expect(cell.diffFromHost('/work')).toEqual(
          expect.arrayContaining([
            expect.objectContaining({ path: '/orig.txt', kind: 'deleted' }),
            expect.objectContaining({ path: '/extra.txt', kind: 'added' }),
          ])
        );

        // Rollback restores the recreated version and removes extra.txt, while host stays untouched
        cell.rollback(snapMid.id);
        expect(cell.fs.readTextFile('/work/orig.txt')).toBe('recreated\n');
        expect(cell.fs.exists('/work/extra.txt')).toBe(false);
        expect(fs.readFileSync(path.join(hostDir, 'orig.txt'), 'utf8')).toBe('v0\n');
      } finally {
        fs.rmSync(hostDir, { recursive: true, force: true });
      }
    }
  );
});
