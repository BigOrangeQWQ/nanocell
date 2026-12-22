import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import { createNanocell } from '../src/index.js';

describe('Directories, relative paths, symlinks, and cwd semantics across Core Sandbox', () => {
  it(
    'prevents top-level preopen shadowing and supports root absolute paths from nested cwd',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      await cell.seedFiles({
        '/root_file.txt': 'AT_ROOT\n',
        '/work/foo.txt': 'TOP_WORK\n',
        '/work/sub/a.txt': 'IN_SUB\n',
        '/work/sub/work/foo.txt': 'SUB_WORK\n',
        '/work/sub/deep/leaf.txt': 'LEAF\n',
      });

      // 1. Relative paths matching top-level directory names (`work`, `tmp`) must NOT
      //    be hijacked to `/work` or `/tmp`
      const relShadow = await cell.exec(
        `cd /work/sub
         echo "C1=$(cat work/foo.txt)"
         echo "C2=$(cat ./work/foo.txt)"
         echo "C3=$(cat /work/foo.txt)"
         mkdir tmp && echo SUB_TMP > tmp/t.txt && echo "C4=$(cat tmp/t.txt)"
         echo "RG=$(rg SUB_WORK work)"
         echo "FIND=$(find work -type f | tr '\\n' ',')"`,
        { runtime: 'bash' }
      );
      expect(relShadow.exitCode, relShadow.stderr).toBe(0);
      expect(relShadow.stdout).toContain('C1=SUB_WORK\n');
      expect(relShadow.stdout).toContain('C2=SUB_WORK\n');
      expect(relShadow.stdout).toContain('C3=TOP_WORK\n');
      expect(relShadow.stdout).toContain('C4=SUB_TMP\n');
      expect(relShadow.stdout).toContain('RG=work/foo.txt:SUB_WORK\n');
      expect(relShadow.stdout).toContain('FIND=work/foo.txt,\n');
      expect(cell.fs.exists('/work/sub/tmp/t.txt')).toBe(true);
      expect(cell.fs.exists('/tmp/t.txt')).toBe(false);

      // 2. Creating a brand-new `work` subdir inside `/work/sub/deep` succeeds (not EEXIST on `/work`)
      const mkWork = await cell.exec(
        `cd /work/sub/deep && mkdir work && echo OK > work/nested.txt && cat work/nested.txt`,
        { runtime: 'bash' }
      );
      expect(mkWork.exitCode, mkWork.stderr).toBe(0);
      expect(mkWork.stdout.trim()).toBe('OK');
      expect(cell.fs.readTextFile('/work/sub/deep/work/nested.txt')).toBe('OK\n');

      // 3. Reading/creating/removing files and directories directly at `/` from nested cwd
      const rootOps = await cell.exec(
        `cd /work/sub/deep
         echo "RF=$(cat /root_file.txt)"
         mkdir -p /absdir/nested && echo ABS_OK > /absdir/nested/f.txt && echo "AD=$(cat /absdir/nested/f.txt)"
         touch /created_at_root.txt && test -f /created_at_root.txt && test ! -e /work/sub/deep/created_at_root.txt && rm /created_at_root.txt && echo "TOUCH_RM=ok"`,
        { runtime: 'bash' }
      );
      expect(rootOps.exitCode, rootOps.stderr).toBe(0);
      expect(rootOps.stdout).toContain('RF=AT_ROOT\n');
      expect(rootOps.stdout).toContain('AD=ABS_OK\n');
      expect(rootOps.stdout).toContain('TOUCH_RM=ok\n');
      expect(cell.fs.readTextFile('/absdir/nested/f.txt')).toBe('ABS_OK\n');
      expect(cell.fs.exists('/work/sub/deep/absdir')).toBe(false);

      // 4. `ls /`, `find / -maxdepth 1`, and `stat /` from nested cwd inspect REAL `/`
      const lsRoot = await cell.exec(`cd /work/sub/deep && ls /`, { runtime: 'bash' });
      expect(lsRoot.exitCode, lsRoot.stderr).toBe(0);
      expect(lsRoot.stdout).toContain('work\n');
      expect(lsRoot.stdout).toContain('root_file.txt\n');
      expect(lsRoot.stdout).not.toContain('leaf.txt');

      const findRoot = await cell.exec(`cd /work/sub/deep && find / -maxdepth 1`, { runtime: 'bash' });
      expect(findRoot.exitCode, findRoot.stderr).toBe(0);
      expect(findRoot.stdout).toContain('/work\n');
      expect(findRoot.stdout).toContain('/root_file.txt\n');
      expect(findRoot.stdout).not.toContain('/leaf.txt');

      // 5. Simultaneous relative + absolute colliding paths in the SAME command (only possible with
      //    true WASI 0.3 `get-initial-cwd` + single `/` root preopen, impossible with prefix hacks!)
      const sameCmdMixed = await cell.exec(
        `cd /work/sub
         cp work/foo.txt /work/copied_from_sub.txt
         echo "COPIED=$(cat /work/copied_from_sub.txt)"
         diff -u work/foo.txt /work/foo.txt; echo "DIFF_RC=$?"
         ls / .`,
        { runtime: 'bash' }
      );
      expect(sameCmdMixed.exitCode, sameCmdMixed.stderr).toBe(0);
      expect(sameCmdMixed.stdout).toContain('COPIED=SUB_WORK\n');
      expect(sameCmdMixed.stdout).toContain('-SUB_WORK\n+TOP_WORK\n');
      expect(sameCmdMixed.stdout).toContain('DIFF_RC=1\n');
      expect(sameCmdMixed.stdout).toContain('/:\n');
      expect(sameCmdMixed.stdout).toContain('.:\n');
      expect(sameCmdMixed.stdout).toContain('root_file.txt');
      expect(sameCmdMixed.stdout).toContain('a.txt');

      // 6. Standard POSIX ENV defaults: `/tmp` exists and `TMPDIR=/tmp` across Bash, QuickJS, and Monty
      expect(cell.fs.exists('/tmp')).toBe(true);
      const envDefaults = await cell.exec(`echo "B=$TMPDIR" && test -d /tmp && echo "TMP_OK=1"`, {
        runtime: 'bash',
      });
      expect(envDefaults.exitCode).toBe(0);
      expect(envDefaults.stdout).toBe('B=/tmp\nTMP_OK=1\n');
      const jsTmp = await cell.execJs(`return process.env.TMPDIR;`);
      expect(jsTmp.value).toBe('/tmp');
      const pyTmp = await cell.execPy(`import os\nos.environ['TMPDIR']`);
      expect(pyTmp.value).toBe('/tmp');
    }
  );

  it(
    'resolves realpath, readlink, external pwd, and POSIX physical cwd through symlinked directories',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      await cell.seedFiles({
        '/work/top.txt': 'TOP\n',
        '/work/sub/mid.txt': 'MID\n',
        '/work/sub/deep/leaf.txt': 'LEAF\n',
        '/work/other/sib.txt': 'SIB\n',
      });

      // 1. `realpath` & `readlink` from nested cwd (relative, parent, symlinks, dangling, --relative-to)
      const rp = await cell.exec(
        `cd /work/sub/deep
         ln -s ../../other/sib.txt link_sib
         ln -s ../nonexistent_file link_dangling
         echo "RL=$(readlink link_sib)"
         echo "RLF=$(readlink -f link_sib)"
         echo "RLE=$(readlink -e link_sib)"
         echo "RLDF=$(readlink -f link_dangling)"
         readlink -e link_dangling; echo "RLDE_RC=$?"
         echo "RP=$(realpath ../mid.txt)"
         echo "RPM=$(realpath -m ../missing/dir/../leaf)"
         echo "RPR=$(realpath --relative-to=/work/other ../mid.txt)"
         echo "ENV_PWD=$(env pwd)"`,
        { runtime: 'bash' }
      );
      expect(rp.exitCode, rp.stderr).toBe(0);
      expect(rp.stdout).toBe(
        [
          'RL=../../other/sib.txt',
          'RLF=/work/other/sib.txt',
          'RLE=/work/other/sib.txt',
          'RLDF=/work/sub/nonexistent_file',
          'RLDE_RC=1',
          'RP=/work/sub/mid.txt',
          'RPM=/work/sub/missing/leaf',
          'RPR=../sub/mid.txt',
          'ENV_PWD=/work/sub/deep',
          '',
        ].join('\n')
      );

      // 2. `cd` into a symlinked directory: logical `$PWD`/`pwd -L` vs physical `pwd -P` and `..` traversal
      const symCd = await cell.exec(
        `cd /work/sub && ln -s ../other sym_other && cd sym_other
         echo "SH_L=$(pwd -L)"
         echo "SH_P=$(pwd -P)"
         echo "EXT_L=$(env pwd -L)"
         echo "EXT_P=$(env pwd -P)"
         echo "SIB=$(cat sib.txt)"
         echo "PARENT=$(cat ../top.txt)"
         echo "PY=$(python3 -c 'import os; print(os.getcwd(), open("../top.txt").read().strip())')"
         echo "JS=$(node -e 'const fs = require("fs"); console.log(process.cwd(), fs.readFileSync("../top.txt","utf8").trim())')"`,
        { runtime: 'bash' }
      );
      expect(symCd.exitCode, symCd.stderr).toBe(0);
      expect(symCd.stdout).toBe(
        [
          'SH_L=/work/sub/sym_other',
          'SH_P=/work/other',
          'EXT_L=/work/sub/sym_other',
          'EXT_P=/work/other',
          'SIB=SIB',
          'PARENT=TOP',
          'PY=/work/other TOP',
          'JS=/work/other TOP',
          '',
        ].join('\n')
      );
    }
  );

  it(
    'handles multi-tool parent traversal, root clamping, symlink loops, special dir names, and deleted cwd',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });
      await cell.seedFiles({
        '/work/top.txt': 'TOP\n',
        '/work/sub/mid.txt': 'MID\n',
        '/work/sub/deep/leaf.txt': 'LEAF\n',
        '/work/other/sib.txt': 'SIB\n',
        '/etc/cfg.txt': 'ETC\n',
      });

      const multiTool = await cell.exec(
        `cd /work/sub/deep
         echo "CAT=$(cat ../mid.txt ../../top.txt ../../other/sib.txt /etc/cfg.txt | tr '\\n' ',')"
         echo "CLAMP=$(cat /work/sub/deep/../../../../work/top.txt)"
         echo "RG=$(rg MID ../mid.txt):$(rg TOP /work/top.txt):$(rg ETC /etc/cfg.txt)"
         echo "FIND=$(find .. -name mid.txt):$(find /work/other -type f)"
         echo "SED=$(sed 's/MID/mid/' ../mid.txt)"
         echo "AWK=$(awk '{print $0}' /work/top.txt)"
         echo "STR=$(strings -n 3 ../mid.txt)"
         tar -cf ../pack.tar ./leaf.txt && mkdir -p /tmp/unpack && tar -xf ../pack.tar -C /tmp/unpack
         echo "TAR=$(cat /tmp/unpack/leaf.txt)"
         cd ../.. && echo "CD1=$PWD" && cd - >/dev/null && echo "CD2=$PWD"
         cd / && cd ../../.. && echo "ROOT=$PWD"`,
        { runtime: 'bash' }
      );
      expect(multiTool.exitCode, multiTool.stderr).toBe(0);
      expect(multiTool.stdout).toBe(
        [
          'CAT=MID,TOP,SIB,ETC,',
          'CLAMP=TOP',
          'RG=MID:TOP:ETC',
          'FIND=../mid.txt:/work/other/sib.txt',
          'SED=mid',
          'AWK=TOP',
          'STR=MID',
          'TAR=LEAF',
          'CD1=/work',
          'CD2=/work/sub/deep',
          'ROOT=/',
          '',
        ].join('\n')
      );

      // Symlink loop (ELOOP), broken symlink, leading-dash + space dir, and deleted cwd
      const edgeDirs = await cell.exec(
        `cd /work
         ln -s loop_b loop_a && ln -s loop_a loop_b
         cat loop_a 2>/dev/null; echo "LOOP_RC=$?"
         realpath -e loop_a 2>/dev/null; echo "RP_LOOP_RC=$?"
         ln -s no_such_target broken
         test -L broken && test ! -e broken && echo "BROKEN=ok"
         mkdir -p -- "-dash dir/sub dir"
         echo "SPACED" > "./-dash dir/sub dir/f.txt"
         echo "DASH=$(cat -- "-dash dir/sub dir/f.txt")"
         mkdir tmp_cwd && cd tmp_cwd && rmdir /work/tmp_cwd && echo "DEL_PWD=$(pwd)"`,
        { runtime: 'bash' }
      );
      expect(edgeDirs.exitCode, edgeDirs.stderr).toBe(0);
      expect(edgeDirs.stdout).toContain('LOOP_RC=1\n');
      expect(edgeDirs.stdout).toContain('RP_LOOP_RC=1\n');
      expect(edgeDirs.stdout).toContain('BROKEN=ok\n');
      expect(edgeDirs.stdout).toContain('DASH=SPACED\n');
      expect(edgeDirs.stdout).toContain('DEL_PWD=/work/tmp_cwd\n');
    }
  );

  it(
    'enforces cross-mount relative traversal, PolicyVfs directory boundaries, interpreter cwd/chdir, and relative shebangs',
    { timeout: 60_000 },
    async () => {
      const roHostDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-ro-rel-'));
      try {
        fs.writeFileSync(path.join(roHostDir, 'host.txt'), 'FROM_RO_MOUNT\n');

        await using cell = createNanocell({
          os: false,
          mounts: [{ hostDir: roHostDir, guestPath: '/ro', mode: 'ro' }],
        });
        await cell.seedFiles({
          '/work/top.txt': 'TOP\n',
          '/work/secret.txt': 'SECRET\n',
          '/work/allowed/ok.txt': 'ALLOWED\n',
          '/work/sub/mid.txt': 'MID\n',
          '/work/sub/deep/leaf.txt': 'LEAF\n',
          '/work/proj/lib/helper.js': 'export const answer = 42;\n',
          '/work/proj/src/main.js':
            'import { answer } from "../lib/helper.js"; console.log(`${answer}:${process.cwd()}`);\n',
          '/work/bin/run.py': '#!/usr/bin/env python3\nimport os\nprint("PY_SB", os.getcwd(), open("../top.txt").read().strip())\n',
          '/work/bin/run.ts': '#!/usr/bin/env tsx\nimport * as fs from "node:fs";\nconsole.log("TS_SB", process.cwd(), fs.readFileSync("../top.txt", "utf8").trim());\n',
        });
        cell.fs.chmod('/work/bin/run.py', 0o755);
        cell.fs.chmod('/work/bin/run.ts', 0o755);

        // 1. Cross-mount relative traversal `/work/sub` <-> `/ro` + RO write block
        const crossMount = await cell.exec(
          `cd /work/sub && echo "TO_RO=$(cat ../../ro/host.txt)"
           cd /ro && echo "TO_WORK=$(cat ../work/top.txt)"
           touch /ro/nope.txt 2>/dev/null; echo "RO_WR_RC=$?"`,
          { runtime: 'bash' }
        );
        expect(crossMount.exitCode, crossMount.stderr).toBe(0);
        expect(crossMount.stdout).toBe('TO_RO=FROM_RO_MOUNT\nTO_WORK=TOP\nRO_WR_RC=1\n');

        // 2. PolicyVfs blocks `../secret.txt` escape from `/work/allowed`
        const restricted = cell.withPolicy({
          defaultAccess: 'deny',
          rules: [{ prefix: '/work/allowed', access: 'rw' }],
        });
        const okRead = await restricted.exec(`cat ./ok.txt`, {
          runtime: 'bash',
          cwd: '/work/allowed',
        });
        expect(okRead.exitCode).toBe(0);
        expect(okRead.stdout.trim()).toBe('ALLOWED');

        const escapeRead = await restricted.exec(`cat ../secret.txt`, {
          runtime: 'bash',
          cwd: '/work/allowed',
        });
        expect(escapeRead.exitCode).not.toBe(0);
        expect(escapeRead.stdout).toBe('');

        const escapeRp = await restricted.exec(`realpath -e ../secret.txt`, {
          runtime: 'bash',
          cwd: '/work/allowed',
        });
        expect(escapeRp.exitCode).not.toBe(0);

        // 3. Relative executable `#!` scripts + relative JS module imports
        const shebangs = await cell.exec(
          `cd /work/sub
           ../bin/run.py
           ../bin/run.ts
           cd /work/proj/src && node ./main.js`,
          { runtime: 'bash' }
        );
        expect(shebangs.exitCode, shebangs.stderr).toBe(0);
        expect(shebangs.stdout).toBe(
          'PY_SB /work/sub TOP\nTS_SB /work/sub TOP\n42:/work/proj/src\n'
        );

        // 4. QuickJS & Monty direct `cwd` + `chdir` + relative/parent/absolute reads
        const jsRes = await cell.execJs(
          `const fs = require('node:fs');
           const before = process.cwd();
           const r1 = fs.readFileSync('../mid.txt', 'utf8').trim();
           const r2 = fs.readFileSync('../../top.txt', 'utf8').trim();
           process.chdir('..');
           const after = process.cwd();
           const r3 = fs.readFileSync('./mid.txt', 'utf8').trim();
           return { before, after, r1, r2, r3 };`,
          { cwd: '/work/sub/deep' }
        );
        expect(jsRes.exitCode, jsRes.error ?? jsRes.stderr).toBe(0);
        expect(jsRes.value).toEqual({
          before: '/work/sub/deep',
          after: '/work/sub',
          r1: 'MID',
          r2: 'TOP',
          r3: 'MID',
        });

        const pyRes = await cell.execPy(
          `import os
from pathlib import Path
before = os.getcwd()
r1 = open('../mid.txt').read().strip()
r2 = Path('../../top.txt').read_text().strip()
os.chdir('..')
after = os.getcwd()
r3 = open('./mid.txt').read().strip()
(before, after, r1, r2, r3)`,
          { cwd: '/work/sub/deep' }
        );
        expect(pyRes.exitCode, pyRes.error ?? pyRes.stderr).toBe(0);
        expect(pyRes.value).toEqual(['/work/sub/deep', '/work/sub', 'MID', 'TOP', 'MID']);
      } finally {
        fs.rmSync(roHostDir, { recursive: true, force: true });
      }
    }
  );
});
