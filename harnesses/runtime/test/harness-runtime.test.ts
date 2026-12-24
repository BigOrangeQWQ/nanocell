import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { skills } from '@nanocell/core';
import {
  AccessGrantStore,
  DEFAULT_SKILLS_MOUNT,
  HarnessCell,
  HarnessCellManager,
  computeInternalStorageDenySubpaths,
  promoteToGrantDirectory,
  toPosixHostPath,
} from '../src/index.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('@nanocell/harness-runtime', () => {
  it('mounts 3 layers + /tmp with bidirectional symlink mirrors and mirrored PolicyVfs rules', async () => {
    const base = makeTempDir('nc-rt-3layer-');
    const workspaceDir = path.join(base, 'repo');
    const dshHomeDir = path.join(base, '.dsh');
    const extraDir = path.join(base, 'docs');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(dshHomeDir, { recursive: true });
    fs.mkdirSync(extraDir, { recursive: true });

    fs.writeFileSync(path.join(workspaceDir, 'app.ts'), 'export const x = 1;\n');
    fs.writeFileSync(path.join(dshHomeDir, 'config.yaml'), 'theme: dark\n');
    fs.writeFileSync(path.join(dshHomeDir, '.credentials.yaml'), 'api_key: super-secret\n');
    fs.writeFileSync(path.join(extraDir, 'guide.md'), '# Guide\n');

    await using hc = new HarnessCell({
      workspaceDir,
      dshHomeDir,
      extraMounts: [{ hostDir: extraDir, mode: 'ro' }],
      workspaceSync: 'auto-commit',
    });

    const canonicalWs = fs.realpathSync(workspaceDir);
    const canonicalDsh = fs.realpathSync(dshHomeDir);
    const canonicalExtra = fs.realpathSync(extraDir);
    const posixWs = toPosixHostPath(canonicalWs);
    const posixDsh = toPosixHostPath(canonicalDsh);
    const posixExtra = toPosixHostPath(canonicalExtra);

    // 1. Canonical mounts & symlink mirrors all resolve to the exact same files
    const view = hc.scopedView({
      defaultAccess: 'ro',
      mountAccess: {
        '/home/agent/workspace': 'rw',
        '/tmp': 'rw',
        '/home/agent/.dsh': 'ro',
        [`/host${posixExtra}`]: 'ro',
      },
    });

    // Workspace accessible via ~/workspace, <hostWorkspace>, and /host/<hostWorkspace>
    const wsCheck = await view.exec(
      [
        'cat ~/workspace/app.ts',
        `cat "${posixWs}/app.ts"`,
        `cat "/host${posixWs}/app.ts"`,
      ].join(' && '),
      { env: hc.defaultEnv() }
    );
    expect(wsCheck.exitCode).toBe(0);
    expect(wsCheck.stdout).toBe(
      'export const x = 1;\nexport const x = 1;\nexport const x = 1;\n'
    );

    // Writing through symlink alias `<hostWorkspace>` and `/host/<hostWorkspace>` works under mirrored PolicyVfs!
    const aliasWrite = await view.exec(
      `echo "via-host-symlink" > "${posixWs}/from-alias.txt" && echo "via-host-prefix" > "/host${posixWs}/from-host-prefix.txt"`,
      { env: hc.defaultEnv() }
    );
    expect(aliasWrite.exitCode).toBe(0);
    expect(view.fs.readTextFile('/home/agent/workspace/from-alias.txt').trim()).toBe('via-host-symlink');
    expect(view.fs.readTextFile('/home/agent/workspace/from-host-prefix.txt').trim()).toBe('via-host-prefix');

    // Layer 1 (~/.dsh): config.yaml is readable, .credentials.yaml is DENIED across all aliases, writes are blocked
    expect(view.fs.readTextFile('/home/agent/.dsh/config.yaml')).toBe('theme: dark\n');
    expect(view.fs.readTextFile(`${posixDsh}/config.yaml`)).toBe('theme: dark\n');
    expect(view.fs.readTextFile(`/host${posixDsh}/config.yaml`)).toBe('theme: dark\n');

    expect(() => view.fs.readTextFile('/home/agent/.dsh/.credentials.yaml')).toThrow();
    expect(() => view.fs.readTextFile(`${posixDsh}/.credentials.yaml`)).toThrow();
    expect(() => view.fs.readTextFile(`/host${posixDsh}/.credentials.yaml`)).toThrow();
    expect(() => view.fs.writeFile('/home/agent/.dsh/hack.txt', 'nope')).toThrow();

    // Layer 3 (/host/<extraDir> + <extraDir> mirror): readable via both, writes blocked
    expect(view.fs.readTextFile(`/host${posixExtra}/guide.md`)).toBe('# Guide\n');
    expect(view.fs.readTextFile(`${posixExtra}/guide.md`)).toBe('# Guide\n');
    expect(() => view.fs.writeFile(`${posixExtra}/guide.md`, 'nope')).toThrow();

    // /tmp ephemeral scratch works in Bash and never leaks to workspace diff
    const tmpRes = await view.exec(
      'f=$(mktemp /tmp/agent.XXXXXX) && echo junk > "$f" && cat "$f"',
      { env: hc.defaultEnv() }
    );
    expect(tmpRes.exitCode).toBe(0);
    expect(tmpRes.stdout.trim()).toBe('junk');

    // Sync workspace back to host; only workspace files land on host
    const commit = hc.syncWritableMountsIfAuto();
    expect(commit?.added).toBe(2);
    expect(fs.readFileSync(path.join(workspaceDir, 'from-alias.txt'), 'utf8').trim()).toBe(
      'via-host-symlink'
    );
    expect(fs.readFileSync(path.join(workspaceDir, 'from-host-prefix.txt'), 'utf8').trim()).toBe(
      'via-host-prefix'
    );

    // After auto-commit, upper overlay is empty so external host edits are immediately observed!
    fs.writeFileSync(path.join(workspaceDir, 'app.ts'), 'export const x = 42;\n');
    expect(view.fs.readTextFile('/home/agent/workspace/app.ts')).toBe('export const x = 42;\n');
  });

  it('supports staged-cow per-session isolation and clean disposal via HarnessCellManager', async () => {
    const workspaceDir = makeTempDir('nc-rt-staged-');
    fs.writeFileSync(path.join(workspaceDir, 'shared.txt'), 'base\n');

    const mgr = new HarnessCellManager({
      workspaceSync: 'staged-cow',
    });
    expect(mgr.isolation).toBe('session');

    const cellA = mgr.getOrCreate({ workspaceDir, sessionId: 'sess-a' });
    const cellB = mgr.getOrCreate({ workspaceDir, sessionId: 'sess-b' });
    expect(cellA).not.toBe(cellB);
    expect(mgr.size).toBe(2);

    cellA.cell.fs.writeFile('/home/agent/workspace/shared.txt', 'from-A\n');
    // Host and session B still see original content
    expect(fs.readFileSync(path.join(workspaceDir, 'shared.txt'), 'utf8')).toBe('base\n');
    expect(cellB.cell.fs.readTextFile('/home/agent/workspace/shared.txt')).toBe('base\n');
    expect(cellA.diffWorkspace()).toHaveLength(1);

    // Commit session A explicitly
    cellA.commitWorkspace();
    expect(fs.readFileSync(path.join(workspaceDir, 'shared.txt'), 'utf8')).toBe('from-A\n');
    expect(cellB.cell.fs.readTextFile('/home/agent/workspace/shared.txt')).toBe('from-A\n');

    await mgr.disposeAll();
    expect(mgr.size).toBe(0);
    expect(cellA.isDisposed).toBe(true);
    expect(cellB.isDisposed).toBe(true);
  });

  it('prevents parent ro mount from shadowing child workspace and cleanly tears down dynamic extra mounts', async () => {
    const parentDir = makeTempDir('nc-rt-nested-');
    const childWs = path.join(parentDir, 'project');
    const extraDir = makeTempDir('nc-rt-dyn-');
    fs.mkdirSync(childWs, { recursive: true });
    fs.writeFileSync(path.join(parentDir, 'outer.txt'), 'outer\n');
    fs.writeFileSync(path.join(childWs, 'inner.txt'), 'inner\n');
    fs.writeFileSync(path.join(extraDir, 'dyn.txt'), 'dynamic\n');

    await using hc = new HarnessCell({
      workspaceDir: childWs,
      extraMounts: [{ hostDir: parentDir, mode: 'ro' }],
      workspaceSync: 'auto-commit',
    });

    const canonicalWs = fs.realpathSync(childWs);
    const posixWs = toPosixHostPath(canonicalWs);
    const canonicalParent = fs.realpathSync(parentDir);
    const posixParent = toPosixHostPath(canonicalParent);

    // Child workspace mirror symlink must NOT be shadowed by parentDir
    expect(hc.cell.fs.privileged.readTextFile(`${posixWs}/inner.txt`)).toBe('inner\n');
    // Parent dir is still mounted canonically under /host/<parent>
    expect(hc.cell.fs.privileged.readTextFile(`/host${posixParent}/outer.txt`)).toBe('outer\n');

    // Dynamic mount + disposer cleans up mount and its mirror symlink completely
    const mounted = hc.layout.mountHostLayer({
      kind: 'extra-host',
      hostDir: extraDir,
      mode: 'ro',
    });
    const posixExtra = toPosixHostPath(fs.realpathSync(extraDir));
    expect(hc.cell.fs.privileged.readTextFile(`${posixExtra}/dyn.txt`)).toBe('dynamic\n');
    expect(hc.cell.fs.privileged.readTextFile(`/host${posixExtra}/dyn.txt`)).toBe('dynamic\n');

    mounted.dispose();
    expect(hc.cell.fs.privileged.exists(`/host${posixExtra}/dyn.txt`)).toBe(false);
    expect(hc.cell.fs.privileged.exists(`${posixExtra}/dyn.txt`)).toBe(false);
  });

  it('mounts lazy read-only host root at /host with workspace mountAlias sharing live CoW upper', async () => {
    const base = makeTempDir('nc-rt-hostroot-');
    const workspaceDir = path.join(base, 'repo');
    const externalDir = path.join(base, 'external');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(externalDir, { recursive: true });
    fs.writeFileSync(path.join(workspaceDir, 'ws.txt'), 'ws-init\n');
    fs.writeFileSync(path.join(externalDir, 'ext.txt'), 'ext-body\n');

    await using hc = new HarnessCell({
      workspaceDir,
      mountHostRoot: true,
      workspaceSync: 'staged-cow',
    });

    expect(hc.layout.hasHostRoot()).toBe(true);
    const posixWs = toPosixHostPath(fs.realpathSync(workspaceDir));
    const posixExt = toPosixHostPath(fs.realpathSync(externalDir));

    // Browse-only view: `/host` is `'list'`, workspace (and its `/host/<ws>` mountAlias) is `'rw'`
    const view = hc.scopedView({
      defaultAccess: 'ro',
      mountAccess: {
        '/host': 'list',
        '/home/agent/workspace': 'rw',
        '/tmp': 'rw',
      },
    });

    // Browsing external host directory via `/host/<ext>` works without approval
    const lsExt = await view.exec(`ls "/host${posixExt}"`, { env: hc.defaultEnv() });
    expect(lsExt.exitCode).toBe(0);
    expect(lsExt.stdout).toContain('ext.txt');

    // Reading external host file fails under `'list'` policy
    const catExt = await view.exec(`cat "/host${posixExt}/ext.txt"`, { env: hc.defaultEnv() });
    expect(catExt.exitCode).not.toBe(0);

    // Workspace shares live CoW upper across `~/workspace`, `<hostWs>`, AND `/host/<hostWs>`
    view.fs.writeFile(`/host${posixWs}/ws.txt`, 'live-shared\n');
    expect(view.fs.readTextFile('/home/agent/workspace/ws.txt')).toBe('live-shared\n');
    expect(view.fs.readTextFile(`${posixWs}/ws.txt`)).toBe('live-shared\n');

    // Windows drive paths map cleanly into `/mnt/<drive>` so `/host` + posix maps `C:\` -> `/host/mnt/c`
    expect(toPosixHostPath('C:\\')).toBe('/mnt/c');
    expect(toPosixHostPath('C:\\Users\\alice\\repo')).toBe('/mnt/c/Users/alice/repo');
  });

  it('AccessGrantStore auto-promotes files to parent dir, deduplicates, upgrades, revokes, and enforces hard-deny', async () => {
    const base = makeTempDir('nc-rt-grants-');
    const dirA = path.join(base, 'notes');
    const secretDir = path.join(base, 'secrets');
    fs.mkdirSync(dirA, { recursive: true });
    fs.mkdirSync(secretDir, { recursive: true });
    const file1 = path.join(dirA, 'a.txt');
    const file2 = path.join(dirA, 'b.txt');
    fs.writeFileSync(file1, 'hello\n');
    fs.writeFileSync(file2, 'world\n');

    const promoted = promoteToGrantDirectory(file1);
    expect(promoted.grantDir).toBe(fs.realpathSync(dirA));

    const grantedEvents: string[] = [];
    const revokedEvents: string[] = [];
    const store = new AccessGrantStore({
      hardDenyPaths: [secretDir],
      onGrantChanged: (g) => grantedEvents.push(`${g.sessionId}:${g.access}:${g.grantDir}`),
      onGrantRevoked: (sid, d) => revokedEvents.push(`${sid}:${d}`),
    });

    // Hard-denied path immediately returns granted=false without creating a pending request
    const deniedSecret = await store.requestAccess({
      sessionId: 's1',
      hostPath: path.join(secretDir, 'key.pem'),
      access: 'read',
      reason: 'try read secret',
      source: 'fs',
    });
    expect(deniedSecret.granted).toBe(false);
    expect(store.snapshot().pending).toHaveLength(0);

    // Two concurrent requests for sibling files in dirA deduplicate into ONE pending request
    const p1 = store.requestAccess({
      sessionId: 's1',
      hostPath: file1,
      access: 'read',
      reason: 'read a',
      source: 'fs',
    });
    const p2 = store.requestAccess({
      sessionId: 's1',
      hostPath: file2,
      access: 'read',
      reason: 'read b',
      source: 'fs',
    });

    const snap1 = store.snapshot('s1');
    expect(snap1.pending).toHaveLength(1);
    expect(snap1.pending[0]!.grantDir).toBe(fs.realpathSync(dirA));

    // Approve read -> both promises resolve granted; sibling files in dirA are covered for s1 only
    const decision1 = store.decide(snap1.pending[0]!.id, 'allow-read');
    expect(decision1.ok).toBe(true);
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(r1.granted).toBe(true);
    expect(r2.granted).toBe(true);
    expect(store.hasAccess('s1', file2, 'read')).toBe(true);
    expect(store.hasAccess('s1', file2, 'write')).toBe(false);
    expect(store.hasAccess('s2', file2, 'read')).toBe(false);

    // Upgrade to write
    const pWrite = store.requestAccess({
      sessionId: 's1',
      hostPath: file1,
      access: 'write',
      reason: 'edit a',
      source: 'tool',
    });
    const pendingWrite = store.snapshot('s1').pending[0]!;
    store.decide(pendingWrite.id, 'allow-write');
    const rWrite = await pWrite;
    expect(rWrite.granted).toBe(true);
    expect(rWrite.grantedAccess).toBe('write');
    expect(store.hasAccess('s1', file2, 'write')).toBe(true);

    // Downgrade write -> read via setGrant
    store.setGrant('s1', dirA, 'read');
    expect(store.hasAccess('s1', file2, 'read')).toBe(true);
    expect(store.hasAccess('s1', file2, 'write')).toBe(false);

    // Non-blocking enqueueDenied deduplicates and lets subsequent requestAccess join the same pending item
    const queued1 = store.enqueueDenied({
      sessionId: 's2',
      hostPath: file1,
      access: 'read',
      reason: 'shell cat permission denied',
      source: 'shell',
    });
    expect(queued1).toBeDefined();
    const queued2 = store.enqueueDenied({
      sessionId: 's2',
      hostPath: file2,
      access: 'read',
      reason: 'shell cat sibling denied',
      source: 'shell',
    });
    expect(queued2?.id).toBe(queued1?.id);
    const joinedPromise = store.requestAccess({
      sessionId: 's2',
      hostPath: file1,
      access: 'read',
      reason: 'fs read joins queued shell denial',
      source: 'fs',
    });
    expect(store.snapshot('s2').pending).toHaveLength(1);
    store.decide(queued1!.id, 'allow-read');
    expect((await joinedPromise).granted).toBe(true);
    expect(store.hasAccess('s2', file2, 'read')).toBe(true);
    expect(store.revoke('s2', dirA)).toBe(true);

    // Abort cancels pending request cleanly
    const ac = new AbortController();
    const pAbort = store.requestAccess({
      sessionId: 's2',
      hostPath: file1,
      access: 'read',
      reason: 'will abort',
      source: 'fs',
      signal: ac.signal,
    });
    ac.abort();
    const rAbort = await pAbort;
    expect(rAbort.granted).toBe(false);

    // Revoke removes grant and fires callback
    expect(store.revoke('s1', dirA)).toBe(true);
    expect(store.hasAccess('s1', file1, 'read')).toBe(false);
    expect(grantedEvents).toHaveLength(4);
    expect(revokedEvents).toHaveLength(2);

    store.dispose();
  });

  it('maps real host paths under /tmp to /host when browseHostRoot is enabled while keeping sandbox /tmp scratch files ephemeral', async () => {
    const tmpBase = fs.existsSync('/tmp') ? '/tmp' : os.tmpdir();
    const tmpRoot = fs.mkdtempSync(path.join(tmpBase, 'nc-linux-tmp-host-'));
    const wsDir = path.join(tmpRoot, 'workspace');
    const hostDocsDir = path.join(tmpRoot, 'host-docs');
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(hostDocsDir, { recursive: true });
    fs.writeFileSync(path.join(hostDocsDir, 'alpha.txt'), 'secret\n');

    try {
      await using hc = new HarnessCell({
        workspaceDir: wsDir,
        mountHostRoot: true,
        workspaceSync: 'staged-cow',
      });

      // 1. Workspace under /tmp maps to canonical /home/agent/workspace
      expect(hc.paths.toGuestPath(wsDir)).toBe('/home/agent/workspace');

      // 2. Real host directory & file under /tmp map to /host/... instead of empty sandbox /tmp
      const guestDocs = hc.paths.toGuestPath(hostDocsDir);
      expect(guestDocs.startsWith('/host/')).toBe(true);
      expect(guestDocs.endsWith('/host-docs')).toBe(true);

      const guestAlpha = hc.paths.toGuestPath(path.join(hostDocsDir, 'alpha.txt'));
      expect(guestAlpha.startsWith('/host/')).toBe(true);
      expect(guestAlpha.endsWith('/host-docs/alpha.txt')).toBe(true);

      // 3. New file inside existing host /tmp dir maps to /host/...
      const guestNewInHost = hc.paths.toGuestPath(path.join(hostDocsDir, 'created.txt'));
      expect(guestNewInHost.startsWith('/host/')).toBe(true);
      expect(guestNewInHost.endsWith('/host-docs/created.txt')).toBe(true);

      // 4. Sandbox scratch files under /tmp stay in ephemeral sandbox /tmp
      expect(hc.paths.toGuestPath('/tmp')).toBe('/tmp');
      expect(hc.paths.toGuestPath('/tmp/nc-ephemeral-scratch-only.txt')).toBe(
        '/tmp/nc-ephemeral-scratch-only.txt'
      );

      // 5. Files already written inside sandbox /tmp stay in sandbox /tmp
      hc.cell.fs.privileged.writeFile('/tmp/nc-in-sandbox.txt', 'hello\n');
      expect(hc.paths.toGuestPath('/tmp/nc-in-sandbox.txt')).toBe('/tmp/nc-in-sandbox.txt');
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('composes generic ~/.agents/skills and harness-specific skills via .skills(...) / plugins and deduplicates ancestor mounts', async () => {
    const base = makeTempDir('nc-rt-skills-');
    const workspaceDir = path.join(base, 'repo');
    const agentsHome = path.join(base, '.agents');
    const genericSkillsDir = path.join(agentsHome, 'skills');
    const harnessSkillsDir = path.join(base, '.my-harness', 'skills');

    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(path.join(genericSkillsDir, 'shared-skill'), { recursive: true });
    fs.mkdirSync(path.join(harnessSkillsDir, 'harness-only'), { recursive: true });
    fs.writeFileSync(
      path.join(genericSkillsDir, 'shared-skill', 'SKILL.md'),
      '# shared-skill\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(harnessSkillsDir, 'harness-only', 'SKILL.md'),
      '# harness-only\n',
      'utf8'
    );

    const mgr = new HarnessCellManager({
      plugins: [
        skills(genericSkillsDir, { hostDir: harnessSkillsDir, guestPath: '~/.my-harness/skills' }),
      ],
    });

    try {
      const hc = mgr.getOrCreate({ workspaceDir });
      expect(hc.plugins.has('skills')).toBe(true);
      expect(hc.plugins.get('skills')).toMatchObject({
        id: 'skills',
        name: 'skills',
        kind: 'skills',
        mounts: [DEFAULT_SKILLS_MOUNT, '/home/agent/.my-harness/skills'],
      });
      expect(hc.layout.getByGuestPath(DEFAULT_SKILLS_MOUNT)?.mountMode).toBe('ro');
      expect(hc.layout.getByGuestPath('/home/agent/.my-harness/skills')?.mountMode).toBe('ro');

      const posixGeneric = toPosixHostPath(fs.realpathSync(genericSkillsDir));
      const view = hc.scopedView({
        defaultAccess: 'ro',
        mountAccess: {
          '/home/agent/workspace': 'rw',
          '/tmp': 'rw',
          [DEFAULT_SKILLS_MOUNT]: 'ro',
          '/home/agent/.my-harness/skills': 'ro',
        },
      });

      const res = await view.exec(
        [
          'cat ~/.agents/skills/shared-skill/SKILL.md',
          `cat "${posixGeneric}/shared-skill/SKILL.md"`,
          'cat ~/.my-harness/skills/harness-only/SKILL.md',
        ].join(' && '),
        { env: hc.defaultEnv() }
      );
      expect(res.exitCode).toBe(0);
      expect(res.stdout).toBe('# shared-skill\n# shared-skill\n# harness-only\n');

      // Read-only enforcement across both canonical guest path and symlink alias
      expect(() =>
        view.fs.writeFile('/home/agent/.agents/skills/shared-skill/bad.md', 'nope')
      ).toThrow();
      expect(() =>
        view.fs.writeFile(`${posixGeneric}/shared-skill/bad.md`, 'nope')
      ).toThrow();
    } finally {
      await mgr.disposeAll();
    }

    // Direct chained .skills(...) on HarnessCell deduplicates cleanly when ancestor `~/.agents` is already mounted
    await using withParent = new HarnessCell({
      workspaceDir,
      extraMounts: [
        {
          hostDir: agentsHome,
          mode: 'ro',
          guestPath: '/home/agent/.agents',
        },
      ],
    }).skills(genericSkillsDir, { hostDir: harnessSkillsDir, guestPath: '~/.my-harness/skills' });

    expect(withParent.layout.getByGuestPath('/home/agent/.agents')?.mountMode).toBe('ro');
    expect(withParent.layout.getByGuestPath(DEFAULT_SKILLS_MOUNT)).toBeUndefined();
    expect(withParent.layout.getByGuestPath('/home/agent/.my-harness/skills')?.mountMode).toBe('ro');
    expect(
      withParent.cell.fs.readTextFile('/home/agent/.agents/skills/shared-skill/SKILL.md')
    ).toBe('# shared-skill\n');
    expect(
      withParent.cell.fs.readTextFile('/home/agent/.my-harness/skills/harness-only/SKILL.md')
    ).toBe('# harness-only\n');
  });

  it('forwards timezone, env, os, and reloadWasmEngine/listCommands on HarnessCell', async () => {
    const workspaceDir = makeTempDir('nc-rt-030-');
    await using hc = new HarnessCell({
      workspaceDir,
      timezone: 'Asia/Tokyo',
      env: { CUSTOM_FLAG: 'yes' },
      os: false,
    });

    expect(hc.timezone).toBe('Asia/Tokyo');
    expect(hc.os.available).toBe(false);
    expect(hc.defaultEnv().TZ).toBe('Asia/Tokyo');
    expect(hc.defaultEnv().CUSTOM_FLAG).toBe('yes');
    expect(hc.listCommands()).toContain('jq');
    expect(hc.reloadWasmEngine()).toBe(false);
  });

  it('automatically denies internal Nanocell storage subpaths inside mounted host harness homes (DSH, Pi, etc.)', async () => {
    const base = makeTempDir('nc-rt-storage-deny-');
    const workspaceDir = path.join(base, 'repo');
    const piHomeDir = path.join(base, '.pi');
    const storageRoot = path.join(piHomeDir, 'nanocell');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(path.join(storageRoot, 'cache', 'aot'), { recursive: true });
    fs.mkdirSync(path.join(storageRoot, 'data', 'os'), { recursive: true });
    fs.mkdirSync(path.join(storageRoot, 'state'), { recursive: true });
    fs.mkdirSync(path.join(storageRoot, 'config'), { recursive: true });
    fs.writeFileSync(path.join(piHomeDir, 'public.txt'), 'visible\n');
    fs.writeFileSync(path.join(storageRoot, 'cache', 'aot', 'brush.cwasm'), 'AOT');
    fs.writeFileSync(path.join(storageRoot, 'data', 'os', 'debian-data.img'), 'DISK');
    fs.writeFileSync(path.join(storageRoot, 'state', 'toolboxes.json'), '{}');
    fs.writeFileSync(path.join(storageRoot, 'config', 'config.toml'), 'sandbox = "x"\n');

    const denies = computeInternalStorageDenySubpaths(piHomeDir, {
      configDir: path.join(storageRoot, 'config'),
      dataDir: path.join(storageRoot, 'data'),
      stateDir: path.join(storageRoot, 'state'),
      cacheDir: path.join(storageRoot, 'cache'),
    });
    expect(denies).toEqual([
      'nanocell/cache',
      'nanocell/config',
      'nanocell/data',
      'nanocell/state',
    ]);

    const mgr = new HarnessCellManager({
      storage: { rootDir: storageRoot },
      extraMounts: [{ hostDir: piHomeDir, mode: 'ro', guestPath: '/home/agent/.pi' }],
      os: false,
    });

    try {
      expect(mgr.storagePaths.dataDir).toBe(path.join(storageRoot, 'data'));
      const hc = mgr.getOrCreate({ workspaceDir });
      const view = hc.scopedView({
        defaultAccess: 'deny',
        mountAccess: {
          '/home/agent/workspace': 'rw',
          '/tmp': 'rw',
          '/home/agent/.pi': 'ro',
        },
      });

      expect(view.fs.readTextFile('/home/agent/.pi/public.txt')).toBe('visible\n');
      expect(() =>
        view.fs.readTextFile('/home/agent/.pi/nanocell/cache/aot/brush.cwasm')
      ).toThrow();
      expect(() =>
        view.fs.readTextFile('/home/agent/.pi/nanocell/data/os/debian-data.img')
      ).toThrow();
      expect(() =>
        view.fs.readTextFile('/home/agent/.pi/nanocell/state/toolboxes.json')
      ).toThrow();
      expect(() =>
        view.fs.readTextFile('/home/agent/.pi/nanocell/config/config.toml')
      ).toThrow();
    } finally {
      await mgr.disposeAll();
    }
  });
});
