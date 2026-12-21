import { normalizePath } from '@nanocell/vfs';
import {
  loadSandboxState,
  removeAllSandboxMounts,
  removeSandboxMount,
  upsertSandboxMount,
  type HostMountMode,
} from '../index.js';
import type { ParsedCli } from './args.js';

export function handleMountSubcommand(parsed: ParsedCli, sandboxName: string): void {
  if (parsed.list || parsed.positional.length === 0) {
    const state = loadSandboxState(sandboxName);
    if (parsed.json) {
      console.log(
        JSON.stringify(
          {
            sandbox: sandboxName,
            mounts: state.mounts.map((m) => ({
              guestPath: m.guestPath,
              hostDir: m.hostDir,
              mode: m.mode,
            })),
          },
          null,
          2
        )
      );
      return;
    }
    if (state.mounts.length === 0) {
      console.log(`(no mounts in sandbox '${sandboxName}')`);
      return;
    }
    for (const m of state.mounts) {
      console.log(`${m.guestPath}\t${m.mode}\t${m.hostDir}`);
    }
    return;
  }

  const hostDir = parsed.positional[0]!;
  const guestPath = parsed.positional[1];
  const mode: HostMountMode = parsed.mountMode ?? 'cow';

  const { mount, replaced } = upsertSandboxMount(sandboxName, {
    hostDir,
    guestPath,
    mode,
  });

  if (parsed.json) {
    console.log(
      JSON.stringify(
        {
          sandbox: sandboxName,
          guestPath: mount.guestPath,
          hostDir: mount.hostDir,
          mode: mount.mode,
          replaced,
        },
        null,
        2
      )
    );
  } else {
    const verb = replaced ? 'Remounted' : 'Mounted';
    console.log(`${verb} ${mount.hostDir} at ${mount.guestPath} (${mount.mode}) in '${sandboxName}'`);
  }
}

export function handleUnmountSubcommand(parsed: ParsedCli, sandboxName: string): void {
  if (parsed.all) {
    const removed = removeAllSandboxMounts(sandboxName);
    if (parsed.json) {
      console.log(
        JSON.stringify(
          {
            sandbox: sandboxName,
            unmounted: removed.map((m) => ({
              guestPath: m.guestPath,
              hostDir: m.hostDir,
              mode: m.mode,
            })),
          },
          null,
          2
        )
      );
    } else if (removed.length === 0) {
      console.log(`(no mounts to unmount in sandbox '${sandboxName}')`);
    } else {
      console.log(`Unmounted ${removed.length} mount(s) from '${sandboxName}'`);
    }
    return;
  }

  const guestPath = parsed.positional[0];
  if (!guestPath) {
    console.error('Missing <guestPath> argument for `nanocell unmount` (or pass --all)');
    process.exit(2);
  }

  const res = removeSandboxMount(sandboxName, guestPath);
  if (!res.removed) {
    if (parsed.json) {
      console.log(
        JSON.stringify(
          { sandbox: sandboxName, guestPath: normalizePath(guestPath), removed: false },
          null,
          2
        )
      );
    } else {
      console.error(`No mount found at '${normalizePath(guestPath)}' in sandbox '${sandboxName}'`);
    }
    process.exit(1);
  }

  if (parsed.json) {
    console.log(
      JSON.stringify(
        {
          sandbox: sandboxName,
          guestPath: res.mount!.guestPath,
          hostDir: res.mount!.hostDir,
          removed: true,
        },
        null,
        2
      )
    );
  } else {
    console.log(`Unmounted ${res.mount!.guestPath} from '${sandboxName}'`);
  }
}
