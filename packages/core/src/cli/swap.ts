import { deleteSandbox, listSandboxes, swapSandbox } from '../index.js';
import type { ParsedCli } from './args.js';

export function handleSwapSubcommand(parsed: ParsedCli): void {
  if (parsed.rmName) {
    const res = deleteSandbox(parsed.rmName);
    if (parsed.json) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.deleted) {
      console.log(`Deleted sandbox '${res.name}' (active: '${res.active}')`);
    } else {
      console.log(`Sandbox '${res.name}' does not exist (active: '${res.active}')`);
    }
    return;
  }

  if (parsed.list || (!parsed.fresh && parsed.positional.length === 0)) {
    const sandboxes = listSandboxes();
    if (parsed.json) {
      console.log(JSON.stringify(sandboxes, null, 2));
      return;
    }
    for (const s of sandboxes) {
      const marker = s.active ? '*' : ' ';
      console.log(`${marker} ${s.name}\tmounts=${s.mountCount}\t${s.dir}`);
    }
    return;
  }

  const targetName = parsed.positional[0];
  const res = swapSandbox(targetName, { fresh: parsed.fresh });
  if (parsed.json) {
    console.log(
      JSON.stringify(
        {
          sandbox: res.name,
          previous: res.previous,
          fresh: res.fresh,
          dir: res.paths.dir,
        },
        null,
        2
      )
    );
  } else if (res.fresh) {
    console.log(`Swapped to fresh sandbox '${res.name}'`);
  } else {
    console.log(`Switched active sandbox to '${res.name}'`);
  }
}
