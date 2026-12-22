#!/usr/bin/env node
import {
  loadNanocellConfig,
  resolveNanocellConfigPath,
  resolveSandboxName,
} from './index.js';
import { parseArgs, printHelp } from './cli/args.js';
import { handleExecSubcommand } from './cli/exec.js';
import { handleMountSubcommand, handleUnmountSubcommand } from './cli/mount.js';
import { handlePullSubcommand } from './cli/pull.js';
import { handleSwapSubcommand } from './cli/swap.js';

const VERSION = '0.3.0';

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv, VERSION);
  const configPath = parsed.noConfig ? null : resolveNanocellConfigPath(parsed.configPath);
  const config = configPath ? loadNanocellConfig(configPath) : undefined;
  const sandboxName = resolveSandboxName(parsed.sandbox ?? config?.sandbox);

  switch (parsed.subcommand) {
    case 'exec':
      await handleExecSubcommand(parsed, sandboxName, config);
      return;
    case 'mount':
      handleMountSubcommand(parsed, sandboxName);
      return;
    case 'unmount':
      handleUnmountSubcommand(parsed, sandboxName);
      return;
    case 'pull':
      await handlePullSubcommand(parsed, sandboxName, config);
      return;
    case 'swap':
      handleSwapSubcommand(parsed);
      return;
    default:
      console.error(`Unknown subcommand: ${parsed.subcommand}`);
      printHelp(VERSION);
      process.exit(2);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
