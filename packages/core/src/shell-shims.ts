import { joinPath, normalizePath, type Vfs } from '@nanocell/vfs';
import type { HostCommandHandler } from '@nanocell/wasi-host';
import type { QuickJsRuntime } from '@nanocell/runtime-quickjs';
import type { MontyRuntime } from '@nanocell/runtime-monty';

const textDecoder = new TextDecoder();

function resolvePath(cwd: string, p: string): string {
  if (p.startsWith('/')) return normalizePath(p);
  return joinPath(cwd, p);
}

function stripLeadingShebang(source: string): string {
  if (!source.startsWith('#!')) return source;
  const nl = source.indexOf('\n');
  return nl === -1 ? '' : source.slice(nl);
}

/**
 * Create a shell command handler (`node` / `qjs` / `js` / `ts` / `tsx`) backed by L1 QuickJS (`QuickJsRuntime`).
 * Supports:
 * - `node|js|ts|tsx -e "<code>"` / `--eval "<code>"`
 * - `node|js|ts|tsx -p "<expr>"` / `--print "<expr>"`
 * - `node|js|ts|tsx <script.js|script.ts> [args...]` (including `#!/usr/bin/env ...` shebangs)
 * - `echo "console.log(1)" | node|js|ts|tsx` (stdin script)
 * - `node|js|ts|tsx -v` / `--version`
 */
export function createQuickJsShellHandler(
  getQuickJs: () => QuickJsRuntime,
  getVfs: () => Vfs,
  getAllowNetwork?: () => boolean | undefined
): HostCommandHandler {
  return async (req) => {
    const args = req.args;
    const stdinText = req.stdin.byteLength > 0 ? textDecoder.decode(req.stdin) : '';
    const cwd = normalizePath(req.cwd || '/');

    let evalCode: string | null = null;
    let printExpr = false;
    let scriptPath: string | null = null;
    let scriptArgs: string[] = [];

    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      if (a === '-v' || a === '--version') {
        return { exitCode: 0, stdout: 'v24.0.0-nanocell-quickjs\n' };
      }
      if (a === '-e' || a === '--eval') {
        evalCode = args[++i] ?? '';
        scriptArgs = args.slice(i + 1);
        break;
      }
      if (a === '-p' || a === '--print') {
        evalCode = args[++i] ?? '';
        printExpr = true;
        scriptArgs = args.slice(i + 1);
        break;
      }
      if (
        a === '--experimental-strip-types' ||
        a === '--no-warnings' ||
        a === '--enable-source-maps' ||
        a === '--input-type=module' ||
        a === '--input-type=commonjs'
      ) {
        continue;
      }
      if (a === '--input-type') {
        i++;
        continue;
      }
      if (a === '-') {
        scriptArgs = args.slice(i + 1);
        break;
      }
      if (a === '--') {
        scriptPath = args[i + 1] ?? null;
        scriptArgs = args.slice(i + 2);
        break;
      }
      if (a.startsWith('-')) {
        return { exitCode: 2, stderr: `${req.command}: unsupported option '${a}'\n` };
      }
      scriptPath = a;
      scriptArgs = args.slice(i + 1);
      break;
    }

    let source: string;
    let filename = 'eval.ts';
    let argv: string[];

    if (evalCode !== null) {
      source = printExpr ? `console.log(${evalCode});` : evalCode;
      argv = [req.command, ...scriptArgs];
    } else if (scriptPath !== null) {
      const fullPath = resolvePath(cwd, scriptPath);
      try {
        source = stripLeadingShebang(getVfs().readTextFile(fullPath));
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { exitCode: 1, stderr: `${req.command}: cannot read '${scriptPath}': ${msg}\n` };
      }
      filename = scriptPath;
      argv = [req.command, scriptPath, ...scriptArgs];
    } else if (stdinText.length > 0) {
      source = stripLeadingShebang(stdinText);
      filename = '<stdin>.ts';
      argv = [req.command, ...scriptArgs];
    } else {
      return { exitCode: 0, stdout: '' };
    }

    const forceTs = req.command === 'ts' || req.command === 'tsx';
    const isJsFile =
      filename.endsWith('.js') || filename.endsWith('.mjs') || filename.endsWith('.cjs');
    const allowNetwork = getAllowNetwork?.();
    const res = await getQuickJs().exec(source, {
      language: forceTs ? 'ts' : isJsFile ? 'js' : 'ts',
      cwd,
      env: req.env,
      stdin: evalCode !== null || scriptPath !== null ? stdinText : '',
      argv,
      filename,
      ...(allowNetwork !== undefined ? { allowNetwork } : {}),
    });
    return {
      exitCode: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
    };
  };
}

/**
 * Create a shell command handler (`python3` / `python`) backed by L1 Monty (`MontyRuntime`).
 * Supports:
 * - `python3 -c "<code>" [args...]`
 * - `python3 <script.py> [args...]`
 * - `echo "print(1+2)" | python3` (stdin script)
 * - `python3 -V` / `--version`
 */
export function createMontyShellHandler(
  getMonty: () => MontyRuntime,
  getVfs: () => Vfs,
  getAllowNetwork?: () => boolean | undefined
): HostCommandHandler {
  return async (req) => {
    const args = req.args;
    const stdinText = req.stdin.byteLength > 0 ? textDecoder.decode(req.stdin) : '';
    const cwd = normalizePath(req.cwd || '/');

    let inlineCode: string | null = null;
    let scriptPath: string | null = null;
    let scriptArgs: string[] = [];

    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      if (a === '-V' || a === '--version') {
        return { exitCode: 0, stdout: 'Python 3.12.0 (nanocell-monty)\n' };
      }
      if (a === '-c') {
        inlineCode = args[++i] ?? '';
        scriptArgs = args.slice(i + 1);
        break;
      }
      if (a === '-u' || a === '-B' || a === '-s' || a === '-E' || a === '-I') {
        // Common harmless Python flags accepted for compatibility
        continue;
      }
      if (a === '-') {
        scriptArgs = args.slice(i + 1);
        break;
      }
      if (a === '--') {
        scriptPath = args[i + 1] ?? null;
        scriptArgs = args.slice(i + 2);
        break;
      }
      if (a.startsWith('-')) {
        return { exitCode: 2, stderr: `${req.command}: unsupported option '${a}'\n` };
      }
      scriptPath = a;
      scriptArgs = args.slice(i + 1);
      break;
    }

    let source: string;
    let scriptName = 'main.py';
    let argv: string[];

    if (inlineCode !== null) {
      source = inlineCode;
      scriptName = '<string>';
      argv = ['-c', ...scriptArgs];
    } else if (scriptPath !== null) {
      const fullPath = resolvePath(cwd, scriptPath);
      try {
        source = getVfs().readTextFile(fullPath);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { exitCode: 1, stderr: `${req.command}: can't open file '${scriptPath}': ${msg}\n` };
      }
      scriptName = scriptPath;
      argv = [scriptPath, ...scriptArgs];
    } else if (stdinText.length > 0) {
      source = stdinText;
      scriptName = '<stdin>';
      argv = ['-', ...scriptArgs];
    } else {
      return { exitCode: 0, stdout: '' };
    }

    const allowNetwork = getAllowNetwork?.();
    const res = await getMonty().exec(source, {
      cwd,
      env: req.env,
      stdin: inlineCode !== null || scriptPath !== null ? stdinText : '',
      argv,
      scriptName,
      ...(allowNetwork !== undefined ? { allowNetwork } : {}),
    });
    return {
      exitCode: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
    };
  };
}
